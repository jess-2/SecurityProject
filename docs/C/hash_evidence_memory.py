"""PCAP 내 임의의 프레임 번호에서 연관된 파일(HTTP, SMB1, SMB2)을 디스크 추출 없이 메모리에서 해시한다.

사용 예:
  python docs/C/hash_evidence_memory.py 825 5024
  python docs/C/hash_evidence_memory.py --frame 825 --frame 10430
  python docs/C/hash_evidence_memory.py --all
  python docs/C/hash_evidence_memory.py                 # 기본 증거 프레임(10430, 10918, 5024) 해시

동작 방식:
  - HTTP 응답/요청 프레임, 재조립 대상 TCP 세그먼트, SMB1/SMB2 파일 프레임은 해당 전송만 직접 추적한다.
  - TCP SYN/ACK 등 단일 파일에 직접 속하지 않는 프레임(예: 825)은 같은 TCP 스트림(tcp.stream) 내
    모든 추출 가능한 파일 전송을 찾아 메모리에서 해시한다.
  - 출력에는 SHA-256, MD5, 크기, 파일 시그니처, VirusTotal 조회 URL 등 메타데이터만 포함한다.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


DEFAULT_PCAP = (
    Path(__file__).resolve().parents[2]
    / "captures/2018-10-01-UISGCON-CTF-pcap-2-of-2.pcap"
    / "2018-10-01-UISGCON-CTF-pcap-2-of-2.pcap"
)
DEFAULT_FRAMES = [10430, 10918, 5024]

SMB1_FID_RE = re.compile(r"^0x[0-9a-fA-F]+$")
SMB2_FID_RE = re.compile(r"^[0-9a-fA-F-]+$")
CONTENT_DISPOSITION_RE = re.compile(
    r'Content-Disposition:.*?filename\*?=(?:UTF-8\'\')?(?:"([^"]+)"|([^;\\,\r\n]+))',
    re.IGNORECASE,
)

MAGIC_SIGNATURES = [
    (b"MZ", "PE/MZ (Windows executable)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 (MS Office .doc/.xls/.msi)"),
    (b"PK\x03\x04", "ZIP / OOXML (.zip/.docx/.xlsx)"),
    (b"%PDF-", "PDF"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"\x7fELF", "ELF (Linux executable)"),
    (b"\x1f\x8b", "GZIP"),
]


def default_tshark():
    found = shutil.which("tshark")
    if found:
        return found
    return r"C:\Program Files\Wireshark\tshark.exe"


def fields(tshark, pcap, display_filter, names):
    args = [tshark, "-2", "-r", str(pcap), "-Y", display_filter, "-T", "fields"]
    for name in names:
        args.extend(["-e", name])
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    rows = []
    for line in result.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < len(names):
            cols.extend([""] * (len(names) - len(cols)))
        rows.append(cols)
    return rows


def first_value(raw):
    if not raw:
        return ""
    return raw.split(",")[0].strip()


def split_values(raw):
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def unescape_tshark_path(path):
    if not path:
        return None
    return path.replace("\\\\", "\\")


def parse_hex_bytes(hex_data, max_bytes):
    cleaned = hex_data.replace(":", "").strip()
    if not cleaned:
        return b""
    if len(cleaned) % 2 != 0:
        raise ValueError("Invalid hex payload length")
    if len(cleaned) // 2 > max_bytes:
        raise ValueError(f"Payload exceeds memory limit ({max_bytes} bytes)")
    return bytes.fromhex(cleaned)


def detect_file_type(content):
    for prefix, label in MAGIC_SIGNATURES:
        if content.startswith(prefix):
            return label
    return "unknown"


def file_hashes(content):
    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()
    return {
        "bytes": len(content),
        "sha256": sha256,
        "md5": md5,
        "magic_hex": content[:8].hex(),
        "detected_type": detect_file_type(content),
        "starts_with_MZ": content[:2] == b"MZ",
        "virustotal_url": f"https://www.virustotal.com/gui/file/{sha256}",
    }


def extract_http_filename(header_lines, uri):
    if header_lines:
        match = CONTENT_DISPOSITION_RE.search(header_lines)
        if match:
            name = (match.group(1) or match.group(2) or "").strip()
            if name:
                return unquote(name)
    if uri:
        path = urlsplit(uri).path
        basename = Path(path).name
        if basename and "." in basename:
            return unquote(basename)
    return None


def reconstruct_chunks(chunks, max_bytes):
    if not chunks:
        raise ValueError("No data chunks found")
    end = max(offset + len(data) for offset, data, _ in chunks)
    if end > max_bytes:
        raise ValueError(f"Reconstructed file exceeds memory limit ({max_bytes} bytes)")
    content = bytearray(end)
    covered = bytearray(end)
    for offset, data, frame in chunks:
        if offset < 0:
            raise ValueError(f"Negative offset at frame {frame}")
        for position, value in enumerate(data, offset):
            if covered[position] and content[position] != value:
                raise ValueError(f"Conflicting overlapping data at offset {position} (frame {frame})")
            content[position] = value
            covered[position] = 1
    missing = covered.count(0)
    if missing:
        raise ValueError(f"Missing {missing} bytes within observed range")
    return bytes(content), missing


def hash_http_frame(tshark, pcap, frame_number, max_bytes, direction="response"):
    rows = fields(
        tshark,
        pcap,
        f"frame.number == {int(frame_number)}",
        [
            "tcp.stream",
            "http.request.method",
            "http.host",
            "http.request.uri",
            "http.request_in",
            "http.response_in",
            "http.response.code",
            "http.content_length",
            "http.transfer_encoding",
            "http.content_encoding",
            "http.content_type",
            "http.response.line",
            "http.file_data",
        ],
    )
    if len(rows) != 1:
        raise ValueError(f"Frame {frame_number} not found")
    (
        stream,
        method,
        host,
        uri,
        request_in,
        response_in,
        status_code,
        content_length,
        transfer_encoding,
        content_encoding,
        content_type,
        response_lines,
        hex_data,
    ) = rows[0]

    hex_data = first_value(hex_data)
    if not hex_data:
        raise ValueError(f"No HTTP payload (http.file_data) at frame {frame_number}")

    content = parse_hex_bytes(hex_data, max_bytes)

    req_frame = int(first_value(request_in)) if first_value(request_in) else None
    resp_frame = int(first_value(response_in)) if first_value(response_in) else None
    if direction == "response":
        resp_frame = int(frame_number)
        if req_frame and (not host or not method or not uri):
            req_rows = fields(
                tshark,
                pcap,
                f"frame.number == {req_frame}",
                ["http.request.method", "http.host", "http.request.uri"],
            )
            if req_rows:
                method = method or first_value(req_rows[0][0])
                host = host or first_value(req_rows[0][1])
                uri = uri or first_value(req_rows[0][2])
    else:
        req_frame = int(frame_number)

    expected_len = int(first_value(content_length)) if first_value(content_length) else None
    te = first_value(transfer_encoding)
    ce = first_value(content_encoding)
    complete = True
    if expected_len is not None and not te and not ce:
        complete = len(content) == expected_len

    result = {
        "protocol": "HTTP",
        "direction": direction,
        "tcp_stream": int(first_value(stream)) if first_value(stream) else None,
        "request_frame": req_frame,
        "response_frame": resp_frame,
        "method": first_value(method) or None,
        "host": first_value(host) or None,
        "uri": first_value(uri) or None,
        "status_code": int(first_value(status_code)) if first_value(status_code) else None,
        "content_type": first_value(content_type) or None,
        "transfer_encoding": te or None,
        "content_encoding": ce or None,
        "filename": extract_http_filename(response_lines, first_value(uri)),
        "complete": complete,
        **file_hashes(content),
    }
    if not complete and expected_len is not None:
        result["expected_bytes"] = expected_len
    return result


def build_lifetimes(events, open_cmds, close_cmds):
    """(frame, cmds, is_response, filename) 목록에서 FID 수명 구간 목록을 구성한다."""
    intervals = []
    current = None
    for frame, cmds, is_resp, filename in events:
        if any(cmd in open_cmds for cmd in cmds):
            if not is_resp:
                if current is not None:
                    intervals.append(current)
                current = {"first": frame, "last": None, "filename": filename or None}
            else:
                if current is None:
                    current = {"first": frame, "last": None, "filename": filename or None}
                elif filename and not current["filename"]:
                    current["filename"] = filename
        elif any(cmd in close_cmds for cmd in cmds):
            if current is None:
                current = {"first": 1, "last": frame, "filename": filename or None}
            else:
                current["last"] = frame
                if filename and not current["filename"]:
                    current["filename"] = filename
                if is_resp:
                    intervals.append(current)
                    current = None
    if current is not None:
        intervals.append(current)
    return intervals


def select_lifetime(intervals, anchor_frame):
    for item in intervals:
        first = item["first"]
        last = item["last"]
        if first <= anchor_frame and (last is None or anchor_frame <= last):
            return item
    return {"first": 1, "last": None, "filename": intervals[0]["filename"] if intervals else None}


def get_smb1_lifetimes(tshark, pcap, stream, fid):
    if not SMB1_FID_RE.match(fid):
        raise ValueError(f"Invalid SMB1 FID: {fid}")
    rows = fields(
        tshark,
        pcap,
        f"tcp.stream == {int(stream)} && smb.fid == {fid} && "
        f"(smb.cmd == 0xa2 || smb.cmd == 0x2d || smb.cmd == 0x04)",
        ["frame.number", "smb.cmd", "smb.flags.response", "smb.file"],
    )
    events = [
        (
            int(r[0]),
            split_values(r[1]),
            first_value(r[2]).lower() in ("1", "true"),
            unescape_tshark_path(first_value(r[3])),
        )
        for r in rows
        if r[0]
    ]
    return build_lifetimes(events, {"0xa2", "0x2d"}, {"0x04"})


def hash_smb1_file(tshark, pcap, stream, fid, first, last, max_bytes, filename=None):
    if not SMB1_FID_RE.match(fid):
        raise ValueError(f"Invalid SMB1 FID: {fid}")
    frame_cond = f"frame.number >= {int(first)}"
    if last is not None:
        frame_cond += f" && frame.number <= {int(last)}"

    # 1) SMB1 Write AndX (0x2f)
    write_rows = fields(
        tshark,
        pcap,
        f"tcp.stream == {int(stream)} && smb.fid == {fid} && smb.cmd == 0x2f && "
        f"smb.flags.response == 0 && smb.file_data && {frame_cond}",
        ["frame.number", "smb.file.rw.offset", "smb.file.rw.length", "smb.file_data"],
    )
    operation = None
    chunks = []
    if write_rows:
        operation = "write"
        for row in write_rows:
            if not all(row) or any("," in value for value in row):
                raise ValueError(f"Missing/multiple SMB1 write fields at frame {row[0]}")
            frame, offset, length, hex_data = row
            data = parse_hex_bytes(hex_data, max_bytes)
            offset_int = int(offset)
            if len(data) != int(length) or offset_int < 0:
                raise ValueError(f"Invalid SMB1 write data at frame {frame}")
            chunks.append((offset_int, data, int(frame)))
    else:
        # 2) SMB1 Read AndX (0x2e)
        req_rows = fields(
            tshark,
            pcap,
            f"tcp.stream == {int(stream)} && smb.fid == {fid} && smb.cmd == 0x2e && "
            f"smb.flags.response == 0 && {frame_cond}",
            ["frame.number", "smb.file.rw.offset"],
        )
        offsets = {int(r[0]): int(first_value(r[1])) for r in req_rows if r[0] and first_value(r[1])}
        resp_rows = fields(
            tshark,
            pcap,
            f"tcp.stream == {int(stream)} && smb.fid == {fid} && smb.cmd == 0x2e && "
            f"smb.flags.response == 1 && smb.file_data && {frame_cond}",
            ["frame.number", "smb.response_to", "smb.file_data"],
        )
        if resp_rows:
            operation = "read"
            for frame, resp_to, hex_data in resp_rows:
                req_id = int(first_value(resp_to)) if first_value(resp_to) else None
                if req_id not in offsets:
                    raise ValueError(f"Missing SMB1 read offset for response frame {frame}")
                data = parse_hex_bytes(first_value(hex_data), max_bytes)
                chunks.append((offsets[req_id], data, int(frame)))

    if not chunks:
        raise ValueError(f"No SMB1 file read/write data found for stream {stream}, FID {fid}")

    content, missing = reconstruct_chunks(chunks, max_bytes)
    return {
        "protocol": "SMB",
        "operation": operation,
        "tcp_stream": int(stream),
        "fid": fid,
        "filename": filename,
        "first_data_frame": min(frame for _, _, frame in chunks),
        "last_data_frame": max(frame for _, _, frame in chunks),
        "chunk_count": len(chunks),
        "missing_in_observed_range": missing,
        **file_hashes(content),
    }


def get_smb2_lifetimes(tshark, pcap, stream, fid):
    if not SMB2_FID_RE.match(fid):
        raise ValueError(f"Invalid SMB2 FID: {fid}")
    rows = fields(
        tshark,
        pcap,
        f"tcp.stream == {int(stream)} && smb2.fid == {fid} && (smb2.cmd == 5 || smb2.cmd == 6)",
        ["frame.number", "smb2.cmd", "smb2.flags.response", "smb2.filename"],
    )
    events = [
        (
            int(r[0]),
            split_values(r[1]),
            first_value(r[2]).lower() in ("1", "true"),
            unescape_tshark_path(first_value(r[3])),
        )
        for r in rows
        if r[0]
    ]
    return build_lifetimes(events, {"5"}, {"6"})


def hash_smb2_file(tshark, pcap, stream, fid, first, last, max_bytes, filename=None):
    if not SMB2_FID_RE.match(fid):
        raise ValueError(f"Invalid SMB2 FID: {fid}")
    frame_cond = f"frame.number >= {int(first)}"
    if last is not None:
        frame_cond += f" && frame.number <= {int(last)}"

    operation = None
    chunks = []
    detected_name = filename

    # 1) SMB2 Write (cmd == 9)
    write_rows = fields(
        tshark,
        pcap,
        f"tcp.stream == {int(stream)} && smb2.fid == {fid} && smb2.cmd == 9 && "
        f"smb2.flags.response == 0 && data.data && {frame_cond}",
        ["frame.number", "smb2.file_offset", "smb2.write_length", "smb2.filename", "data.data"],
    )
    if write_rows:
        operation = "write"
        for frame, offset, length, fname, hex_data in write_rows:
            if not detected_name and fname:
                detected_name = unescape_tshark_path(first_value(fname))
            data = parse_hex_bytes(first_value(hex_data), max_bytes)
            offset_int = int(first_value(offset))
            if first_value(length) and len(data) != int(first_value(length)):
                raise ValueError(f"Invalid SMB2 write length at frame {frame}")
            chunks.append((offset_int, data, int(frame)))
    else:
        # 2) SMB2 Read (cmd == 8)
        req_rows = fields(
            tshark,
            pcap,
            f"tcp.stream == {int(stream)} && smb2.fid == {fid} && smb2.cmd == 8 && "
            f"smb2.flags.response == 0 && {frame_cond}",
            ["frame.number", "smb2.file_offset", "smb2.filename"],
        )
        offsets = {}
        for frame, offset, fname in req_rows:
            if frame and first_value(offset):
                offsets[int(frame)] = int(first_value(offset))
            if not detected_name and fname:
                detected_name = unescape_tshark_path(first_value(fname))
        resp_rows = fields(
            tshark,
            pcap,
            f"tcp.stream == {int(stream)} && smb2.fid == {fid} && smb2.cmd == 8 && "
            f"smb2.flags.response == 1 && data.data && {frame_cond}",
            ["frame.number", "smb2.response_to", "smb2.filename", "data.data"],
        )
        if resp_rows:
            operation = "read"
            for frame, resp_to, fname, hex_data in resp_rows:
                if not detected_name and fname:
                    detected_name = unescape_tshark_path(first_value(fname))
                req_id = int(first_value(resp_to)) if first_value(resp_to) else None
                if req_id not in offsets:
                    raise ValueError(f"Missing SMB2 read offset for response frame {frame}")
                data = parse_hex_bytes(first_value(hex_data), max_bytes)
                chunks.append((offsets[req_id], data, int(frame)))

    if not chunks:
        raise ValueError(f"No SMB2 file read/write data found for stream {stream}, FID {fid}")

    content, missing = reconstruct_chunks(chunks, max_bytes)
    return {
        "protocol": "SMB2",
        "operation": operation,
        "tcp_stream": int(stream),
        "fid": fid,
        "filename": detected_name,
        "first_data_frame": min(frame for _, _, frame in chunks),
        "last_data_frame": max(frame for _, _, frame in chunks),
        "chunk_count": len(chunks),
        "missing_in_observed_range": missing,
        **file_hashes(content),
    }


def discover_stream_files(tshark, pcap, stream, max_bytes):
    """지정한 TCP 스트림 내 모든 HTTP / SMB1 / SMB2 파일 전송을 탐지해 해시한다."""
    rows = fields(
        tshark,
        pcap,
        f"tcp.stream == {int(stream)} && "
        f"(http.file_data || smb.file_data || (smb2 && (smb2.cmd == 8 || smb2.cmd == 9) && data.data))",
        ["frame.number", "frame.protocols", "http.response.code", "http.request.method", "smb.fid", "smb2.fid"],
    )
    results = []
    seen_smb1 = set()
    smb1_cache = {}
    seen_smb2 = set()
    smb2_cache = {}

    for frame, protos, resp_code, req_method, smb1_fid_raw, smb2_fid_raw in rows:
        if not frame:
            continue
        proto_set = set(protos.split(":")) if protos else set()
        frame_num = int(frame)

        if "http" in proto_set:
            direction = "response" if first_value(resp_code) else "request"
            if direction == "request" and not first_value(req_method):
                continue
            results.append(hash_http_frame(tshark, pcap, frame_num, max_bytes, direction=direction))
        elif "smb" in proto_set and first_value(smb1_fid_raw):
            fid = first_value(smb1_fid_raw)
            if fid not in smb1_cache:
                smb1_cache[fid] = get_smb1_lifetimes(tshark, pcap, stream, fid)
            lt = select_lifetime(smb1_cache[fid], frame_num)
            key = (fid, lt["first"], lt["last"])
            if key not in seen_smb1:
                seen_smb1.add(key)
                results.append(
                    hash_smb1_file(tshark, pcap, stream, fid, lt["first"], lt["last"], max_bytes, lt["filename"])
                )
        elif "smb2" in proto_set and first_value(smb2_fid_raw):
            fid = first_value(smb2_fid_raw)
            if fid not in smb2_cache:
                smb2_cache[fid] = get_smb2_lifetimes(tshark, pcap, stream, fid)
            lt = select_lifetime(smb2_cache[fid], frame_num)
            key = (fid, lt["first"], lt["last"])
            if key not in seen_smb2:
                seen_smb2.add(key)
                results.append(
                    hash_smb2_file(tshark, pcap, stream, fid, lt["first"], lt["last"], max_bytes, lt["filename"])
                )

    return results


def inspect_frame(tshark, pcap, frame_number):
    rows = fields(
        tshark,
        pcap,
        f"frame.number == {int(frame_number)}",
        [
            "frame.number",
            "frame.protocols",
            "tcp.stream",
            "tcp.reassembled_in",
            "http.request.method",
            "http.response.code",
            "http.request_in",
            "http.response_in",
            "http.content_length",
            "http.transfer_encoding",
            "smb.fid",
            "smb2.fid",
        ],
    )
    if not rows:
        return None
    r = rows[0]
    return {
        "frame": int(r[0]),
        "protocols": r[1],
        "tcp_stream": int(first_value(r[2])) if first_value(r[2]) else None,
        "reassembled_in": int(first_value(r[3])) if first_value(r[3]) else None,
        "http_method": first_value(r[4]),
        "http_status": first_value(r[5]),
        "http_request_in": int(first_value(r[6])) if first_value(r[6]) else None,
        "http_response_in": int(first_value(r[7])) if first_value(r[7]) else None,
        "http_content_length": first_value(r[8]),
        "http_transfer_encoding": first_value(r[9]),
        "smb_fid": first_value(r[10]),
        "smb2_fid": first_value(r[11]),
    }


def hash_by_frame(tshark, pcap, frame_number, max_bytes):
    """임의의 프레임 번호에서 연관된 파일 전송을 찾아 메모리에서 해시한다."""
    info = inspect_frame(tshark, pcap, frame_number)
    if info is None:
        return {"input_frame": frame_number, "error": f"Frame {frame_number} not found in PCAP"}

    resolved_via = "direct"
    target = info
    proto_set = set(info["protocols"].split(":")) if info["protocols"] else set()

    # 재조립되는 중간 TCP 세그먼트인 경우 최종 재조립 프레임으로 이동
    if not ({"http", "smb", "smb2"} & proto_set) and info["reassembled_in"]:
        next_info = inspect_frame(tshark, pcap, info["reassembled_in"])
        if next_info is not None:
            resolved_via = f"tcp.reassembled_in -> frame {info['reassembled_in']}"
            target = next_info
            proto_set = set(target["protocols"].split(":")) if target["protocols"] else set()

    files = []

    # 1) HTTP 직접 처리
    if "http" in proto_set:
        if target["http_status"]:
            files.append(hash_http_frame(tshark, pcap, target["frame"], max_bytes, direction="response"))
        elif target["http_method"]:
            # POST/PUT 등 요청 본문이 있는 경우 요청 본문 해시 시도
            has_req_body = bool(target["http_content_length"] or target["http_transfer_encoding"])
            if has_req_body:
                try:
                    files.append(hash_http_frame(tshark, pcap, target["frame"], max_bytes, direction="request"))
                except ValueError:
                    pass
            # 연결된 HTTP 응답 본문 해시
            if target["http_response_in"]:
                if not files:
                    resolved_via = f"http.response_in -> frame {target['http_response_in']}"
                try:
                    files.append(
                        hash_http_frame(tshark, pcap, target["http_response_in"], max_bytes, direction="response")
                    )
                except ValueError:
                    pass

    # 2) SMB1 직접 처리
    elif "smb" in proto_set and target["smb_fid"] and target["tcp_stream"] is not None:
        lifetimes = get_smb1_lifetimes(tshark, pcap, target["tcp_stream"], target["smb_fid"])
        lt = select_lifetime(lifetimes, target["frame"])
        try:
            files.append(
                hash_smb1_file(
                    tshark,
                    pcap,
                    target["tcp_stream"],
                    target["smb_fid"],
                    lt["first"],
                    lt["last"],
                    max_bytes,
                    lt["filename"],
                )
            )
        except ValueError:
            pass

    # 3) SMB2 직접 처리
    elif "smb2" in proto_set and target["smb2_fid"] and target["tcp_stream"] is not None:
        lifetimes = get_smb2_lifetimes(tshark, pcap, target["tcp_stream"], target["smb2_fid"])
        lt = select_lifetime(lifetimes, target["frame"])
        try:
            files.append(
                hash_smb2_file(
                    tshark,
                    pcap,
                    target["tcp_stream"],
                    target["smb2_fid"],
                    lt["first"],
                    lt["last"],
                    max_bytes,
                    lt["filename"],
                )
            )
        except ValueError:
            pass

    # 4) 폴백: TCP SYN/ACK 등 제어 패킷이거나 직접 페이로드가 없는 경우 동일 TCP 스트림 전체 탐색
    if not files and info["tcp_stream"] is not None:
        stream_files = discover_stream_files(tshark, pcap, info["tcp_stream"], max_bytes)
        if stream_files:
            resolved_via = f"tcp.stream == {info['tcp_stream']}"
            files.extend(stream_files)

    if not files:
        hint = f"protocols={info['protocols']}"
        if info["tcp_stream"] is not None:
            tls_rows = fields(
                tshark,
                pcap,
                f"tcp.stream == {info['tcp_stream']} && tls",
                ["frame.number"],
            )
            if tls_rows:
                hint += ", encrypted TLS stream"
        return {
            "input_frame": frame_number,
            "tcp_stream": info["tcp_stream"],
            "error": f"No extractable HTTP/SMB file transfer found ({hint})",
        }

    return {
        "input_frame": frame_number,
        "resolved_via": resolved_via,
        "files": files,
    }


def hash_all_files(tshark, pcap, max_bytes):
    """PCAP 전체에서 추출 가능한 모든 HTTP / SMB1 / SMB2 파일을 해시한다."""
    stream_rows = fields(
        tshark,
        pcap,
        "http.file_data || smb.file_data || (smb2 && (smb2.cmd == 8 || smb2.cmd == 9) && data.data)",
        ["tcp.stream"],
    )
    streams = sorted({int(first_value(r[0])) for r in stream_rows if first_value(r[0])})
    all_files = []
    for stream in streams:
        all_files.extend(discover_stream_files(tshark, pcap, stream, max_bytes))
    return all_files


def main():
    parser = argparse.ArgumentParser(
        description="PCAP 내 임의의 프레임 번호에서 연관된 파일(HTTP/SMB1/SMB2)을 메모리에서 해시합니다.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "frames",
        nargs="*",
        type=int,
        help="해시할 프레임 번호(들) (예: 825 5024 10430). 생략 시 기본 증거 프레임 사용",
    )
    parser.add_argument(
        "-f",
        "--frame",
        dest="opt_frames",
        type=int,
        nargs="+",
        action="extend",
        default=[],
        help="해시할 프레임 번호(들) 지정 (위치 인자와 동일)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="PCAP 전체에서 추출 가능한 모든 HTTP/SMB1/SMB2 파일 해시",
    )
    parser.add_argument("--pcap", type=Path, default=DEFAULT_PCAP, help="대상 PCAP 파일 경로")
    parser.add_argument("--tshark", default=default_tshark(), help="tshark 실행 파일 경로")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=32 * 1024 * 1024,
        help="메모리 재조립 최대 바이트 제한 (기본값: 32 MiB)",
    )
    args = parser.parse_args()

    if args.max_bytes <= 0:
        parser.error("--max-bytes must be positive")
    if not args.pcap.exists():
        parser.error(f"PCAP file not found: {args.pcap}")

    target_frames = list(args.frames) + list(args.opt_frames)
    if args.all and target_frames:
        parser.error("--all cannot be combined with specific frame numbers")

    if args.all:
        output = {
            "pcap": args.pcap.name,
            "mode": "all",
            "files": hash_all_files(args.tshark, args.pcap, args.max_bytes),
        }
    else:
        if not target_frames:
            target_frames = DEFAULT_FRAMES
        results = {}
        for frame in target_frames:
            if frame <= 0:
                parser.error(f"Frame number must be positive: {frame}")
            results[f"frame_{frame}"] = hash_by_frame(args.tshark, args.pcap, frame, args.max_bytes)
        output = {
            "pcap": args.pcap.name,
            "results": results,
        }

    print(json.dumps(output, indent=2, ensure_ascii=False))
    if not args.all and all("error" in item for item in output["results"].values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
