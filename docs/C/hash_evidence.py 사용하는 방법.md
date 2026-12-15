# 사용법

powershell에서 'python .\docs\C\hash_evidence_memory.py [frame 번호]' 를 입력하면 해시값과 해당 해시값을 Virus Total에서 찾은 url이 나옵니다.

ex)

```powershell
python .\docs\C\hash_evidence_memory.py 1099
```

결과는 아래와 같이 나옵니다.

```
{
  "pcap": "2018-10-01-UISGCON-CTF-pcap-2-of-2.pcap",
  "results": {
    "frame_1099": {
      "input_frame": 1099,
      "resolved_via": "http.response_in -> frame 1226",
      "files": [
        {
          "protocol": "HTTP",
          "direction": "response",
          "tcp_stream": 58,
          "request_frame": 1099,
          "response_frame": 1226,
          "method": "GET",
          "host": "bsrcellular.com",
          "uri": "/zhm65KeNd/",
          "status_code": 200,
          "content_type": "application/octet-stream",
          "transfer_encoding": "chunked",
          "content_encoding": null,
          "filename": "LXHPYOi5j.exe",
          "complete": true,
          "bytes": 105984,
          "sha256": "0d7a4650cdc13d9217edb05f5b5c2c5528f8984dbbe3fbc85f4a48ae51846cc3",
          "md5": "2c7ca22cddb14abae542725231d7fac7",
          "magic_hex": "4d5a900003000000",
          "detected_type": "PE/MZ (Windows executable)",
          "starts_with_MZ": true,
          "virustotal_url": "https://www.virustotal.com/gui/file/0d7a4650cdc13d9217edb05f5b5c2c5528f8984dbbe3fbc85f4a48ae51846cc3"
        }
      ]
    }
  }
}
```