# SecurityProject

## 연구 주제
Emotet–TrickBot 감염 트래픽 분석을 통한 제로 트러스트 아키텍처의 필요성 연구

5인 팀 / Wireshark 기반 / 발표 30분. 2018 UISGCON CTF 교육용 캡처를 사용하여 침해 증거를 재현하고, 자원별 접근 통제의 필요성을 논증한다.

## 실습 시작
1. 격리된 VM에서 최신 Wireshark를 설치한다. 분석 중 외부 악성 주소에 접속하거나 파일을 추출·실행하지 않는다.
2. `captures/2018-10-01-UISGCON-CTF-pcap-2-of-2.pcap.zip`를 공식 사이트의 압축 암호 안내에 따라 해제한다. 암호는 저장소에 기록하지 않는다.
3. PCAP을 Wireshark에서 열고 시간 표시를 UTC로 통일한다. Statistics > Capture File Properties에서 프레임 수와 캡처 정보를 기록한다.
4. 각 담당 문서에 따라 조사하고 `results/TEMPLATE.md`를 본인 역할 폴더(`docs/A/`~`docs/E/`)에 복사해 결과를 작성한다. 분석 정리, 증거 이미지, 발표자료와 대본도 해당 개인 폴더에 모은다.
5. 팀 전체가 증거를 교차 검토하고 타임라인과 대응 정책을 통합한다.

## 역할 분담
| 담당 | 연구 범위 | 발표 |
|---|---|---:|
| A | [최초 유입 및 네트워크 환경](docs/A/01-Initial-Infection.md) | 5분 |
| B | [Emotet 및 TrickBot](docs/B/02-Emotet-TrickBot.md) | 6분 |
| C | [외부 통신과 정보 유출](docs/C/03-C2-Exfiltration.md) | 5분 |
| D | [횡적 이동](docs/D/04-Lateral-Movement.md) | 7분 |
| E | [DC 침해 및 제로 트러스트](docs/E/05-Zero-Trust.md) | 7분 |

- [전체 흐름](docs/전체흐름.md)
- [참고 자료 및 영상](docs/참고사항.md)
- [연구 결과 양식](results/TEMPLATE.md)

## 실습 파일 검증
- 첨부 원본 ZIP 크기: 14,120,488 bytes (공식 배포 페이지 기재 크기 14,120,524 bytes)
- 내부 PCAP 크기: 16,433,278 bytes (ZIP 메타데이터)
- ZIP 목록만 확인했다. 암호 해제 및 프레임 직접 검증은 하지 않았다.

## 참고 영상
[Netresec — Video: TrickBot and ETERNALCHAMPION](https://www.netresec.com/?page=Blog&month=2019-01&post=Video-TrickBot-and-ETERNALCHAMPION)

## 연구 원칙
공개 해설에 제시된 사건은 선행 분석 결과이며 직접 확인할 가설이다. 패킷만으로 전체 방화벽 정책, 실제 파일 실행, 사용자 신원 또는 제로 트러스트의 차단 효과를 확정하지 않는다. 악성 페이로드나 인증정보를 결과물에 복제하지 않는다. 저장소는 비공개를 권장하며 자료의 재배포 조건을 확인한다.
