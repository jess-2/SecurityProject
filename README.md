# SecurityProject

## 연구 주제
2018 UISGCON CTF 교육용 캡처를 사용하여 침해 증거를 찾아보고 자세히 조사한 뒤 이를 방지하기 위해 제로트러스트 아키텍처 관점에서 어떻게 할 수 있는지 조사한다.

## 실습 시작
1. `captures` 폴더에 있는 zip 파일을 압축해제하면 됩니다.
2. `captures/2018-10-01-UISGCON-CTF-pcap-2-of-2.pcap.zip`의 암호는 `infected_20181001`입니다.
3. `docs` 폴더에 `전체흐름.md`에서 각 역할군(A~E) 별로 해야할 지침들을 확인한 후 각 역할군 폴더에 작업물을 저장하면됩니다.
5. 연구가 완료되면 `main` 브랜치에 PR 보내시면 됩니다.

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


## 참고 영상
해당 패킷을 가지고 실습한 영상이 있으니 참고하시면 됩니다.
[Netresec — Video: TrickBot and ETERNALCHAMPION](https://www.netresec.com/?page=Blog&month=2019-01&post=Video-TrickBot-and-ETERNALCHAMPION)


