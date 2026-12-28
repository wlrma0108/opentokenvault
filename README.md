# OpenTokenVault (OTV)

[![CI](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml/badge.svg)](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.89%2B-orange)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

**금융권 내부망에서 외부 LLM으로 나가는 요청을 검사하는 반출 통제 프록시입니다.** 고객정보와 비밀정보를 지우고,
검사할 수 없는 요청은 막고, 무엇을 보냈는지 조작이 드러나는 기록을 남깁니다. 앱은 `base_url`만 바꾸면 됩니다.

> **In English.** A drop-in Rust egress proxy between a bank's internal network
> and LLM APIs. It masks Korean identifiers (resident registration, passport,
> driver's licence, business, card, account and phone numbers, e-mails,
> addresses, names) and credentials in the URL, headers and body, turns PDF
> attachments into masked text, and refuses what it cannot inspect. Every
> request leaves a hash-chained, Ed25519-signed audit entry with counts and
> no content. Accuracy is reported on third-party data only, including where
> OTV loses to Microsoft Presidio: [RESULTS.md](bench/external/RESULTS.md),
> [critique.md](docs/critique.md).

## 왜 필요한가

2026년 4월 20일부터 금융회사는 내부 업무망에서 SaaS를 별도 심사 없이 쓸 수 있습니다. 다만
[고유식별정보나 개인신용정보를 처리하면 이 예외를 받지 못합니다](https://www.fsc.go.kr/no010101/86745).
생성형 AI는 아직 규제 샌드박스나 [시범 테스트](https://byline.network/2026/10/1026-6/)를 거쳐야 하고, 전면 해제는
검토 단계입니다(2026년 10월 기준). 어느 길이든 "고객정보가 섞여 나가지 않는다"를 보이고 증명해야 합니다.

사람의 주의에 맡기면 섞여 나갑니다. OTV는 네트워크 길목에서 세 가지를 강제합니다.

1. **지운다.** 식별자와 비밀정보를 찾아 되돌릴 수 없는 표시로 바꿉니다.
2. **막는다.** 검사할 수 없는 요청은 내보내지 않습니다(fail-closed).
3. **남긴다.** 원문 없이 건수만 기록하고, 사후 조작은 검증에서 드러납니다.

## 동작 예시

```console
$ otv-proxy serve --upstream https://api.llm-vendor.example --audit-log audit.jsonl
$ curl localhost:8080/v1/messages -H 'content-type: application/json' \
    -d '{"messages":[{"role":"user","content":"고객 홍길동(900101-1234567), 카드 4111 1111 1111 1111 의 연체 내역을 요약해줘"}]}'
```

LLM이 받은 본문:

```json
{"messages":[{"role":"user","content":"고객 [REDACTED:NAME]([REDACTED:RRN]), 카드 [REDACTED:CARD] 의 연체 내역을 요약해줘"}]}
```

기록과 검증:

```console
$ otv-proxy verify-audit audit.jsonl
OK entries=1 files=1 head=f60d80c5…
$ sed -i 's/"rrn":1/"rrn":0/' audit.jsonl && otv-proxy verify-audit audit.jsonl
TAMPERED: line 1: chain broken: entry hash mismatch (content modified)   # exit 2
```

기간별 반출 내역은 내부감사나 반기 평가에 붙일 수 있는 문서로 뽑습니다.

```bash
otv-proxy report audit.jsonl --from 2026-07-01 --to 2026-12-31 --public-key audit.pub > 반출내역.md
```

## 무엇을 하나

```mermaid
flowchart LR
  App[내부 앱] -->|mTLS| P[검사]
  subgraph OTV
    P --> M[마스킹]
    P --> A[(감사로그: 해시체인 + 서명)]
  end
  P -->|검사 불가| X[차단]
  M -->|지운 요청만| U[외부 LLM]
  U -.답변.-> R[표시 복원, 선택]
  R -.-> App
```

| | |
|---|---|
| 찾는 것 | 주민·외국인등록번호, 여권, 운전면허, 사업자등록번호, 카드, 계좌, 전화, 이메일, 주소, 이름, API 키·비밀번호·개인키 |
| 보는 곳 | URL 경로·쿼리, 헤더, JSON(항목명을 문맥으로), 폼, 표(열 제목을 문맥으로), base64 첨부, PDF의 글자 |
| 우회 대응 | 전각 숫자, 유니코드 대시, 폭 없는 공백, 풀어 쓴 자모, JSON 이스케이프 |
| 막는 것 | 이미지, 스캔한 PDF, 압축·바이너리 본문, 깨진 JSON, 감사로그에 쓸 수 없을 때의 모든 요청 |
| 호출자 | 클라이언트 인증서(mTLS)로 확인하고 감사로그에 이름을 남김 |
| 답변 | `restore` 모드에서 `[REDACTED:NAME_1]` 같은 표시를 요청한 앱에게만 원문으로 되돌림(스트리밍 포함) |

각각을 어떻게, 왜 그렇게 만들었는지는 [docs/design.md](docs/design.md)에 있습니다.

## 빠른 시작

```bash
./examples/demo.sh                         # 1분 데모: 마스킹 → 감사로그 → 조작 탐지 → 앵커 검증
docker compose up --build                  # 프록시 + 에코 업스트림, :8080
echo "연락처 010-1234-5678" | cargo run -q -p otv-proxy -- scan
cargo run -p otv-proxy -- serve --upstream https://api.example.com --policy examples/policy.json
```

종류별 모드는 `redact`(기본), `partial`(일부 자리만 남김), `restore` 가운데 정합니다([예시](examples/policy.json)).
고유식별정보에는 `partial`을 쓸 수 없습니다.

```json
{"default": "redact", "overrides": {"name": "restore", "card_number": "partial"}}
```

모든 옵션은 `otv-proxy serve --help`에 있고, 옵션마다 `OTV_`로 시작하는 환경변수가 있습니다.

## 성능: 우리가 만들지 않은 데이터로만

[`bench/external`](bench/external)은 KLUE-NER(뉴스·위키·영화평, 인명 주석), NSMC(영화평 5만 건),
Faker `ko_KR`(주민번호·전화·카드·이메일·주소 값)로 OTV를 재고, 같은 데이터에서 Microsoft Presidio와
korean-pii를 비교합니다. 개발은 train 쪽으로만 하고, 숫자는 코드를 고정한 뒤 처음 만든 블라인드 세트에서
냈습니다. 자세한 절차와 판정은 [RESULTS.md](bench/external/RESULTS.md)에 있습니다.

| 재현율 (블라인드) | **OTV** | Presidio | korean-pii |
|---|---:|---:|---:|
| 주민등록번호 | **1.000** | 1.000 | 1.000 |
| 전화번호 (유선·070 포함) | **1.000** | 0.999 | 1.000 |
| 카드번호 | **0.908** | 0.720 | 0.669 |
| 여권번호 M·S (표기 없음 / 있음) | **1.000 / 1.000** | 1.000 / 1.000 | 0.000 / 1.000 |
| 운전면허번호, 구분자 있음 | **1.000** | 1.000 | 1.000 |
| └ 구분자 없음 (표기 없음 / 있음) | **0.002 / 1.000** | 1.000 / 1.000 | 0.000 / 0.000 |
| 사업자등록번호, 공개된 실제 번호 (표기 없음 / 있음) | **0.968 / 0.998** | 0.974 / 0.982 | 0.000 / 0.000 |
| 주소 | **1.000** | 0.574¹ | 0.000 |
| 인명 전체 (KLUE 주석 4,418개) | **0.387** | **0.603** | 0.000 |
| └ 한국식 이름 2,115개 | **0.639** | 0.625 | 0.000 |
| "고객 ○○○"처럼 역할 뒤의 이름 (Faker 2,000개)² | **0.977** | 0.465 | – |
| 인명 정밀도 | **0.958** | 0.848 | – |

¹ spaCy `LOCATION`(지명)을 주소로 본 값, 정밀도 0.285. ² 문장 틀 5개는 직접 썼습니다.

사람이 쓴 대화와 실제 금융 문답으로도 쟀습니다. 규칙은 절반(dev)만 보고 고쳤고, 숫자는 나머지 절반에서 냈습니다.

| 대화·문답 (OTV만) | 이전 | **지금** |
|---|---:|---:|
| 대화 속 계좌번호 재현율 ([KDPII](https://zenodo.org/records/16759166)) | 0.384 | **0.993** |
| 대화 속 카드번호 재현율 (KDPII, 대부분 검증번호가 틀린 가상 번호) | 0.108 | **0.949** |
| 대화 속 이름 정밀도 / 재현율 (KDPII) | 0.497 / 0.416 | **0.776 / 0.402** |
| 금융 문답에서 이름 정밀도 ([BC카드 Q&A](https://huggingface.co/datasets/BCCard/BCCard-Finance-Kor-QnA))³ | 0.116 | **0.807** |

³ 이 데이터에는 이름 정답이 없어 사람 이름 목록을 한 명이 판정했습니다.

전체 이름 재현율은 Presidio보다 낮습니다. 외국 인명과 문맥 없는 이름을 거의 못 잡습니다. 대신 정밀도와 속도가
높습니다(같은 데이터에서 수백 배). 절차, 오탐 판정, 표·JSON·PDF별 결과는
[RESULTS.md](bench/external/RESULTS.md)에 있습니다.

## 다른 도구와 비교

| | OTV | [Microsoft Presidio](https://presidio.dataprivacystack.org/supported_entities/) |
|---|---|---|
| 형태 | 코드 수정 없이 끼우는 HTTP 프록시 | 앱에서 호출하는 분석·익명화 라이브러리/서비스 |
| 한국 식별자 | 주민·외국인등록번호, 여권, 운전면허, 사업자등록번호, 카드, 계좌(문맥), 전화(휴대·유선·070), 주소, 이름(문맥) | `KR_RRN`, `KR_FRN`, `KR_PASSPORT`, `KR_DRIVER_LICENSE`, `KR_BRN` |
| 우회 표기(전각·대시·폭 없는 공백) | 정규화 후 탐지, CI로 재현율 검증 | 별도 보장 없음 |
| 검사 불가 요청 | 차단(fail-closed) | 호출하는 쪽이 결정 |
| 감사 | 해시체인 + 전자서명 + 외부 앵커 | 없음 |
| 이름 | 문맥 규칙 + 학습 사전·음절 모델: P 0.958 / R 0.387 (한국식 이름 0.639) | spaCy NER: P 0.848 / R 0.603 (한국식 0.625) |
| 주소 | 도로명·지번 규칙: P 0.995 / R 1.0 (Faker 주소) | 지명(LOCATION)만 |

Presidio는 외국 인명까지 포함한 이름 재현율이 훨씬 높습니다. OTV의 몫은 **반출 지점의 강제 통제**,
**우회 내성·감사 증거**, 그리고 정형 식별자·주소의 정확도와 속도입니다. 이름을 제대로 잡으려면 둘을 같이
쓰는 구성(OTV 뒤에 NER 사이드카)이 현실적인 답일 수 있습니다. 수치는 위
표에서 나왔습니다.

마스킹 프록시 자체는 새롭지 않습니다. LiteLLM에 붙는
[LLM Shield Proxy](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy)도 마스킹, 스트리밍 복원, 장애 시
차단을 제공합니다. OTV는 한국 고유식별정보와 점검에 바로 쓰는 반출 증거에 집중합니다.

## 하지 않는 것

1.0 전까지는 실험 단계입니다.

- 답변이 새로 만들어 낸 개인정보는 검사하지 않습니다.
- 외국 인명, 문맥 없는 이름, 이미지 속 글자, 한글로 풀어 쓴 숫자는 찾지 못합니다.
- 계좌번호는 "계좌", "입금" 같은 말이나 항목명이 곁에 있거나, 대화의 앞부분에서 계좌 이야기를 하고 있을 때만 찾습니다. 그런 말이 없으면 놓칩니다.
- 실제 금융권 데이터로 검증한 적이 없습니다. 운영 환경에 넣기 전에 비식별화한 로그로 재 보세요.

반론과 남은 약점은 [docs/critique.md](docs/critique.md)에, 취약점 제보 방법은 [SECURITY.md](SECURITY.md)에 있습니다.

## 운영과 배포

| 항목 | 제공 |
|---|---|
| 헬스체크 | `/_otv/healthz`(살아 있음), `/_otv/readyz`(감사로그를 쓸 수 있음, 아니면 503), 컨테이너용 `otv-proxy health`(distroless에 curl이 없어서) |
| 감사로그 파일 | 256 MiB마다 `<로그>.<번호>`로 나눔(`--audit-max-file`). 다 쓴 파일은 실행 중에 옮겨도 됨 |
| 메트릭 | `/_otv/metrics` (Prometheus): 전달 수, 사유별 차단 수, 종류별 마스킹 수, 도중에 끊긴 답, 업스트림 오류·대기 시간. 내용은 절대 포함하지 않음 |
| 로그 | stderr, `OTV_LOG_FORMAT=json`이면 한 줄에 JSON 하나 |
| 종료 | SIGTERM·Ctrl-C에 새 연결을 받지 않고 처리 중인 요청을 끝낸 뒤 종료(최대 300초, 신호를 한 번 더 보내면 바로) |
| 이미지 | distroless nonroot(uid 65532), 감사 볼륨 `/data` 소유권 설정, 의존성 레이어 캐시, `HEALTHCHECK` |
| CI | 이미지를 빌드해 실제로 띄우고 마스킹·메트릭·SIGTERM 종료·감사로그 검증까지 확인 |
| 공급망 | Dependabot(cargo, actions, docker), cargo-audit |

[`deploy/k8s/otv-proxy.yaml`](deploy/k8s/otv-proxy.yaml)은 배포 예시입니다. 핵심은 **NetworkPolicy**입니다.
앱 네임스페이스는 프록시와 DNS로만 나갈 수 있고, 프록시는 승인된 벤더 대역으로만 나갈 수 있습니다. 이 통제가
없으면 앱이 LLM API를 직접 호출해 프록시를 건너뛸 수 있습니다. 감사로그는 파일 하나에 한 writer만 쓰므로
Deployment 대신 StatefulSet으로 파드마다 볼륨을 두고, 각 파드의 head hash를 외부에 앵커링합니다.

## 금융 규제 관점 메모

법률 자문이 아니라 설계 근거입니다.

- **고유식별정보**(주민·외국인등록번호, 여권번호, 운전면허번호)는 부분 마스킹도 외부 반출을 허용하지 않습니다(위 정책 검증).
- **감사로그 보관**: 개인정보의 안전성 확보조치 기준 제8조는 접속기록을 1년 이상 보관하게 하고,
  고유식별정보·민감정보를 처리하거나 정보주체가 5만 명 이상이면 2년 이상 보관하게 합니다. 점검 주기는
  2025년 10월 31일 개정 이후 내부 관리계획으로 정하게 되어 있습니다(이전에는 월 1회 이상).
  `verify-audit --anchor`를 그 점검 절차에 넣는 것을 권장합니다.
- **마스킹 ≠ 익명처리**: OTV는 정형 식별자를 지울 뿐입니다. 이름·주소·자유서술 속 맥락으로 재식별될 수
  있으므로, 출력물을 익명정보로 간주하지 말고 하나의 기술적 보호조치로 다뤄야 합니다.

## 구성

| crate | 역할 |
|---|---|
| [`otv-core`](crates/otv-core) | 탐지, 마스킹, 복원, 감사로그 |
| [`otv-proxy`](crates/otv-proxy) | 프록시와 `scan`·`verify-audit`·`report` 명령 |
| [`otv-bench`](crates/otv-bench) | 회귀 방지용 합성 코퍼스 |

바뀐 내용은 [CHANGELOG.md](CHANGELOG.md)에 있습니다. 라이선스는 Apache-2.0입니다.
