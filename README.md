# OpenTokenVault (OTV)

[![CI](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml/badge.svg)](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.89%2B-orange)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

**금융권 내부망 → 외부 LLM/SaaS 호출 사이에 두는 개인(신용)정보 마스킹 Egress 프록시**와,
그 밑을 받치는 Rust 토큰화 코어·위변조 탐지 감사로그입니다.

> A Rust egress proxy that strips Korean personal & financial identifiers
> (주민등록번호, card PAN, phone, e-mail) from requests before they reach
> external LLM / SaaS APIs, with a reversible AES-GCM tokenization vault and
> a hash-chained, tamper-evident audit log.

## 왜 필요한가

2026년부터 금융회사의 내부망에서 생성형 AI·SaaS 이용이 허용되는 방향으로 망분리 규제가
완화되었지만, 고객 개인신용정보를 외부로 그대로 보내도 된다는 뜻은 아닙니다. 가명처리한
데이터 반출도 자동으로 예외가 되지 않습니다. OTV는 애플리케이션 코드를 고치지 않고
`base_url`만 프록시로 바꾸면 다음을 보장하는 것을 목표로 합니다.

1. 외부로 나가는 요청 본문에 식별 가능한 원문이 남지 않는다 (기본값은 **비가역 마스킹**).
2. 검사할 수 없는 요청은 내보내지 않는다 (**fail-closed**).
3. 모든 반출 시도는 원문 없이 기록되고, 기록의 사후 조작은 검증으로 드러난다.

## 동작 예시

```console
$ otv-proxy serve --upstream https://api.llm-vendor.example --audit-log audit.jsonl
$ curl localhost:8080/v1/messages -H 'content-type: application/json' \
    -d '{"messages":[{"role":"user","content":"고객 900101-1234567, 카드 4111 1111 1111 1111, 010-1234-5678 의 연체 내역을 요약해줘"}]}'
```

업스트림이 실제로 받은 본문:

```json
{"messages":[{"content":"고객 [REDACTED:RRN], 카드 [REDACTED:CARD], [REDACTED:PHONE] 의 연체 내역을 요약해줘","role":"user"}]}
```

감사로그 (원문 없음, 건수만):

```json
{"seq":0,"ts":"2026-12-14T15:02:50.588Z","event":"egress","request_id":"0da95cac6e3cf934",
 "detail":{"body_kind":"json","masked":{"body":{"card_number":1,"phone":1,"rrn":1},"headers":{},"url":{}},"method":"POST","path":"/v1/messages",...},
 "prev_hash":"0000…0000","hash":"f60d80c5…4ec8"}
```

```console
$ otv-proxy verify-audit audit.jsonl
OK entries=1 head=f60d80c511966dfc06f9ed53f662f3a3aaef8adc94a4abf0ba5c7e75af7d4ec8
$ sed -i 's/"rrn":1/"rrn":0/' audit.jsonl && otv-proxy verify-audit audit.jsonl
TAMPERED: line 1: chain broken: entry hash mismatch (content modified)   # exit 2
```

## 구조

```mermaid
flowchart LR
  App[내부 애플리케이션] -->|HTTP| P[otv-proxy]
  subgraph OTV
    P --> D[detect: 탐지+검증]
    D --> M[mask: 정책 적용]
    M -.tokenize.-> V[(vault: AES-256-GCM<br/>envelope + DEK 회전)]
    P --> A[(audit: SHA-256 해시체인)]
  end
  P -->|마스킹된 본문만| U[외부 LLM / SaaS]
```

| crate | 역할 |
|---|---|
| [`otv-core`](crates/otv-core) | `detect` 탐지기, `mask` 정책 엔진, `vault` 가역 토큰화, `audit` 해시체인 로그 |
| [`otv-proxy`](crates/otv-proxy) | axum 기반 리버스 프록시, `scan`/`verify-audit` CLI |
| [`otv-bench`](crates/otv-bench) | 라벨링된 합성 코퍼스, 정밀도/재현율 측정, CI 회귀 기준 |

## 설계 결정

**탐지는 정규식 + 구조 검증.** 정규식 일치만으로는 오탐이 많아 다음을 확인합니다.

| 종류 | 검증 |
|---|---|
| 주민/외국인등록번호 | 실제 존재하는 생년월일(윤년 포함), 7번째 자리 1~8 |
| 카드번호 | 카드식 그룹 배치, 발급사 IIN·길이 표, Luhn |
| 휴대전화 | 010/011/016~019, `+82` 국제 표기 |
| 이메일 | local@domain.tld |

2020년 10월 이후 발급된 주민등록번호는 뒷자리가 임의번호라 기존 체크섬이 맞지 않습니다.
체크섬으로 거르면 최근 발급 번호를 놓치므로 필터로 쓰지 않고 참고 함수로만 제공합니다.
카드번호는 숫자 그룹 단위로 범위를 잡아 `900101-1234567 4111…`처럼 붙어 있는 번호를
하나로 삼키거나, 20자리 참조번호 안의 일부를 카드로 오인하지 않게 했습니다.

**유니코드 우회 차단.** LLM은 `900101–1234567`(en dash), `９００１０１－１２３４５６７`(전각),
`9001`과 `01` 사이에 폭 없는 공백(U+200B)을 넣은 번호를 모두 같은 번호로 읽습니다. 그래서 탐지 전에 전각 문자를 ASCII로,
모든 유니코드 대시를 `-`로, 특수 공백을 일반 공백으로 바꾸고 보이지 않는 문자는 지운 뒤 매칭합니다.
찾은 위치는 원문 바이트 범위로 되돌려 마스킹하므로 숨은 문자도 함께 지워집니다. 정규화할 게 없는
입력(한글 포함 대부분)은 복사 없이 그대로 씁니다.

**기본은 비가역 마스킹.** `redact`(기본) · `partial`(`****-****-****-1111`) ·
`tokenize` 세 모드가 있고, 외부로 가역 토큰을 내보내는 `tokenize`는 명시적으로 켜야 합니다.

**FPE 대신 랜덤 볼트 토큰.** 카드번호에 BIN과 끝 4자리를 보존하는 FF1 형식보존암호화를 쓰면
암호화 대상이 가운데 6자리(8자리 BIN이면 4자리)뿐이라 NIST SP 800-38G Rev.1의 최소 도메인
요건(radix^minlen ≥ 10⁶)에 겨우 걸치거나 미달하고, 보존된 자리는 그대로 노출됩니다. OTV는 값과 무관한 96비트 랜덤 토큰을
발급하고 원문은 볼트에 암호화해 둡니다.

**볼트 암호화.**
- AES-256-GCM, 토큰 문자열을 AAD로 묶어 암호문을 다른 토큰에 옮겨 붙이는 공격을 막습니다.
- DEK는 생성 즉시 KEK로 래핑(envelope). MVP에서는 KEK를 메모리 키로 두고 `Kek` 타입으로 경계를 분리했습니다.
- 랜덤 96비트 nonce의 GCM 키당 안전 한도(2³²)보다 충분히 낮은 **2³⁰회 사용 시 DEK 자동 회전**, 이전 DEK는 복호화용으로 유지.
- 동일 값은 동일 토큰(조인 유지)이 되도록 별도 키의 HMAC-SHA256 blind index로 조회. 원문 해시는 저장하지 않습니다.
- 키 메모리는 `zeroize`로 해제 시 소거.

**감사로그.** JSON Lines, 각 항목의 `hash = SHA-256(hash 필드를 뺀 정규화 JSON)`,
`prev_hash`로 연결. 중간 수정·삭제·순서 변경을 검출하고, 체인이 깨진 로그에는 이어 쓰기를
거부합니다. 꼬리 절단이나 로그 전체를 새로 만드는 위조는 파일만으로 알 수 없으므로, head hash를
주기적으로 외부(WORM 스토리지, 티켓 등)에 기록해 두고 `verify-audit --anchor <hash>`로 확인합니다.
앵커로 기록한 항목이 체인에서 사라졌으면 실패합니다. 한 파일에는 한 프로세스만 쓰도록 배타적 잠금을 걸고,
쓰기가 한 번 실패하면(찢어진 줄이 남았을 수 있음) 다시 열어 검증하기 전까지 추가 기록을 거부합니다.
Merkle 체크포인트와 포함 증명이 다음 단계입니다.

**검사 범위는 본문만이 아닙니다.** 개인정보는 `/customers/900101-1234567`처럼 URL 경로에도,
`?mail=hong%40bank.kr`처럼 인코딩된 쿼리에도, `X-Customer-Phone` 같은 사용자 정의 헤더에도 실립니다.
OTV는 다음을 모두 검사합니다.

| 위치 | 처리 |
|---|---|
| URL 경로 | 세그먼트별 percent-decode 후 마스킹, 바뀐 세그먼트만 다시 인코딩 |
| 쿼리 | 파라미터 값별 form-decode 후 마스킹, 아무것도 없으면 원문 그대로 |
| 헤더 | 값 마스킹. `Authorization`, `Cookie`, `X-Api-Key` 같은 자격증명은 건드리지 않음 |
| 본문(JSON) | 문자열 값, **객체 키**, **숫자 값**(`4111111111111111`을 숫자로 보낸 경우)까지 재귀로. 마스킹된 키가 겹치면 `#2`를 붙여 보존 |
| 본문(form) | `application/x-www-form-urlencoded`는 디코딩 후 이름·값 마스킹(`hong%40bank.kr`도 탐지) |
| 본문(기타 텍스트) | 텍스트 전체 |

**Fail-closed 프록시.** 검사할 수 없는 것은 내보내지 않습니다.

| 상황 | 응답 |
|---|---|
| UTF-8이 아닌 본문(바이너리, 압축) | `415` + 차단 기록 |
| 보이는 ASCII가 아닌 헤더 값 | `400` + 차단 기록 |
| JSON이라 했는데 파싱 불가(깨진 JSON, 중첩 깊이 초과) | `400` + 차단 기록. `\u0039…` 이스케이프 속 번호를 텍스트 매칭이 못 보기 때문 |
| 본문 크기 초과 | `413` |
| 감사로그 쓰기 실패 | `503`, 업스트림 호출 안 함 |
| 업스트림의 3xx 리다이렉트 | 따라가지 않고 그대로 반환(다른 호스트로 튕겨 보내기 방지) |

업스트림 호출은 연결 10초, 전체 300초(`OTV_TIMEOUT_SECS`) 제한이 있고, 감사로그의 경로는
마스킹된 값만, 쿼리스트링은 아예 남기지 않습니다.

## 탐지 성능 벤치마크

[`otv-bench`](crates/otv-bench)는 고정 시드로 라벨링된 합성 코퍼스(26,000문장, 약 1.4 MB)를 만들어
종류별 정밀도·재현율을 잽니다. 정답 위치와 종류가 정확히 일치해야 TP로 칩니다. 양성 4종과
**우회 표기** 1종(유니코드 대시, 전각, 폭 없는 공백, NBSP, `+82`) 외에 **까다로운 음성** 7종을
섞습니다: 날짜가 틀린 주민번호 형태, Luhn 실패 카드번호, 유선·대표번호, 은행 계좌번호, 20~24자리
주문번호, 임의의 13~19자리 참조번호, 날짜·금액·타임스탬프.

```console
$ cargo run --release -p otv-bench            # 클래스당 2,000건, seed 20261214
```

| kind | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| RRN | 4906 | 10 | 0 | 0.9980 | 1.0000 | 0.9990 |
| Card | 4262 | 30 | 0 | 0.9930 | 1.0000 | 0.9965 |
| Phone | 4572 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Email | 4260 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **micro avg** | 18000 | 40 | 0 | **0.9978** | **1.0000** | **0.9989** |

처리량은 단일 스레드 약 70 MiB/s입니다(CI 러너가 아니라 개발 컨테이너에서 측정).

**우회 표기 재현율 0 → 1.0.** 정규화를 넣기 전 탐지기는 우회 표기 2,000건을 **한 건도** 잡지 못했습니다
(전체 재현율 0.889). 정규화 후 2,000건을 모두 잡고, 오탐은 늘지 않았습니다.

**벤치마크로 고친 것.** 첫 측정에서 카드 탐지의 정밀도는 0.925, 재현율은 0.864였습니다.
`YYMMDD-NNNNNNN` 모양의 잘못된 주민번호와 `NNNN-NNN-NNNNNN` 계좌번호가 우연히 Luhn을 통과해 카드로
잡혔고, Mastercard 2-series(2221–2720)는 아예 놓쳤습니다. 카드 그룹 배치 규칙(4-4-4-4, Amex 4-6-5
등)과 발급사 IIN·길이 표를 넣어 카드 정밀도 0.9926, 재현율 1.0으로 올렸고, 위 음성 종류에서 나오던
오탐은 0건이 되었습니다.

**남은 오탐과 한계.** 남은 40건은 모두 구분자 없는 임의의 13~19자리 참조번호입니다. 구조만으로는
진짜 카드·주민번호와 구별할 수 없는 경우라, 주변 문맥(키워드) 점수화가 다음 과제입니다. 주민번호
체크섬으로 거르면 이 오탐은 줄지만 2020년 10월 이후 발급 번호를 놓치므로 쓰지 않았습니다. 코퍼스는
탐지 규칙을 아는 사람이 만든 합성 데이터라 재현율 1.0은 실제 데이터의 재현율을 보장하지 않습니다.
의미 있는 숫자는 까다로운 음성에서의 오탐 쪽입니다.

CI는 이 코퍼스에서 종류별 재현율 0.995, 정밀도 0.98, 우회 표기 재현율 0.995 아래로 떨어지거나 구조적
음성에서 오탐이 한 건이라도 나오면 실패합니다(`crates/otv-bench/tests/regression.rs`).

## 위협 모델 (MVP 범위)

| 위협 | 대응 |
|---|---|
| 개발자가 고객정보를 프롬프트에 그대로 넣음 | 본문 전체 재귀 마스킹(키·숫자 포함) |
| 전각·유니코드 대시·폭 없는 공백으로 정규식 우회 | 매칭 전 정규화, 원문 범위로 마스킹 |
| 깊은 중첩 JSON + `\u` 이스케이프로 파서 우회 | 파싱 불가 JSON 차단 |
| 경로·쿼리·헤더에 식별자를 실어 우회 | URL·헤더 디코딩 후 마스킹 |
| 바이너리/압축 본문, 이상한 헤더 바이트로 우회 | 검사 불가 요청 차단 |
| 업스트림 리다이렉트로 다른 호스트에 전달 | 리다이렉트 미추적 |
| 사고 후 로그 조작 | 해시체인 검증, 깨진 체인에 append 거부 |
| 두 프로세스가 같은 로그에 기록해 체인이 갈라짐 | 배타적 파일 잠금, 쓰기 실패 후 추가 기록 거부, 권한 0600 |
| 로그 꼬리 절단·전체 재작성 | 외부 앵커 대조(`--anchor`) |
| 볼트 암호문 교체·변조 | GCM 인증 + 토큰 AAD 바인딩 |
| 볼트 유출 시 토큰↔원문 추측 | 랜덤 토큰, 키드 blind index |

범위 밖(로드맵): 응답 본문 검사, 이름·주소 같은 비정형 PII(NER), 계좌번호(은행별 형식),
TLS 가로채기 방식 forward proxy, KMS/HSM 연동, 볼트 영속화. 데모에서 보듯 이름 "홍길동"은 아직
지워지지 않습니다. 취약점 제보는 [SECURITY.md](SECURITY.md)를 보세요.

## 빠른 시작

```bash
./examples/demo.sh                         # 1분 데모: 마스킹 → 감사로그 → 조작 탐지 → 앵커 검증
docker compose up --build                  # 프록시 + 에코 업스트림, :8080
cargo test --workspace                     # 단위·E2E·벤치 회귀 테스트
echo "연락처 010-1234-5678" | cargo run -q -p otv-proxy -- scan --mode partial
cargo run -p otv-proxy -- serve --upstream https://api.example.com --policy examples/policy.json
```

종류별 모드는 JSON 정책 파일로 정합니다([예시](examples/policy.json)).

```json
{"default": "redact", "overrides": {"card_number": "partial", "email": "partial"}}
```

환경변수: `OTV_LISTEN`, `OTV_UPSTREAM`, `OTV_AUDIT_LOG`, `OTV_MODE`, `OTV_POLICY`,
`OTV_MAX_BODY`, `OTV_TIMEOUT_SECS`.

## 로드맵

- [x] URL 경로·쿼리·헤더 검사, 리다이렉트 차단, 정책 파일, 외부 앵커 검증
- [ ] 토큰 재식별(rehydration): LLM 응답 속 토큰을 내부 호출자에게만 원문으로 복원
- [ ] Merkle 체크포인트 + 포함 증명
- [ ] Cedar 정책(kind·목적·호출자별 모드, 역토큰화 권한)
- [ ] KMS/HSM `KeyProvider` 트레이트, 볼트 영속화(PostgreSQL)
- [ ] 이름·주소 탐지(사전 + 문맥), 응답 스트림(SSE) 검사
- [x] 탐지 벤치마크(정밀도/재현율) + CI 회귀 기준
- [ ] 문맥 키워드 점수화로 참조번호 오탐 감소
- [ ] 계좌번호·여권·운전면허 탐지기
- [ ] 키 교체 시 재토큰화 배치

## License

Apache-2.0
