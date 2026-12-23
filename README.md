# OpenTokenVault (OTV)

[![CI](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml/badge.svg)](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.89%2B-orange)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

**금융권 내부망 → 외부 LLM/SaaS 호출 사이에 두는 개인(신용)정보 마스킹 Egress 프록시**와,
그 밑을 받치는 Rust 토큰화 코어·위변조 탐지 감사로그입니다.

> **In English.** A drop-in Rust egress proxy for Korean financial institutions
> that now may call LLM/SaaS APIs from internal networks. It strips resident
> registration numbers, card PANs, bank account numbers, phone numbers,
> e-mails, street addresses and (context-backed) personal names from the URL, headers and body before a request leaves, refuses what
> it cannot inspect (fail-closed), resists Unicode look-alike evasion
> (fullwidth digits, en dashes, zero-width spaces), and writes a hash-chained,
> externally anchorable audit log that contains counts, never content.
> Detection quality is gated in CI on a self-made 28k-sentence corpus and,
> more importantly, measured on third-party data (KLUE-NER, NSMC, Faker ko_KR)
> against Microsoft Presidio and korean-pii, including where OTV loses
> (person-name recall). See [bench/external/RESULTS.md](bench/external/RESULTS.md)
> and the self-critique in [docs/critique.md](docs/critique.md).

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
| 여권번호 | 종류 문자 + 숫자 8자리(`M12345678`) 또는 2021년 이후 형식(`M123A4567`). M·S는 단독으로, 드문 종류(R·O·D·G)는 "여권" 표기가 앞에 있을 때만 |
| 운전면허번호 | `11-20-123456-01` 배치와 지역 코드 11~28. 구분자가 없으면 "면허" 표기가 앞에 있을 때만(시각 `YYYYMMDDhhmm`과 구별할 수 없음). 옛 형식 `서울 12-123456-01`도 |
| 사업자등록번호 | `120-81-57465` 배치와 검증번호. 앞에 "사업자" 표기가 있으면 검증번호가 틀려도, 구분자가 없어도 |
| 카드번호 | 카드식 그룹 배치, 발급사 IIN·길이 표, Luhn |
| 휴대전화 | 010/011/016~019, `+82` 국제 표기 |
| 이메일 | local@domain.tld. 숫자가 섞인 주소(`01012345678@x.kr`)도 주소 전체를 하나로 |
| 비밀정보 | API 키·토큰 접두어(`AKIA…`, `ghp_…`, `sk-ant-…` 등 약 80종)와 JWT, PEM 개인키 전체, URL 속 비밀번호, 항목명 뒤의 값(`DB_PASSWORD=`, `"apiKey":`, `비밀번호는`). 항목명만으로는 부족하고 값의 모양도 본다. `password = get_password()` 같은 코드는 남긴다 |
| 계좌번호 | 10~14자리, 대시로 나뉜 1~4개 숫자 묶음. **앞 24자 안에 금융 키워드**(계좌, 입금, 이체, 은행명, account 등)가 있고 그 사이에 다른 숫자가 없을 때만 |

계좌번호는 은행마다 형식이 달라 숫자 모양만으로는 주문번호·참조번호와 구별할 수 없습니다. 그래서
문맥 키워드를 필수로 둡니다. 정규식이 길게 잡은 가짜 후보를 버리면 한 글자 뒤부터 다시 찾고, 숫자
묶음 단위로만 범위를 잡습니다. 이렇게 해야 겹쳐 시작하는 진짜 번호를 놓치지 않습니다.

2020년 10월 이후 발급된 주민등록번호는 뒷자리가 임의번호라 기존 체크섬이 맞지 않습니다.
체크섬으로 거르면 최근 발급 번호를 놓치므로 필터로 쓰지 않고 참고 함수로만 제공합니다.
카드번호는 숫자 그룹 단위로 범위를 잡아 `900101-1234567 4111…`처럼 붙어 있는 번호를
하나로 삼키거나, 20자리 참조번호 안의 일부를 카드로 오인하지 않게 했습니다.

**유니코드 우회 차단.** LLM은 `900101–1234567`(en dash), `９００１０１－１２３４５６７`(전각),
`9001`과 `01` 사이에 폭 없는 공백(U+200B)을 넣은 번호를 모두 같은 번호로 읽습니다. 그래서 탐지 전에 전각 문자를 ASCII로,
모든 유니코드 대시를 `-`로, 특수 공백을 일반 공백으로 바꾸고 보이지 않는 문자는 지운 뒤 매칭합니다.
macOS에서 자모로 풀린 한글은 다시 합치고, 문자열 속 `\ud64d` 같은 JSON 이스케이프(도구 호출 인자, JSONL)는 풀어서 읽습니다.
찾은 위치는 원문 바이트 범위로 되돌려 마스킹하므로 숨은 문자도 함께 지워집니다. 정규화할 게 없는
입력(한글 포함 대부분)은 복사 없이 그대로 씁니다.

**고유식별정보는 부분 마스킹 금지.** 주민·외국인등록번호, 여권번호, 운전면허번호가 대상입니다. `900101-1******`은 화면 표시용으로 흔하지만 생년월일과 성별이
그대로 남습니다. 외부 반출 경로에서는 `partial`을 정책으로 지정하면 기동을 거부하고(`--mode partial`은
이 종류들만 자동으로 `redact`), `redact`나 `tokenize`만 허용합니다.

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
검증은 해석한 값의 해시와 함께 줄의 바이트가 로그가 쓰는 형식 그대로인지도 봅니다. 모르는 필드나 중복 키를 끼워
넣으면 실패합니다. 정전 등으로 마지막 줄이 쓰다 끊겼으면 다시 켤 때 그 조각만 `<로그>.torn-<n>`으로 옮기고
`log_recovered`를 기록합니다.

**감사로그 서명.** 해시체인만 있으면 파일을 쓸 수 있는 사람이 로그를 통째로 다시 만들 수 있고, 따로 보관한 head
hash가 있어야만 드러납니다. `--audit-key`를 주면 항목마다 Ed25519 서명을 붙입니다. 개인키가 없는 사람의 재작성은
공개키만으로 드러납니다.

```bash
openssl genpkey -algorithm ed25519 -out audit.key          # 프록시만 읽을 수 있게 보관
openssl pkey -in audit.key -pubout -out audit.pub          # 감사자에게 전달
otv-proxy serve --audit-key audit.key ...
otv-proxy verify-audit audit.jsonl --public-key audit.pub  # 서명이 없거나 다른 키면 exit 2
```

두 가지는 서명으로 막지 못합니다. 프록시 호스트의 root는 개인키를 읽을 수 있습니다. 뒤쪽 항목을 잘라낸 로그는 남은
서명이 모두 유효하므로 여전히 앵커가 필요합니다. 한 파일에 서명한 항목과 안 한 항목, 다른 키의 항목을 섞지 않도록
서명을 켜거나 키를 바꿀 때는 새 파일로 시작해야 합니다.

**검사 범위는 본문만이 아닙니다.** 개인정보는 `/customers/900101-1234567`처럼 URL 경로에도,
`?mail=hong%40bank.kr`처럼 인코딩된 쿼리에도, `X-Customer-Phone` 같은 사용자 정의 헤더에도 실립니다.
OTV는 다음을 모두 검사합니다.

| 위치 | 처리 |
|---|---|
| URL 경로 | 세그먼트별 percent-decode 후 마스킹, 바뀐 세그먼트만 다시 인코딩 |
| 쿼리 | 파라미터 값별 form-decode 후 마스킹, 아무것도 없으면 원문 그대로 |
| 헤더 | 값 마스킹. `Authorization`, `Cookie`, `X-Api-Key` 같은 자격증명은 건드리지 않음 |
| 본문(JSON) | 문자열 값, **객체 키**, **숫자 값**(`4111111111111111`을 숫자로 보낸 경우)까지 재귀로. 마스킹된 키가 겹치면 `#2`를 붙여 보존 |
| JSON 필드 이름 | 값의 문맥으로 사용. `{"customerName": "홍길동"}`, `{"계좌번호": 110123456789}`처럼 값만 봐서는 알 수 없는 정보도 마스킹 |
| 본문(form) | `application/x-www-form-urlencoded`는 디코딩 후 이름·값 마스킹(`hong%40bank.kr`도 탐지) |
| 본문(기타 텍스트) | 텍스트 전체 |
| base64 첨부와 `data:` URL | 쿼리와 본문 어디에 있든 디코딩해서 검사. 텍스트면 마스킹 후 다시 인코딩하고, 이미지·PDF처럼 텍스트가 아니면 차단 |

LLM API는 첨부 파일을 JSON 안의 base64 문자열로 받습니다. 이 문자열을 그대로 두면 안에 든 주민번호가 검사
없이 나갑니다. 필드 이름으로 첨부임을 알 수 있는 값뿐 아니라 문장 속 base64도 디코딩합니다. 이미지 입력이
꼭 필요하면 `--allow-binary-attachments`로 열 수 있고, 검사하지 못한 건수는 감사로그의
`encoded.uninspected`에 남습니다. 모델이 발급해 되돌려 받는 `signature`, `encrypted_content` 같은 값은
바꾸면 요청이 깨지므로 통과시키고 같은 항목에 셉니다. 16진수 인코딩과 이미지 속 글자는 검사하지 않습니다.

**Fail-closed 프록시.** 검사할 수 없는 것은 내보내지 않습니다.

| 상황 | 응답 |
|---|---|
| UTF-8이 아닌 본문(바이너리, 압축) | `415` + 차단 기록 |
| 텍스트로 디코딩되지 않는 base64 첨부(이미지, PDF, EUC-KR 문서) | `415` + 차단 기록. `--allow-binary-attachments`로 해제 가능 |
| 보이는 ASCII가 아닌 헤더 값 | `400` + 차단 기록 |
| JSON이라 했는데 파싱 불가(깨진 JSON, 중첩 깊이 초과) | `400` + 차단 기록. `\u0039…` 이스케이프 속 번호를 텍스트 매칭이 못 보기 때문 |
| 본문 크기 초과 | `413` |
| 감사로그 쓰기 실패 | `503`, 업스트림 호출 안 함 |
| 업스트림의 3xx 리다이렉트 | 따라가지 않고 그대로 반환(다른 호스트로 튕겨 보내기 방지) |

**내부 구간 TLS와 호출자 인증.** 앱에서 프록시까지는 마스킹 **전** 원문이 오가는 구간입니다. 그래서 다른 호스트에서
접속할 수 있는 주소로는 평문 HTTP를 열지 않습니다. 서비스 메시처럼 이 구간을 이미 암호화하는 것이 있을 때만
`--allow-plaintext`로 엽니다.

```bash
otv-proxy serve --listen 0.0.0.0:8443 --upstream https://api.example.com \
  --tls-cert server.pem --tls-key server.key --tls-client-ca apps-ca.pem
```

`--tls-client-ca`를 주면 앱도 인증서를 내야 하고(mTLS), 감사로그의 모든 항목에 호출한 앱이 남습니다.

| 호출자 | 처리 |
|---|---|
| 지정한 CA가 서명한 인증서 | 전달. `caller`에 이름(SAN의 DNS·URI, 없으면 CN)과 인증서 SHA-256 기록 |
| 인증서 없음 | `401` + 차단 기록. 헬스체크만 예외(쿠버네티스 프로브는 인증서를 낼 수 없음) |
| 다른 CA의 인증서, 만료된 인증서 | TLS 핸드셰이크 실패, 경고 로그 |

인증서는 시작할 때 읽으므로 갱신하면 다시 띄워야 합니다. 폐기 목록(CRL)은 확인하지 않으니 짧은 유효기간의
인증서를 쓰세요. CA가 서명한 앱은 모두 허용하며, 앱별 정책은 아직 없습니다.

업스트림 호출은 연결 10초, 전체 300초(`OTV_TIMEOUT_SECS`) 제한이 있고, 감사로그의 경로는
마스킹된 값만, 쿼리스트링은 아예 남기지 않습니다.

## 탐지 성능 벤치마크

[`otv-bench`](crates/otv-bench)는 고정 시드로 라벨링된 합성 코퍼스(28,000문장, 약 1.5 MB)를 만들어
종류별 정밀도·재현율을 잽니다. 정답 위치와 종류가 정확히 일치해야 TP로 칩니다. 양성 5종(계좌번호는
키워드 문맥과 함께)과 **우회 표기** 1종(유니코드 대시, 전각, 폭 없는 공백, NBSP, `+82`) 외에
**까다로운 음성** 7종을 섞습니다: 날짜가 틀린 주민번호 형태, Luhn 실패 카드번호, 유선·대표번호,
키워드 없는 계좌번호 모양 숫자, 20~24자리 주문번호, 임의의 13~19자리 참조번호, 날짜·금액·타임스탬프.

```console
$ cargo run --release -p otv-bench            # 클래스당 2,000건, seed 20261214
```

| kind | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| RRN | 4931 | 6 | 0 | 0.9988 | 1.0000 | 0.9994 |
| Card | 4258 | 26 | 0 | 0.9939 | 1.0000 | 0.9970 |
| Phone | 4537 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Email | 4274 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Account | 4000 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **micro avg** | 22000 | 32 | 0 | **0.9985** | **1.0000** | **0.9993** |

처리량은 단일 스레드 약 47 MiB/s입니다(개발 컨테이너에서 측정). 이름·주소 탐지를 처음 넣었을 때 32 MiB/s까지
떨어졌다가, 숫자 묶음 스캔을 한 번으로 합쳐 탐지 결과를 바꾸지 않고 되돌렸습니다.

> **이 표를 그대로 믿으면 안 됩니다.** 탐지 규칙을 만든 사람이 만든 코퍼스라 재현율 1.0은 "우리가 상상한
> 형식은 다 잡는다"는 뜻일 뿐입니다. 실제로 외부 데이터에서는 아래처럼 크게 달랐습니다. 이 코퍼스는 이제
> 회귀 방지(CI 게이트) 용도로만 씁니다.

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

### 외부 데이터 검증 (우리가 만들지 않은 데이터)

[`bench/external`](bench/external)은 KLUE-NER(뉴스·위키·영화평, 인명 주석), NSMC(영화평 5만 건),
Faker `ko_KR`(주민번호·전화·카드·이메일·주소 값)로 OTV를 재고, 같은 데이터에서 Microsoft Presidio와
korean-pii를 비교합니다. 개발은 train 쪽으로만 하고, 숫자는 코드를 고정한 뒤 처음 만든 블라인드 세트에서
냈습니다. 자세한 절차와 판정은 [RESULTS.md](bench/external/RESULTS.md)에 있습니다.

| 재현율 (블라인드) | OTV 보완 전 | **OTV 보완 후** | Presidio | korean-pii |
|---|---:|---:|---:|---:|
| 주민등록번호 | 1.000 | **1.000** | 1.000 | 1.000 |
| 전화번호 (유선·070 포함) | **0.247** | **1.000** | 0.999 | 1.000 |
| 카드번호 | 0.762 | **0.908** | 0.720 | 0.669 |
| 여권번호 M·S (표기 없음 / 있음) | 0.000 | **1.000 / 1.000** | 1.000 / 1.000 | 0.000 / 1.000 |
| 운전면허번호, 구분자 있음 | 0.000 | **1.000** | 1.000 | 1.000 |
| └ 구분자 없음 (표기 없음 / 있음) | 0.000 | **0.002 / 1.000** | 1.000 / 1.000 | 0.000 / 0.000 |
| 사업자등록번호, 공개된 실제 번호 (표기 없음 / 있음) | 0.000 | **0.968 / 0.998** | 0.974 / 0.982 | 0.000 / 0.000 |
| 주소 | **0.000** | **1.000** | 0.574¹ | 0.000 |
| 인명 전체 (KLUE 주석 4,418개) | **0.000** | **0.396** | **0.603** | 0.000 |
| └ 한국식 이름 2,115개 | 0.000 | **0.652** | 0.625 | 0.000 |
| "고객 ○○○"처럼 역할 뒤의 이름 (Faker 2,000개)² | – | **0.980** | 0.465 | – |
| 인명 정밀도 | – | **0.922** | 0.848 | – |

¹ spaCy `LOCATION`(지명)을 주소로 본 값, 정밀도 0.285. ² 문장 틀 5개는 직접 썼습니다.

- 자체 벤치의 "재현율 1.0"은 외부 데이터에서 무너졌습니다. 유선전화를 음성으로 분류한 것부터 숫자를 좋게
  만드는 정의였습니다. 지금은 유선·070·050x도 잡습니다.
- 이름은 문맥 규칙(레이블·호칭·직함·나이)에 KLUE train에서 자동으로 배운 이름 사전·음절 모델·앞 단어를
  더한 것입니다. **한국식 이름에서는 Presidio보다 조금 높지만(0.652 vs 0.625), 전체 재현율은 여전히 낮습니다**
  (0.396 vs 0.603). 외국 인명·그룹명·영문 이니셜을 거의 못 잡기 때문입니다.
- 실제 사용자 글(NSMC 5만 건)에서 OTV가 잡은 5건은 모두 리뷰에 남긴 실제 메일·주소였고 오탐은
  0건이었습니다. Presidio는 전화번호 오탐 8건, 면허·사업자번호 오탐 6건을 냈습니다. 표기 없는 12자리 숫자까지 면허로
  보는 대신 `201412170703` 같은 시각도 잡기 때문입니다. OTV는 이 경우 "면허" 표기를 요구합니다.
- Presidio(spaCy)보다 약 1,000배 빠릅니다. 이름·주소를 넣으며 생긴 속도 저하(46 → 32 MiB/s)는 2차 작업에서
  결과를 바꾸지 않고 47 MiB/s로 되돌렸습니다.

남은 약점과 반론은 [docs/critique.md](docs/critique.md)에 모았습니다.

**속성 기반 테스트.** 예제 테스트와 별개로 [proptest](crates/otv-core/tests/robustness.rs)가 숫자,
구분자, 전각·보이지 않는 문자, 한글, 이모지를 무작위로 섞은 입력에 대해 다음을 확인합니다. 패닉이 나지
않는다. 모든 위치가 UTF-8 경계에 있다. **한 번 마스킹한 결과를 다시 마스킹해도 바뀌지 않는다**(남은
식별자가 없다). 이 마지막 성질 하나로 예제 테스트가 놓친 결함 6건을 찾았고, 찾은 입력은 고정 회귀
테스트로 남겼습니다.

## 다른 도구와 비교

| | OTV | [Microsoft Presidio](https://presidio.dataprivacystack.org/supported_entities/) |
|---|---|---|
| 형태 | 코드 수정 없이 끼우는 HTTP 프록시 | 앱에서 호출하는 분석·익명화 라이브러리/서비스 |
| 한국 식별자 | 주민·외국인등록번호, 여권, 운전면허, 사업자등록번호, 카드, 계좌(문맥), 전화(휴대·유선·070), 주소, 이름(문맥) | `KR_RRN`, `KR_FRN`, `KR_PASSPORT`, `KR_DRIVER_LICENSE`, `KR_BRN` |
| 우회 표기(전각·대시·폭 없는 공백) | 정규화 후 탐지, CI로 재현율 검증 | 별도 보장 없음 |
| 검사 불가 요청 | 차단(fail-closed) | 호출하는 쪽이 결정 |
| 감사 | 해시체인 + 외부 앵커 | 없음 |
| 이름 | 문맥 규칙 + 학습 사전·음절 모델: P 0.922 / R 0.396 (한국식 이름 0.652) | spaCy NER: P 0.848 / R 0.603 (한국식 0.625) |
| 주소 | 도로명·지번 규칙: P 0.995 / R 1.0 (Faker 주소) | 지명(LOCATION)만 |

Presidio는 외국 인명까지 포함한 이름 재현율이 훨씬 높습니다. OTV의 몫은 **반출 지점의 강제 통제**,
**우회 내성·감사 증거**, 그리고 정형 식별자·주소의 정확도와 속도입니다. 이름을 제대로 잡으려면 둘을 같이
쓰는 구성(OTV 뒤에 NER 사이드카)이 현실적인 답일 수 있습니다. 수치는 위
[외부 데이터 검증](#외부-데이터-검증-우리가-만들지-않은-데이터)에서 나왔습니다.

## 위협 모델 (MVP 범위)

| 위협 | 대응 |
|---|---|
| 개발자가 고객정보를 프롬프트에 그대로 넣음 | 본문 전체 재귀 마스킹(키·숫자 포함) |
| 전각·유니코드 대시·폭 없는 공백으로 정규식 우회 | 매칭 전 정규화, 원문 범위로 마스킹 |
| 식별자를 빽빽하게 채운 큰 본문으로 프록시를 멈춤 | 입력 길이에 비례하는 겹침 검사, 마스킹은 코어 수만큼만 별도 스레드에서 실행 |
| 깊은 중첩 JSON + `\u` 이스케이프로 파서 우회 | 파싱 불가 JSON 차단 |
| 설정 파일·로그·코드를 붙여 넣다 API 키, 비밀번호, 개인키가 나감 | 비밀정보 탐지 후 마스킹. 업스트림 인증용 헤더와 쿼리(`?key=`)만 통과 |
| 경로·쿼리·헤더에 식별자를 실어 우회 | URL·헤더 디코딩 후 마스킹 |
| 바이너리/압축 본문, 이상한 헤더 바이트로 우회 | 검사 불가 요청 차단 |
| JSON 속 base64 첨부에 식별자를 실어 보냄 | 디코딩 후 마스킹, 디코딩할 수 없으면 차단 |
| 내부망에서 마스킹 전 원문 도청 | TLS, 루프백이 아닌 주소의 평문 HTTP 거부 |
| 승인되지 않은 앱이 프록시를 사용, 호출자 불명 | 클라이언트 인증서 필수(mTLS), 감사로그에 호출자 기록 |
| 업스트림 리다이렉트로 다른 호스트에 전달 | 리다이렉트 미추적 |
| 사고 후 로그 조작 | 해시체인 검증, 깨진 체인에 append 거부 |
| 두 프로세스가 같은 로그에 기록해 체인이 갈라짐 | 배타적 파일 잠금, 쓰기 실패 후 추가 기록 거부, 권한 0600 |
| 로그 전체 재작성 | 항목별 Ed25519 서명(`--audit-key`), 외부 앵커 대조 |
| 로그 꼬리 절단 | 외부 앵커 대조(`--anchor`) |
| 볼트 암호문 교체·변조 | GCM 인증 + 토큰 AAD 바인딩 |
| 볼트 유출 시 토큰↔원문 추측 | 랜덤 토큰, 키드 blind index |

범위 밖(로드맵): 응답 본문 검사, 외국 인명·드문 한국 이름(NER), 한글·띄어쓰기로 풀어 쓴 숫자, 계좌번호 외부 검증,
TLS 가로채기 방식 forward proxy, KMS/HSM 연동, 볼트 영속화. 이름은 문맥이 있을 때만 잡습니다.
취약점 제보는 [SECURITY.md](SECURITY.md)를 보세요.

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

환경변수: `OTV_LISTEN`, `OTV_UPSTREAM`, `OTV_AUDIT_LOG`, `OTV_AUDIT_KEY`, `OTV_MODE`, `OTV_POLICY`,
`OTV_MAX_BODY`, `OTV_TIMEOUT_SECS`, `OTV_LOG_FORMAT=json`, `OTV_ALLOW_EPHEMERAL_VAULT`,
`OTV_ALLOW_BINARY_ATTACHMENTS`, `OTV_TLS_CERT`, `OTV_TLS_KEY`, `OTV_TLS_CLIENT_CA`, `OTV_ALLOW_PLAINTEXT`,
`OTV_HEALTH_URL`, `OTV_HEALTH_CA`.

## 운영과 배포

| 항목 | 제공 |
|---|---|
| 헬스체크 | `/_otv/healthz`, 컨테이너용 `otv-proxy health`(distroless에 curl이 없어서) |
| 메트릭 | `/_otv/metrics` (Prometheus): 전달 수, 사유별 차단 수, 종류별 마스킹 수, 업스트림 오류·대기 시간. 내용은 절대 포함하지 않음 |
| 로그 | stderr, `OTV_LOG_FORMAT=json`이면 한 줄에 JSON 하나 |
| 종료 | SIGTERM·Ctrl-C에 새 연결을 받지 않고 처리 중인 요청을 끝낸 뒤 종료 |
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

## 로드맵

- [x] URL 경로·쿼리·헤더 검사, 리다이렉트 차단, 정책 파일, 외부 앵커 검증
- [ ] 토큰 재식별(rehydration): LLM 응답 속 토큰을 내부 호출자에게만 원문으로 복원
- [ ] Merkle 체크포인트 + 포함 증명
- [ ] Cedar 정책(kind·목적·호출자별 모드, 역토큰화 권한)
- [ ] KMS/HSM `KeyProvider` 트레이트, 볼트 영속화(PostgreSQL)
- [x] 이름·주소 탐지(사전 + 문맥), 유선·070 전화
- [x] 외부 데이터(KLUE·NSMC·Faker)로 Presidio·korean-pii와 비교
- [ ] 이름 재현율: 선택적 NER 사이드카, 금융 도메인 평가 세트
- [ ] 응답 스트림(SSE) 검사
- [x] 탐지 벤치마크(정밀도/재현율) + CI 회귀 기준
- [ ] 문맥 키워드 점수화로 참조번호 오탐 감소
- [x] 계좌번호(문맥 키워드), 속성 기반 테스트, 메트릭·헬스체크·컨테이너 스모크 테스트
- [x] 여권·운전면허·사업자등록번호 탐지기
- [x] 비밀정보(API 키·비밀번호·개인키) 유출 차단
- [ ] 감사로그 그룹 커밋(배치 fsync)
- [ ] 키 교체 시 재토큰화 배치

## License

Apache-2.0
