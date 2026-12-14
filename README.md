# OpenTokenVault (OTV)

[![CI](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml/badge.svg)](https://github.com/wlrma0108/opentokenvault/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.80%2B-orange)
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
 "detail":{"body_kind":"json","masked":{"card_number":1,"phone":1,"rrn":1},"method":"POST","path":"/v1/messages",...},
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

## 설계 결정

**탐지는 정규식 + 구조 검증.** 정규식 일치만으로는 오탐이 많아 다음을 확인합니다.

| 종류 | 검증 |
|---|---|
| 주민/외국인등록번호 | 실제 존재하는 생년월일(윤년 포함), 7번째 자리 1~8 |
| 카드번호 | 13~19자리, 발급사 대역(3/4/5/6/9), Luhn |
| 휴대전화 | 010/011/016~019 |
| 이메일 | local@domain.tld |

2020년 10월 이후 발급된 주민등록번호는 뒷자리가 임의번호라 기존 체크섬이 맞지 않습니다.
체크섬으로 거르면 최근 발급 번호를 놓치므로 필터로 쓰지 않고 참고 함수로만 제공합니다.
카드번호는 숫자 그룹 단위로 범위를 잡아 `900101-1234567 4111…`처럼 붙어 있는 번호를
하나로 삼키거나, 20자리 참조번호 안의 일부를 카드로 오인하지 않게 했습니다.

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
거부합니다. 꼬리 절단은 파일만으로 알 수 없으므로 head hash를 외부(WORM 스토리지 등)에
앵커링해야 하며, Merkle 체크포인트가 다음 단계입니다.

**Fail-closed 프록시.** UTF-8이 아닌 본문은 검사할 수 없으므로 `415`로 차단하고 기록,
크기 초과는 `413`, 감사로그 쓰기 실패 시 `503`으로 아무것도 내보내지 않습니다.
쿼리스트링은 식별자를 담을 수 있어 감사로그에 남기지 않습니다.

## 위협 모델 (MVP 범위)

| 위협 | 대응 |
|---|---|
| 개발자가 고객정보를 프롬프트에 그대로 넣음 | 본문 전체 재귀 마스킹 |
| 바이너리/압축 본문으로 우회 | 검사 불가 본문 차단 |
| 사고 후 로그 조작 | 해시체인 검증, 깨진 체인에 append 거부 |
| 볼트 암호문 교체·변조 | GCM 인증 + 토큰 AAD 바인딩 |
| 볼트 유출 시 토큰↔원문 추측 | 랜덤 토큰, 키드 blind index |

범위 밖(로드맵): 응답 본문 검사, 이름·주소 같은 비정형 PII(NER), 계좌번호(은행별 형식),
TLS 가로채기 방식 forward proxy, KMS/HSM 연동, 볼트 영속화.

## 빠른 시작

```bash
cargo test --workspace                     # 단위 20 + E2E 5
echo "연락처 010-1234-5678" | cargo run -q -p otv-proxy -- scan --mode partial
cargo run -p otv-proxy -- serve --upstream https://api.example.com
docker build -t otv-proxy . && docker run -p 8080:8080 -e OTV_UPSTREAM=https://api.example.com otv-proxy
```

환경변수: `OTV_LISTEN`, `OTV_UPSTREAM`, `OTV_AUDIT_LOG`, `OTV_MODE`, `OTV_MAX_BODY`.

## 로드맵

- [ ] Merkle 체크포인트 + 외부 앵커링
- [ ] Cedar 정책(kind·목적·호출자별 모드, 역토큰화 권한)
- [ ] KMS/HSM `KeyProvider` 트레이트, 볼트 영속화(PostgreSQL)
- [ ] 응답 스트림(SSE) 검사, 재식별 위험 경보
- [ ] 계좌번호·여권·운전면허 탐지기, 탐지 벤치마크(정밀도/재현율)
- [ ] 키 교체 시 재토큰화 배치

## License

Apache-2.0
