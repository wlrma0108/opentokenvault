#!/usr/bin/env bash
# End-to-end demo without Docker: builds the binary, starts an echo upstream
# and the proxy, sends a request full of (synthetic) customer data, shows
# what reached the upstream, then verifies and tampers with the audit log.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p otv-proxy
BIN=target/release/otv-proxy
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT

$BIN echo-upstream --listen 127.0.0.1:9999 2>/dev/null &
$BIN serve --upstream http://127.0.0.1:9999 --listen 127.0.0.1:8080 \
  --audit-log "$WORK/audit.jsonl" --policy examples/policy.json 2>/dev/null &
sleep 1

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. 앱이 보낸 요청 (합성 데이터)"
BODY='{"model":"any-llm","messages":[{"role":"user","content":"고객 홍길동(900101-1234567), 카드 4111-1111-1111-1111, 연락처 010-1234-5678, hong@bank.co.kr 의 연체 사유를 요약해줘"}]}'
echo "$BODY"

step "2. 외부 업스트림이 실제로 받은 것"
curl -s --noproxy '*' "http://127.0.0.1:8080/v1/customers/900101-1234567/summary?mail=hong%40bank.co.kr" \
  -H 'content-type: application/json' -H 'x-customer-phone: 010-1234-5678' -d "$BODY" | python3 -m json.tool --no-ensure-ascii

step "3. 감사로그 (원문 없음)"
cat "$WORK/audit.jsonl"
ANCHOR=$($BIN verify-audit "$WORK/audit.jsonl" | sed 's/.*head=//')
$BIN verify-audit "$WORK/audit.jsonl"

step "4. 기간별 반출 증거 리포트 (앞부분)"
$BIN report "$WORK/audit.jsonl" | sed -n 1,32p

step "5. 로그 한 글자 조작 -> 탐지"
sed -i.bak 's/"rrn":1/"rrn":0/' "$WORK/audit.jsonl"
$BIN verify-audit "$WORK/audit.jsonl" || true

step "6. 로그를 통째로 새로 만들어도 외부 앵커로 탐지"
rm "$WORK/audit.jsonl"
$BIN serve --upstream http://127.0.0.1:9999 --listen 127.0.0.1:8081 --audit-log "$WORK/audit.jsonl" 2>/dev/null &
sleep 1
curl -s --noproxy '*' -o /dev/null http://127.0.0.1:8081/v1/ping -d 'hello'
$BIN verify-audit "$WORK/audit.jsonl"
$BIN verify-audit "$WORK/audit.jsonl" --anchor "$ANCHOR" || true
