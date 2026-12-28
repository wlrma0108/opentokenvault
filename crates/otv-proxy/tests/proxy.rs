//! End-to-end: client -> otv-proxy -> mock upstream (echo).

use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderMap, Uri};
use axum::Router;
use otv_core::{audit, AuditLog, Masker, Policy};
use otv_proxy::{router, AppState};
use serde_json::{json, Value};

async fn spawn(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

/// Upstream that echoes what it received, so the test sees exactly what left.
async fn echo(uri: Uri, headers: HeaderMap, body: Bytes) -> axum::Json<Value> {
    axum::Json(json!({
        "path": uri.to_string(),
        "auth": headers.get("authorization").and_then(|v| v.to_str().ok()),
        "x_customer": headers.get("x-customer").and_then(|v| v.to_str().ok()),
        "body": String::from_utf8_lossy(&body),
    }))
}

struct Harness {
    proxy: String,
    audit_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn redirector() -> axum::response::Redirect {
    axum::response::Redirect::temporary("http://127.0.0.1:9/elsewhere")
}

async fn harness() -> Harness {
    harness_with(64 * 1024).await
}

async fn harness_with(max_body: usize) -> Harness {
    harness_for(max_body, Policy::default(), Router::new().fallback(echo)).await
}

async fn harness_for(max_body: usize, policy: Policy, upstream: Router) -> Harness {
    let upstream = spawn(upstream.route("/redirect", axum::routing::post(redirector))).await;
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());
    let state = AppState {
        client: otv_proxy::upstream_client(std::time::Duration::from_secs(5), None).unwrap(),
        upstream,
        masker: Arc::new(Masker::new(policy).unwrap()),
        audit: audit.clone(),
        mask_slots: otv_proxy::mask_slots(),
        max_body,
        allow_binary: false,
        pdf_reader: Some(otv_proxy::pdf::reader(
            env!("CARGO_BIN_EXE_otv-proxy").into(),
        )),
        require_client_cert: false,
        request_slots: otv_proxy::request_slots(8),
        max_requests: 8,
        callers: otv_proxy::callers::Callers::new(4, 1024 * 1024),
        answer_memory: otv_proxy::BodyMemory::new(4 * 1024 * 1024),
        blocked: otv_proxy::blocked::Blocked::new(audit, std::time::Duration::from_millis(400)),
        body_memory: otv_proxy::BodyMemory::new(1024 * 1024),
        mask_memory: otv_proxy::BodyMemory::new(otv_proxy::MASK_MEMORY),
        queue_timeout: std::time::Duration::from_millis(300),
        body_timeout: std::time::Duration::from_millis(500),
        metrics: Default::default(),
    };
    let proxy = spawn(router(state)).await;
    Harness {
        proxy,
        audit_path,
        _dir: dir,
    }
}

#[tokio::test]
async fn pii_never_reaches_upstream_and_is_audited() {
    let h = harness().await;
    let req = json!({
        "model": "any-llm",
        "messages": [{"role": "user", "content":
            "고객 900101-1234567 카드 4111 1111 1111 1111 연락처 010-1234-5678 a.kim@bank.kr 의 연체 사유 요약"}]
    });
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/messages?x=1", h.proxy))
        .header("authorization", "Bearer test-key")
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-otv-masked"], "4");
    let echoed: Value = resp.json().await.unwrap();

    assert_eq!(echoed["path"], "/v1/messages?x=1");
    assert_eq!(
        echoed["auth"], "Bearer test-key",
        "non-PII headers pass through"
    );
    let sent = echoed["body"].as_str().unwrap();
    for raw in [
        "900101-1234567",
        "4111 1111",
        "010-1234-5678",
        "a.kim@bank.kr",
    ] {
        assert!(!sent.contains(raw), "{raw} leaked: {sent}");
    }
    assert!(sent.contains("[REDACTED:RRN]") && sent.contains("[REDACTED:CARD]"));
    assert!(sent.contains("연체 사유 요약"), "non-PII content preserved");

    let report = audit::verify(&h.audit_path).unwrap();
    assert_eq!(report.entries, 2);
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(
        !log.contains("900101"),
        "audit log must not contain raw PII"
    );
    assert!(log.contains("\"rrn\":1"));
}

#[tokio::test]
async fn plain_text_bodies_are_masked() {
    let h = harness().await;
    let resp = reqwest::Client::new()
        .post(format!("{}/upload", h.proxy))
        .header("content-type", "text/plain")
        .body("name,rrn\n홍길동,900101-1234567\n")
        .send()
        .await
        .unwrap();
    let echoed: Value = resp.json().await.unwrap();
    assert_eq!(echoed["body"], "name,rrn\n[REDACTED:NAME],[REDACTED:RRN]\n");
}

#[tokio::test]
async fn binary_bodies_are_rejected_fail_closed() {
    let h = harness().await;
    let resp = reqwest::Client::new()
        .post(format!("{}/upload", h.proxy))
        .body(vec![0xff, 0xfe, 0x00, 0x01])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(log.contains("egress_blocked"));
}

#[tokio::test]
async fn oversized_bodies_are_rejected() {
    let h = harness().await;
    let resp = reqwest::Client::new()
        .post(format!("{}/x", h.proxy))
        .body("a".repeat(100 * 1024))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
}

#[tokio::test]
async fn healthz_is_local() {
    let h = harness().await;
    let v: Value = reqwest::get(format!("{}/_otv/healthz", h.proxy))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["status"], "ok");
}

#[tokio::test]
async fn url_path_query_and_headers_are_masked() {
    let h = harness().await;
    let resp = reqwest::Client::new()
        .get(format!(
            "{}/v1/customers/900101-1234567/cards?pan=4111111111111111&mail=hong%40bank.co.kr&page=2",
            h.proxy
        ))
        .header("authorization", "Bearer sk-4111111111111111")
        .header("x-customer", "010-1234-5678")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["x-otv-masked"], "4");
    let echoed: Value = resp.json().await.unwrap();
    let path = echoed["path"].as_str().unwrap();
    assert!(
        path.starts_with("/v1/customers/%5BREDACTED%3ARRN%5D/cards?"),
        "{path}"
    );
    assert!(path.contains("pan=%5BREDACTED%3ACARD%5D"), "{path}");
    assert!(
        path.contains("mail=%5BREDACTED%3AEMAIL%5D") && path.contains("page=2"),
        "{path}"
    );
    assert_eq!(echoed["x_customer"], "[REDACTED:PHONE]");
    assert_eq!(
        echoed["auth"], "Bearer sk-4111111111111111",
        "credentials are not touched"
    );

    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(
        !log.contains("900101") && !log.contains("4111111111111111"),
        "{log}"
    );
}

#[tokio::test]
async fn untouched_urls_keep_their_encoding() {
    let h = harness().await;
    let resp = reqwest::get(format!("{}/a%2Fb/c?q=hello+world&x=%E2%9C%93", h.proxy))
        .await
        .unwrap();
    let echoed: Value = resp.json().await.unwrap();
    assert_eq!(echoed["path"], "/a%2Fb/c?q=hello+world&x=%E2%9C%93");
}

#[tokio::test]
async fn upstream_redirects_are_not_followed() {
    let h = harness().await;
    let resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .post(format!("{}/redirect", h.proxy))
        .body("hi")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        307,
        "the 3xx is handed back, not followed by the proxy"
    );
}

#[tokio::test]
async fn form_encoded_bodies_are_decoded_before_matching() {
    let h = harness().await;
    let resp = reqwest::Client::new()
        .post(format!("{}/form", h.proxy))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("mail=hong%40bank.co.kr&rrn=900101%2D1234567&900101-1234567=x&n=1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["x-otv-masked"], "3");
    let echoed: Value = resp.json().await.unwrap();
    let body = echoed["body"].as_str().unwrap();
    assert!(!body.contains("900101") && !body.contains("hong"), "{body}");
    assert!(body.contains("n=1"));
}

#[tokio::test]
async fn unparsable_or_too_deep_json_is_refused() {
    let h = harness().await;
    // 200 levels of nesting exceed serde_json's recursion limit; the RRN is
    // hidden in \u escapes that plain-text matching would not see.
    let deep = format!(
        "{}\"\\u0039\\u0030\\u0030\\u0031\\u0030\\u0031-1234567\"{}",
        "[".repeat(200),
        "]".repeat(200)
    );
    for body in [deep, "{\"a\": 9001011234567".to_string()] {
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/messages", h.proxy))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert_eq!(log.matches("unparsable_json").count(), 2);
}

#[tokio::test]
async fn unicode_lookalikes_do_not_bypass_the_proxy() {
    let h = harness().await;
    let req = json!({"content": "주민 ９００１０１－１２３４５６７, 900101\u{2013}1234567, 9001\u{200B}01-1234567, +82-10-1234-5678"});
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/messages", h.proxy))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["x-otv-masked"], "4");
    let echoed: Value = resp.json().await.unwrap();
    let sent = echoed["body"].as_str().unwrap();
    assert_eq!(sent.matches("[REDACTED:RRN]").count(), 3, "{sent}");
    assert!(
        sent.contains("[REDACTED:PHONE]") && !sent.contains('\u{200B}'),
        "{sent}"
    );
}

#[tokio::test]
async fn metrics_count_masked_and_blocked_without_content() {
    let h = harness().await;
    let c = reqwest::Client::new();
    c.post(format!("{}/v1/x", h.proxy))
        .json(&json!({"m": "900101-1234567 환불 계좌 110-123-456789"}))
        .send()
        .await
        .unwrap();
    c.post(format!("{}/v1/x", h.proxy))
        .body(vec![0xffu8, 0x00])
        .send()
        .await
        .unwrap();
    let m = c
        .get(format!("{}/_otv/metrics", h.proxy))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(m.contains("otv_requests_forwarded_total 1"), "{m}");
    assert!(
        m.contains("otv_requests_blocked_total{reason=\"non_text_body\"} 1"),
        "{m}"
    );
    assert!(m.contains("otv_masked_total{kind=\"rrn\"} 1"), "{m}");
    assert!(m.contains("otv_masked_total{kind=\"account\"} 1"), "{m}");
    assert!(!m.contains("900101") && !m.contains("456789"));
}

/// A resident registration number in a base64 document used to be forwarded
/// with `x-otv-masked: 0`.
#[tokio::test]
async fn base64_attachments_are_inspected_or_blocked() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let h = harness().await;
    let client = reqwest::Client::new();
    let send = |media: &str, data: String| {
        client
            .post(format!("{}/v1/messages", h.proxy))
            .json(
                &json!({"messages": [{"role": "user", "content": [{"type": "document",
                "source": {"type": "base64", "media_type": media, "data": data}}]}]}),
            )
            .send()
    };

    let text = "고객 900101-1234567 카드 4111 1111 1111 1111";
    let resp = send("text/plain", STANDARD.encode(text)).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-otv-masked"], "2");
    let echoed: Value = resp.json().await.unwrap();
    let sent: Value = serde_json::from_str(echoed["body"].as_str().unwrap()).unwrap();
    let data = sent["messages"][0]["content"][0]["source"]["data"]
        .as_str()
        .unwrap();
    let decoded = String::from_utf8(STANDARD.decode(data).unwrap()).unwrap();
    assert_eq!(decoded, "고객 [REDACTED:RRN] 카드 [REDACTED:CARD]");

    let resp = send("image/png", STANDARD.encode(b"\x89PNG\r\n\x1a\n\0\0"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(log.contains("uninspectable_attachment"));
    assert_eq!(audit::verify(&h.audit_path).unwrap().entries, 3);
}

#[tokio::test]
async fn unknown_methods_are_refused_and_not_copied_to_the_log() {
    let h = harness().await;
    let method = reqwest::Method::from_bytes(b"900101-1234567").unwrap();
    let r = reqwest::Client::new()
        .request(method, format!("{}/v1/x", h.proxy))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(log.contains("unsupported_method"));
    assert!(!log.contains("900101"), "{log}");
}

/// The test runtime has one thread, so masking on it would hold up every
/// other request for as long as it takes.
#[tokio::test]
async fn masking_a_large_body_does_not_hold_up_other_requests() {
    let h = harness_with(4 * 1024 * 1024).await;
    let body: String = (0..40_000).map(|i| format!("u{i}@example.com\n")).collect();
    let started = std::time::Instant::now();
    let url = format!("{}/v1/x", h.proxy);
    let big = tokio::spawn(async move {
        let r = reqwest::Client::new().post(url).body(body).send().await;
        (r.unwrap().status(), started.elapsed())
    });
    let mut slowest = std::time::Duration::ZERO;
    while !big.is_finished() {
        let t = std::time::Instant::now();
        let r = reqwest::get(format!("{}/_otv/healthz", h.proxy)).await;
        assert_eq!(r.unwrap().status(), 200);
        slowest = slowest.max(t.elapsed());
    }
    let (status, took) = big.await.unwrap();
    assert_eq!(status, 200);
    assert!(slowest < took / 3, "health check {slowest:?} of {took:?}");
}

/// Some providers take the API key as a query parameter: that is the
/// caller's credential for the upstream. The same key anywhere else is a leak.
#[tokio::test]
async fn a_key_for_the_upstream_passes_only_in_its_own_parameter() {
    let h = harness().await;
    let key = format!("AIza{}", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q");
    let c = reqwest::Client::new();
    let resp = c
        .post(format!("{}/v1/x?key={key}&q={key}", h.proxy))
        .body(format!("이 키로 해 줘: {key}"))
        .send()
        .await
        .unwrap();
    let all = resp.text().await.unwrap();
    assert_eq!(all.matches(&key).count(), 1, "{all}");
    assert!(all.contains(&format!("key={key}")), "{all}");
}

/// A model that answers with the text it was sent.
async fn chat(headers: HeaderMap, body: Bytes) -> axum::response::Response {
    use axum::response::IntoResponse;
    assert!(
        headers
            .get("accept-encoding")
            .is_none_or(|v| v == "identity"),
        "a compressed answer could not be restored"
    );
    let req: Value = serde_json::from_slice(&body).unwrap();
    let text = req["text"].as_str().unwrap().to_owned();
    if req["stream"] != true {
        return axum::Json(json!({"n": 1, "content": [{"type": "text", "text": text}]}))
            .into_response();
    }
    let chars: Vec<char> = text.chars().collect();
    let events = chars.chunks(5).map(|c| {
        let d = json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": c.iter().collect::<String>()}});
        Ok::<_, std::io::Error>(format!("event: content_block_delta\ndata: {d}\n\n"))
    });
    let events: Vec<_> = events
        .chain([Ok(
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_owned(),
        )])
        .collect();
    let body = axum::body::Body::from_stream(futures_util::stream::iter(events));
    ([("content-type", "text/event-stream; charset=utf-8")], body).into_response()
}

#[tokio::test]
async fn restore_mode_gives_the_caller_the_originals_back() {
    let policy = Policy::uniform(otv_core::MaskMode::Restore);
    let h = harness_for(64 * 1024, policy, Router::new().fallback(chat)).await;
    let text = "고객 홍길동(010-1234-5678)과 차주 김민지";
    let post = |stream: bool| {
        reqwest::Client::new()
            .post(format!("{}/v1/messages", h.proxy))
            .header("accept-encoding", "gzip, br")
            .json(&json!({"stream": stream, "text": text}))
            .send()
    };
    let answer: Value = post(false).await.unwrap().json().await.unwrap();
    assert_eq!(
        answer,
        json!({"n": 1, "content": [{"type": "text", "text": text}]})
    );

    let stream = post(true).await.unwrap().text().await.unwrap();
    let joined: String = stream
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .filter_map(|v| v["delta"]["text"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(joined, text);
    assert!(stream.contains("message_stop"));

    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(
        log.contains("\"restorable\":3") && !log.contains("홍길동"),
        "{log}"
    );
}

/// The upstream sees numbers, never the values, and another request cannot
/// ask for them.
#[tokio::test]
async fn originals_live_for_one_request_only() {
    let h = harness_for(
        64 * 1024,
        Policy::uniform(otv_core::MaskMode::Restore),
        Router::new().fallback(echo_text),
    )
    .await;
    let send = |body: &'static str| {
        let req = reqwest::Client::new()
            .post(format!("{}/x", h.proxy))
            .body(body);
        async { req.send().await.unwrap().text().await.unwrap() }
    };
    assert_eq!(send("고객 홍길동").await, "24:고객 홍길동");
    assert_eq!(
        send("이전 [REDACTED:NAME_1]").await,
        "24:이전 [REDACTED:NAME_1]"
    );
}

/// Length of what arrived, then what arrived.
async fn echo_text(body: String) -> String {
    format!("{}:{body}", body.len())
}

/// Files made with ReportLab; the Korean font is not embedded, so character
/// widths are estimates and the cells of a table touch.
#[tokio::test]
async fn pdf_attachments_leave_as_masked_text() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let h = harness_with(1 << 20).await;
    let client = reqwest::Client::new();
    let send = |pdf: &[u8]| {
        let source = json!({"type": "base64", "media_type": "application/pdf", "data": STANDARD.encode(pdf)});
        client
            .post(format!("{}/v1/messages", h.proxy))
            .json(&json!({"messages": [{"role": "user", "content":
                [{"type": "document", "source": source}]}]}))
            .send()
    };
    let resp = send(include_bytes!("pdf/table.pdf")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let echoed: Value = resp.json().await.unwrap();
    let sent: Value = serde_json::from_str(echoed["body"].as_str().unwrap()).unwrap();
    let source = &sent["messages"][0]["content"][0]["source"];
    assert_eq!(source["type"], "text");
    let text = source["data"].as_str().unwrap();
    assert!(text.contains("고객명"), "{text}");
    for secret in ["1234567", "2345678", "567890", "5432", "3333", "6666"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }

    let resp = send(include_bytes!("pdf/form.pdf")).await.unwrap();
    let echoed = resp.text().await.unwrap();
    assert!(echoed.contains("ssn: [REDACTED:RRN]"), "{echoed}");
    assert!(echoed.contains("hidden [REDACTED:PHONE]"), "{echoed}");

    let broken = b"%PDF-1.7 not really a PDF".as_slice();
    for unreadable in [include_bytes!("pdf/password.pdf").as_slice(), broken] {
        assert_eq!(send(unreadable).await.unwrap().status(), 415);
    }
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(log.contains(r#""pdf_as_text":1"#), "{log}");
}

/// Send bytes as they are; HTTP clients tidy up what these tests need.
async fn raw(proxy: &str, request: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(proxy.trim_start_matches("http://"))
        .await
        .unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn paths_cannot_climb_out_of_the_upstream_base() {
    let h = harness().await;
    for path in [
        "/v1/../admin",
        "/%2e%2e/admin",
        "/a/%252e%252e%252fadmin",
        "/a/..%5cadmin",
    ] {
        let out = raw(
            &h.proxy,
            &format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"),
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 400"), "{path}: {out}");
    }
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(log.contains("unsafe_path") && !log.contains(r#""event":"egress""#));
}

#[tokio::test]
async fn other_encodings_in_url_and_headers_are_read() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let h = harness().await;
    let client = reqwest::Client::new();
    let out = client
        .get(format!(
            "{}/v1/900101%252d1234567?q=010%252d1234%252d5678&rate=5%25",
            h.proxy
        ))
        .header("x-note", STANDARD.encode("카드 4111 1111 1111 1111 고객"))
        .header("x-mail", "hong%40bank.co.kr")
        .header("x-forwarded-for", "10.1.2.3")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for leaked in [
        "1234567",
        "1234%252d",
        "NDExMSAxMTExIDExMTEg",
        "hong",
        "10.1.2.3",
    ] {
        assert!(!out.contains(leaked), "{leaked} in {out}");
    }
    assert!(out.contains("rate=5%25"), "{out}");
    let r = client
        .get(&h.proxy)
        .header("x-900101-1234567", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(!log.contains("1234567"), "{log}");
}

#[tokio::test]
async fn a_wrong_content_type_does_not_change_what_is_read() {
    let h = harness().await;
    let body = r#"{"\uc774\ub984": "x", "a": "900101\u002d1234567"}"#;
    for ctype in ["application/x-www-form-urlencoded", "text/plain"] {
        let out = reqwest::Client::new()
            .post(&h.proxy)
            .header("content-type", ctype)
            .body(body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(out.contains("[REDACTED:RRN]"), "{ctype}: {out}");
    }
}

#[tokio::test]
async fn a_name_in_the_path_is_not_logged_and_the_outcome_is() {
    let h = harness().await;
    let url = format!("{}/customers/남궁옥분/notes", h.proxy);
    reqwest::get(url).await.unwrap();
    let log = std::fs::read_to_string(&h.audit_path).unwrap();
    assert!(
        log.contains("/customers/[NOT_LOGGED]/notes") || log.contains("REDACTED"),
        "{log}"
    );
    assert!(!log.contains("%EB%82%A8"), "{log}");
    assert!(log.contains(r#""event":"egress_result""#) && log.contains(r#""status":200"#));
}

#[tokio::test]
async fn slow_and_excess_requests_are_turned_away() {
    let h = harness().await;
    let slow =
        "POST /v1/x HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\nconnection: close\r\n\r\nabc";
    let answers = futures_util::future::join_all((0..12).map(|_| raw(&h.proxy, slow))).await;
    let count = |code: &str| answers.iter().filter(|a| a.contains(code)).count();
    assert_eq!((count(" 408 "), count(" 503 ")), (8, 4), "{answers:?}");
}

#[tokio::test]
async fn requests_wait_for_a_free_slot() {
    async fn slow(body: String) -> String {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        body
    }
    // 8 slots, 30 callers
    let h = harness_for(64 * 1024, Policy::default(), Router::new().fallback(slow)).await;
    let calls = (0..30).map(|_| {
        reqwest::Client::new()
            .post(&h.proxy)
            .body("010-1234-5678")
            .send()
    });
    for r in futures_util::future::join_all(calls).await {
        assert_eq!(r.unwrap().status(), 200);
    }
    assert_eq!(audit::verify(&h.audit_path).unwrap().entries, 60);
}

#[tokio::test]
async fn ready_while_the_audit_log_can_be_written() {
    let h = harness().await;
    let r = reqwest::get(format!("{}/_otv/readyz", h.proxy))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let m = reqwest::get(format!("{}/_otv/metrics", h.proxy))
        .await
        .unwrap();
    assert!(m.text().await.unwrap().contains("otv_audit_writable 1"));
}

#[tokio::test]
async fn numbers_leave_as_they_were_written() {
    let h = harness().await;
    let send = |body: &'static str| {
        let req = reqwest::Client::new()
            .post(&h.proxy)
            .header("content-type", "application/json")
            .body(body);
        async move { req.send().await.unwrap().json::<Value>().await.unwrap() }
    };
    for body in [
        r#"{"id":12345678901234567890123,"p":0.10,"t":1.0,"e":1e+400,"n":-0,"f":2.50e-3}"#,
        r#"[1e+5,123456789012345678.123456789012345678]"#,
    ] {
        assert_eq!(send(body).await["body"], body);
    }
    // only the exponent is spelled in one way
    assert_eq!(send("[1E400]").await["body"], "[1e+400]");
    // still inspected
    let out = send(r#"{"a":9001011234567,"b":4111111111111111.0}"#).await;
    let out = out["body"].as_str().unwrap();
    assert!(
        !out.contains("9001011234567") && !out.contains("4111111111111111"),
        "{out}"
    );
    // the parser's private name for a number is no way around the inspection
    let out = send(r#"{"$serde_json::private::Number":"9001011234567"}"#).await;
    assert!(!out.to_string().contains("9001011234567"), "{out}");
    let out = send(r#"{"$serde_json::private::Number":"홍길동 900101-1234567"}"#).await;
    assert!(!out.to_string().contains("900101-1234567"), "{out}");
}

/// Entries of an event, once there are `n`.
async fn logged(h: &Harness, event: &str, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let text = std::fs::read_to_string(&h.audit_path).unwrap();
        // the last line may be half written
        let whole = text.split_inclusive('\n').filter(|l| l.ends_with('\n'));
        let all = whole.map(|l| serde_json::from_str(l).unwrap());
        let found: Vec<Value> = all.filter(|e: &Value| e["event"] == event).collect();
        if found.len() >= n {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no {n} {event} entries");
}

#[tokio::test]
async fn a_caller_that_hangs_up_leaves_an_outcome() {
    async fn slow() {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    let app = Router::new().fallback(slow);
    let h = harness_for(1024, Policy::default(), app).await;
    let req = reqwest::Client::new().post(&h.proxy).body("hi");
    let gone = req.timeout(std::time::Duration::from_millis(300));
    assert!(gone.send().await.is_err());
    let sent = logged(&h, "egress", 1).await;
    let result = logged(&h, "egress_result", 1).await;
    assert_eq!(result[0]["request_id"], sent[0]["request_id"]);
    assert_eq!(
        result[0]["detail"],
        json!({"error": "cancelled", "sent": true})
    );
}

#[tokio::test]
async fn headers_for_this_hop_stay_here() {
    async fn names(headers: HeaderMap) -> String {
        let names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
        names.join(" ")
    }
    let app = Router::new().fallback(names);
    let h = harness_for(1024, Policy::default(), app).await;
    let got = reqwest::Client::new()
        .post(&h.proxy)
        .header("proxy-authorization", "Basic aW50ZXJuYWw6cHc=")
        .header("expect", "100-continue")
        .header("connection", "X-Hop, keep-alive")
        .header("x-hop", "1")
        .header("x-kept", "1")
        .body("hi")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(got.contains("x-kept"), "{got}");
    for name in ["proxy-authorization", "expect", "x-hop"] {
        assert!(!got.contains(name), "{got}");
    }
}

#[tokio::test]
async fn redirects_only_lead_back_through_the_proxy() {
    use axum::http::{header::LOCATION, StatusCode};
    async fn to(headers: HeaderMap) -> (StatusCode, [(axum::http::HeaderName, String); 1]) {
        let host = headers["host"].to_str().unwrap();
        let to = headers["x-to"].to_str().unwrap().replace("SELF", host);
        (StatusCode::PERMANENT_REDIRECT, [(LOCATION, to)])
    }
    let app = Router::new().fallback(to);
    let h = harness_for(1024, Policy::default(), app).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (to, expect) in [
        ("http://SELF/v2/x?a=1", Some("/v2/x?a=1")),
        ("/v2", Some("/v2")),
        ("next", Some("/v1/next")),
        ("http://SELF", Some("/")),
        ("http://elsewhere.example/v2", None),
        ("//elsewhere.example/v2", None),
        ("http://SELF//elsewhere.example", None),
        ("https://SELF/v2", None),
    ] {
        let url = format!("{}/v1/a", h.proxy);
        let resp = client.post(url).header("x-to", to).send().await.unwrap();
        assert_eq!(resp.status(), 308);
        let got = resp.headers().get(LOCATION).map(|v| v.to_str().unwrap());
        assert_eq!(got, expect, "{to}");
    }
}

#[tokio::test]
async fn a_body_that_breaks_off_is_not_called_too_large() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = harness().await;
    let addr = h.proxy.strip_prefix("http://").unwrap();
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n")
        .await
        .unwrap();
    let mut got = [0; 64];
    let n = s.read(&mut got).await.unwrap();
    assert!(got[..n].starts_with(b"HTTP/1.1 400"));
    let blocked = logged(&h, "egress_blocked", 1).await;
    assert_eq!(blocked[0]["detail"]["reason"], "body_incomplete");
}

#[tokio::test]
async fn nothing_leaves_once_the_log_file_is_gone() {
    let h = harness().await;
    let post = || reqwest::Client::new().post(&h.proxy).body("hi").send();
    assert_eq!(post().await.unwrap().status(), 200);
    let aside = h.audit_path.with_extension("moved");
    std::fs::rename(&h.audit_path, &aside).unwrap();
    assert_eq!(post().await.unwrap().status(), 503);
    // put back: goes on where it was
    std::fs::rename(&aside, &h.audit_path).unwrap();
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if post().await.unwrap().status() == 200 {
            audit::verify(&h.audit_path).unwrap();
            return;
        }
    }
    panic!("did not recover");
}

#[tokio::test]
async fn a_flood_of_refusals_takes_a_few_lines() {
    let h = harness().await;
    let c = reqwest::Client::new();
    for _ in 0..50 {
        let r = c.post(&h.proxy).body(vec![0xffu8]).send().await.unwrap();
        assert_eq!(r.status(), 415);
    }
    let r = c
        .post(&h.proxy)
        .body("{\"a\"")
        .header("content-type", "application/json");
    assert_eq!(r.send().await.unwrap().status(), 400);
    let more = logged(&h, "egress_blocked_more", 1).await;
    assert_eq!(more[0]["detail"]["reason"], "non_text_body");
    let count = |e: &Value| e["detail"]["count"].as_u64().unwrap();
    // a slow machine may need two windows
    let listed = logged(&h, "egress_blocked", 21).await;
    let counted: u64 = more.iter().map(count).sum();
    let other = |e: &&Value| e["detail"]["reason"] == "unparsable_json";
    assert_eq!(listed.iter().filter(other).count(), 1);
    assert!(listed.len() as u64 - 1 + counted <= 50 && counted > 0);
    // the next window lists them one by one again
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let before = logged(&h, "egress_blocked", 1).await.len();
    c.post(&h.proxy).body(vec![0xffu8]).send().await.unwrap();
    assert_eq!(logged(&h, "egress_blocked", 1).await.len(), before + 1);
    audit::verify(&h.audit_path).unwrap();
}

/// Answers of every shape: whole, broken off, endless, without a body.
async fn shapes(uri: Uri) -> axum::response::Response {
    use axum::body::Body;
    use axum::response::IntoResponse;
    type Part = Result<&'static str, std::io::Error>;
    let part = futures_util::stream::iter([Part::Ok("data: {}\n\n")]);
    match uri.path() {
        "/broken" => {
            let end = futures_util::stream::once(async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Part::Err(std::io::ErrorKind::Other.into())
            });
            Body::from_stream(futures_util::StreamExt::chain(part, end)).into_response()
        }
        "/endless" => {
            let more = futures_util::stream::pending::<Part>();
            Body::from_stream(futures_util::StreamExt::chain(part, more)).into_response()
        }
        "/chunked" => Body::from_stream(part).into_response(),
        "/none" => axum::http::StatusCode::NO_CONTENT.into_response(),
        _ => "whole".into_response(),
    }
}

#[tokio::test]
async fn an_answer_that_breaks_off_is_recorded() {
    for mode in [otv_core::MaskMode::Redact, otv_core::MaskMode::Restore] {
        let app = Router::new().fallback(shapes);
        let h = harness_for(1024, Policy::uniform(mode), app).await;
        let c = reqwest::Client::new();
        let post = |path: &str| {
            c.post(format!("{}{path}", h.proxy))
                .body("고객 홍길동")
                .send()
        };
        for path in ["/whole", "/chunked", "/none"] {
            post(path).await.unwrap().bytes().await.unwrap();
        }
        c.head(&h.proxy).send().await.unwrap();
        assert!(post("/broken").await.unwrap().bytes().await.is_err());
        let cut = logged(&h, "egress_answer_cut", 1).await;
        assert_eq!(cut[0]["detail"], json!({"error": "failed", "bytes": 10}));

        let mut endless = post("/endless").await.unwrap();
        assert_eq!(endless.chunk().await.unwrap().unwrap().len(), 10);
        drop(endless);
        let cut = logged(&h, "egress_answer_cut", 2).await;
        assert_eq!(cut[1]["detail"], json!({"error": "cancelled", "bytes": 10}));
        let sent = logged(&h, "egress", 6).await;
        assert_eq!(cut[1]["request_id"], sent[5]["request_id"]);
        assert_eq!(cut.len(), 2, "whole answers are not mentioned");
    }
}

/// The harness has 4 MiB for answers.
#[tokio::test]
async fn an_answer_without_room_keeps_its_markers() {
    async fn long(uri: Uri, body: String) -> axum::response::Response {
        use axum::response::IntoResponse;
        let size = match uri.path() {
            "/short" => 100,
            "/late" => 3 << 19,
            _ => 3 << 20,
        };
        let text = format!("{body}{}", "x".repeat(size));
        // the length is known in one case and not in the other
        if uri.path() != "/long" && uri.path() != "/short" {
            let late = uri.path() == "/late";
            let parts: Vec<_> = text
                .as_bytes()
                .chunks(100_000)
                .map(|c| Ok::<_, std::io::Error>(Bytes::copy_from_slice(c)))
                .collect();
            let end = futures_util::stream::once(async move {
                if late {
                    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                }
                Ok(Bytes::from_static(b"."))
            });
            let parts = futures_util::StreamExt::chain(futures_util::stream::iter(parts), end);
            let body = axum::body::Body::from_stream(parts);
            return ([("content-type", "text/plain")], body).into_response();
        }
        text.into_response()
    }
    let policy = Policy::uniform(otv_core::MaskMode::Restore);
    let h = harness_for(1024, policy, Router::new().fallback(long)).await;
    let c = reqwest::Client::new();
    let post = |path: &str| {
        c.post(format!("{}{path}", h.proxy))
            .body("고객 홍길동 ")
            .send()
    };
    let start = |b: &Bytes| String::from_utf8_lossy(&b[..40]).into_owned();
    for path in ["/long", "/chunked"] {
        let whole = post(path).await.unwrap().bytes().await.unwrap();
        assert!(start(&whole).starts_with("고객 홍길동 x"), "{path}");
        // while another one is being collected
        let other = tokio::spawn(post("/late"));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let second = post(path).await.unwrap().bytes().await.unwrap();
        assert!(
            start(&second).starts_with("고객 [REDACTED:NAME_1] x"),
            "{path}"
        );
        assert_eq!(
            second.len(),
            whole.len() + "[REDACTED:NAME_1]".len() - "홍길동".len()
        );
        let short = post("/short").await.unwrap().bytes().await.unwrap();
        assert!(start(&short).starts_with("고객 홍길동 x"));
        let other = other.await.unwrap().unwrap().bytes().await.unwrap();
        assert!(start(&other).starts_with("고객 홍길동 x"));
    }
    let again = post("/long").await.unwrap().bytes().await.unwrap();
    assert!(start(&again).starts_with("고객 홍길동 x"), "given back");
}
