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
        "body": String::from_utf8_lossy(&body),
    }))
}

struct Harness {
    proxy: String,
    audit_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    let upstream = spawn(Router::new().fallback(echo)).await;
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let state = AppState {
        client: reqwest::Client::new(),
        upstream,
        masker: Arc::new(Masker::new(Policy::default(), None).unwrap()),
        audit: Arc::new(AuditLog::open(&audit_path).unwrap()),
        max_body: 64 * 1024,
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
    assert_eq!(report.entries, 1);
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
    assert_eq!(echoed["body"], "name,rrn\n홍길동,[REDACTED:RRN]\n");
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
