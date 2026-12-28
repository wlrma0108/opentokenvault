//! Internal hop over TLS: app -> (mTLS) -> otv-proxy -> echo upstream.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use otv_core::{audit, AuditLog, Masker, Policy};
use otv_proxy::tls::{self, TlsListener};
use otv_proxy::{router, AppState};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use serde_json::Value;

/// A private CA and the certificates it signs.
struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        Self {
            pem,
            issuer: Issuer::new(params, key),
        }
    }

    /// (certificate PEM, key PEM)
    fn sign(&self, common_name: &str, dns: &[&str]) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = dns.iter().map(|s| s.to_string()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

struct Harness {
    url: String,
    addr: std::net::SocketAddr,
    ca: Ca,
    audit_path: std::path::PathBuf,
    upstream_calls: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}

fn write(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    p
}

async fn harness(mutual: bool) -> Harness {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(move |body: String| async move {
        seen.fetch_add(1, Ordering::SeqCst);
        if body == "slow" {
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        body
    });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new();
    let (cert, key) = ca.sign("otv-proxy", &["localhost"]);
    let cert = write(dir.path(), "server.pem", &cert);
    let key = write(dir.path(), "server.key", &key);
    let client_ca = write(dir.path(), "ca.pem", &ca.pem);
    let config = tls::server_config(&cert, &key, mutual.then_some(client_ca.as_path())).unwrap();

    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());
    let state = AppState {
        client: otv_proxy::upstream_client(Duration::from_secs(5), None).unwrap(),
        upstream,
        masker: Arc::new(Masker::new(Policy::default()).unwrap()),
        audit: audit.clone(),
        mask_slots: otv_proxy::mask_slots(),
        max_body: 64 * 1024,
        allow_binary: false,
        pdf_reader: None,
        require_client_cert: mutual,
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
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let limits = otv_proxy::server::Limits {
        header_timeout: Duration::from_secs(1),
        max_connections: 64,
    };
    let front = otv_proxy::server::Front::new(tcp, 64, Duration::from_secs(5));
    let (reloaded, config) = tokio::sync::watch::channel(config);
    let files = tls::TlsFiles {
        cert,
        key,
        client_ca: mutual.then_some(client_ca),
    };
    tokio::spawn(files.watch(Duration::from_millis(50), reloaded));
    let listener = TlsListener::new(front, config);
    tokio::spawn(otv_proxy::server::serve(
        listener,
        router(state),
        limits,
        std::future::pending(),
        std::future::pending(),
    ));
    Harness {
        url: format!("https://localhost:{}", addr.port()),
        addr,
        ca,
        audit_path,
        upstream_calls: calls,
        _dir: dir,
    }
}

fn client(trusted_ca: &str, identity: Option<(String, String)>) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .add_root_certificate(reqwest::Certificate::from_pem(trusted_ca.as_bytes()).unwrap());
    if let Some((cert, key)) = identity {
        b = b.identity(reqwest::Identity::from_pem(format!("{cert}{key}").as_bytes()).unwrap());
    }
    b.build().unwrap()
}

fn audit_entries(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn caller_certificate_is_recorded_in_the_audit_log() {
    let h = harness(true).await;
    let c = client(
        &h.ca.pem,
        Some(h.ca.sign("loan-review", &["loan-review.apps.svc"])),
    );
    let r = c
        .post(format!("{}/v1/x", h.url))
        .body("고객 900101-1234567")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "고객 [REDACTED:RRN]");

    let e = &audit_entries(&h.audit_path)[0];
    assert_eq!(e["event"], "egress");
    assert_eq!(e["detail"]["caller"]["name"], "loan-review.apps.svc");
    let fp = e["detail"]["caller"]["cert_sha256"].as_str().unwrap();
    assert_eq!(fp.len(), 64);
    audit::verify(&h.audit_path).unwrap();
}

#[tokio::test]
async fn one_application_cannot_take_every_place() {
    let h = harness(true).await;
    let loans = client(&h.ca.pem, Some(h.ca.sign("loans", &[])));
    let cards = client(&h.ca.pem, Some(h.ca.sign("cards", &[])));
    let post = |c: &reqwest::Client, body: &'static str| {
        let req = c.post(&h.url).body(body).send();
        async { req.await.unwrap().status().as_u16() }
    };
    let slow = futures_util::future::join_all((0..4).map(|_| post(&loans, "slow")));
    let others = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        tokio::join!(post(&loans, "x"), post(&cards, "x"))
    };
    let (slow, others) = tokio::join!(slow, others);
    assert_eq!(slow, [200; 4]);
    assert_eq!(others, (429, 200));
    assert_eq!(post(&loans, "x").await, 200);
}

#[tokio::test]
async fn common_name_identifies_a_caller_without_alternative_names() {
    let h = harness(true).await;
    let c = client(&h.ca.pem, Some(h.ca.sign("batch-job", &[])));
    let r = c.post(&h.url).body("x").send().await.unwrap();
    assert_eq!(r.status(), 200);
    let e = &audit_entries(&h.audit_path)[0];
    assert_eq!(e["detail"]["caller"]["name"], "batch-job");
}

#[tokio::test]
async fn caller_without_certificate_is_refused_and_audited() {
    let h = harness(true).await;
    let c = client(&h.ca.pem, None);
    let r = c
        .post(format!("{}/v1/900101-1234567", h.url))
        .body("고객")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(h.upstream_calls.load(Ordering::SeqCst), 0);
    let e = &audit_entries(&h.audit_path)[0];
    assert_eq!(e["event"], "egress_blocked");
    assert_eq!(e["detail"]["reason"], "no_client_certificate");
    assert!(!e.to_string().contains("900101"), "{e}");
}

#[tokio::test]
async fn only_the_health_check_is_open_without_a_certificate() {
    let h = harness(true).await;
    let c = client(&h.ca.pem, None);
    let status = |path: &'static str| {
        let req = c.get(format!("{}{path}", h.url)).send();
        async { req.await.unwrap().status().as_u16() }
    };
    assert_eq!(status("/_otv/healthz").await, 200);
    assert_eq!(status("/_otv/metrics").await, 401);
}

#[tokio::test]
async fn certificate_from_another_ca_is_refused() {
    let h = harness(true).await;
    let c = client(&h.ca.pem, Some(Ca::new().sign("loan-review", &[])));
    assert!(c.post(&h.url).body("x").send().await.is_err());
    assert_eq!(h.upstream_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tls_without_client_ca_serves_anonymous_callers() {
    let h = harness(false).await;
    let c = client(&h.ca.pem, None);
    let r = c.post(&h.url).body("x").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(audit_entries(&h.audit_path)[0]["detail"]["caller"].is_null());
}

#[tokio::test]
async fn a_stalled_handshake_does_not_block_other_callers() {
    let h = harness(true).await;
    let mut idle = Vec::new();
    for _ in 0..20 {
        idle.push(tokio::net::TcpStream::connect(h.addr).await.unwrap());
    }
    let c = client(&h.ca.pem, Some(h.ca.sign("loan-review", &[])));
    let r = c.post(&h.url).body("x").send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[test]
fn server_config_rejects_files_without_the_expected_pem() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = Ca::new().sign("otv-proxy", &["localhost"]);
    let cert = write(dir.path(), "server.pem", &cert);
    let key = write(dir.path(), "server.key", &key);
    let empty = write(dir.path(), "empty.pem", "");
    assert!(tls::server_config(&empty, &key, None).is_err());
    assert!(tls::server_config(&cert, &empty, None).is_err());
    assert!(tls::server_config(&cert, &key, Some(empty.as_path())).is_err());
}

#[tokio::test]
async fn a_renewed_certificate_is_used_without_a_restart() {
    let h = harness(false).await;
    let get = |ca: &str| client(ca, None).post(&h.url).body("hi").send();
    let new_ca = Ca::new();
    assert!(get(&h.ca.pem).await.is_ok());
    assert!(get(&new_ca.pem).await.is_err());

    let (cert, key) = new_ca.sign("otv-proxy", &["localhost"]);
    let dir = h.audit_path.parent().unwrap();
    // halfway: certificate and key do not match, so the old ones stay
    write(dir, "server.pem", &cert);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(get(&h.ca.pem).await.is_ok());
    write(dir, "server.key", &key);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(get(&new_ca.pem).await.is_ok());
    assert!(get(&h.ca.pem).await.is_err());
}
