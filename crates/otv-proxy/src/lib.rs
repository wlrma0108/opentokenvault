//! # otv-proxy
//!
//! A reverse proxy placed between internal applications and external
//! LLM / SaaS APIs. Every request body is scanned and masked by
//! [`otv_core::Masker`] **before** it leaves the network, and every request
//! is recorded in the hash-chained [`otv_core::AuditLog`].
//!
//! What is inspected: the URL path (percent-decoded per segment), every query
//! parameter value, header values (except credentials such as
//! `Authorization`), and the body (JSON string values recursively, or plain
//! text), including base64 attachments and `data:` URLs inside the query and
//! body.
//!
//! Callers can be required to present a client certificate ([`tls`]); every
//! audit record then names the calling application.
//!
//! Security posture (fail closed):
//! * bodies that are not UTF-8 text are rejected (`415`) – they cannot be inspected;
//! * attachments that do not decode to text (images, scanned PDFs) are rejected (`415`)
//!   unless `allow_binary` is set; PDFs with text leave as masked text ([`pdf`]);
//! * header values that are not visible ASCII are rejected (`400`);
//! * upstream redirects are never followed, and the caller only gets to see
//!   those that lead back through the proxy;
//! * bodies above the configured limit are rejected (`413`);
//! * if the audit record cannot be written, nothing is forwarded (`503`).

#![forbid(unsafe_code)]

mod answer;
pub mod blocked;
pub mod callers;
pub mod metrics;
pub mod pdf;
pub mod report;
pub mod server;
pub mod tls;

use std::sync::Arc;

use axum::body::{to_bytes, Body, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use otv_core::{AuditError, AuditLog, Inspection, Markers, MaskStats, Masker, Uninspectable};
use rand::RngCore;
use serde_json::{json, Value};

/// Shared proxy state.
#[derive(Clone)]
pub struct AppState {
    /// HTTP client used for upstream calls.
    pub client: reqwest::Client,
    /// Upstream base URL, e.g. `https://api.example.com` (no trailing slash).
    pub upstream: String,
    /// Masking engine.
    pub masker: Arc<Masker>,
    /// Audit log.
    pub audit: Arc<AuditLog>,
    /// Bodies being masked at the same time ([`mask_slots`]).
    pub mask_slots: Arc<tokio::sync::Semaphore>,
    /// Maximum request body size in bytes.
    pub max_body: usize,
    /// Forward binary attachments (images, PDFs) without inspecting them.
    pub allow_binary: bool,
    /// Reads PDF attachments so that their masked text is sent instead
    /// ([`pdf::reader`]); `None` refuses them.
    pub pdf_reader: Option<otv_core::PdfReader>,
    /// Refuse callers that did not present a client certificate (mTLS).
    pub require_client_cert: bool,
    /// Requests in flight at the same time ([`request_slots`]), most of them
    /// waiting for the upstream's answer.
    pub request_slots: Arc<tokio::sync::Semaphore>,
    /// How many of them there are.
    pub max_requests: usize,
    /// Memory for the bodies of these requests.
    pub body_memory: BodyMemory,
    /// What each verified caller may have of the two.
    pub callers: callers::Callers,
    /// Memory for answers that are collected to be restored.
    pub answer_memory: BodyMemory,
    /// Records refused requests.
    pub blocked: blocked::Blocked,
    /// Memory for the documents being masked ([`MASK_MEMORY`]).
    pub mask_memory: BodyMemory,
    /// How long a request waits for either before it gets `503`.
    pub queue_timeout: std::time::Duration,
    /// Time a caller has to send its whole body.
    pub body_timeout: std::time::Duration,
    /// Counters exposed at `/_otv/metrics`.
    pub metrics: Arc<metrics::Metrics>,
}

/// One masking slot per core.
pub fn mask_slots() -> Arc<tokio::sync::Semaphore> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    Arc::new(tokio::sync::Semaphore::new(cores))
}

/// Slots for requests in flight.
pub fn request_slots(n: usize) -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(n))
}

/// Memory for JSON documents while they are masked, in bytes. A parsed document
/// is up to fifty times the size of its text (`[0,0,0,…]`).
pub const MASK_MEMORY: usize = 256 * 1024 * 1024;

/// Upper estimate of the memory it takes to parse and mask `body`.
fn mask_cost(body: &[u8]) -> u64 {
    let values = body
        .iter()
        .filter(|b| matches!(b, b',' | b':' | b'[' | b'{'))
        .count();
    (body.len() * 4 + values * 160) as u64
}

/// Memory for request bodies, handed out by the size a request announces, so
/// that a few large bodies and hundreds of small ones both fit.
#[derive(Clone)]
pub struct BodyMemory {
    kib: Arc<tokio::sync::Semaphore>,
    total: u32,
}

impl BodyMemory {
    /// Room for `bytes` in total.
    pub fn new(bytes: usize) -> Self {
        let max = tokio::sync::Semaphore::MAX_PERMITS.min(u32::MAX as usize);
        let kib = (bytes / 1024).clamp(1, max);
        Self {
            kib: Arc::new(tokio::sync::Semaphore::new(kib)),
            total: kib as u32,
        }
    }

    /// Wait for room for one body. A body larger than everything gets it all.
    async fn reserve(&self, bytes: u64) -> tokio::sync::OwnedSemaphorePermit {
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX);
        let kib = kib.clamp(1, self.total);
        let room = self.kib.clone().acquire_many_owned(kib);
        room.await.expect("never closed")
    }

    /// [`BodyMemory::reserve`] without waiting.
    fn try_reserve(&self, bytes: u64) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX);
        let kib = kib.clamp(1, self.total);
        self.kib.clone().try_acquire_many_owned(kib).ok()
    }
}

/// Write an audit entry without blocking the async worker. Returns once the
/// entry is on disk.
async fn record(
    audit: &AuditLog,
    event: &str,
    request_id: &str,
    detail: Value,
) -> Result<(), AuditError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    audit.submit(event, request_id, detail, move |r| {
        let _ = tx.send(r.map(|_| ()));
    });
    rx.await.unwrap_or(Err(AuditError::Failed))
}

/// The outcome of a request whose `egress` entry is written. If the caller
/// hangs up, hyper drops the handler halfway: the outcome is then recorded on
/// drop, so that no request is left without one.
struct Outcome {
    audit: Arc<AuditLog>,
    request_id: String,
    /// The request was handed to the HTTP client.
    sent: bool,
    recorded: bool,
}

impl Outcome {
    async fn record(mut self, detail: Value) -> Result<(), AuditError> {
        self.recorded = true;
        record(&self.audit, "egress_result", &self.request_id, detail).await
    }
}

impl Drop for Outcome {
    fn drop(&mut self) {
        if !self.recorded {
            let detail = json!({"error": "cancelled", "sent": self.sent});
            self.audit
                .submit("egress_result", &self.request_id, detail, |_| ());
        }
    }
}

/// An upstream error for the log: without the URL, which can hold the
/// caller's API key, and with the reason behind it.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        text = format!("{text}: {s}");
        source = s.source();
    }
    text
}

/// HTTP client with the proxy's security defaults: no redirects (a 3xx is
/// returned to the caller as is), bounded connect and total time. The
/// `http_proxy` family of environment variables is ignored: where requests go
/// is decided by the options alone.
pub fn upstream_client(
    timeout: std::time::Duration,
    via: Option<reqwest::Proxy>,
) -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::Client::builder().no_proxy();
    match via {
        Some(proxy) => builder.proxy(proxy),
        None => builder,
    }
    .redirect(reqwest::redirect::Policy::none())
    .connect_timeout(std::time::Duration::from_secs(10))
    // Load balancers commonly drop idle connections after 60 s. A request sent
    // on one of those just then fails.
    .pool_idle_timeout(std::time::Duration::from_secs(50))
    .timeout(timeout)
    .build()
}

/// Is the proxy able to forward requests? Not while the audit log cannot be
/// written: every request would be refused. The process is still healthy, and
/// a restart would not help, so `/_otv/healthz` does not look at this.
async fn ready(State(st): State<AppState>) -> Response {
    if st.audit.is_writable() {
        return Json(json!({"status": "ready"})).into_response();
    }
    let reason = Json(json!({"status": "audit log unavailable"}));
    (StatusCode::SERVICE_UNAVAILABLE, reason).into_response()
}

/// Build the axum router. `/_otv/healthz`, `/_otv/readyz` and
/// `/_otv/metrics` are served locally; everything else is masked and forwarded. With
/// `require_client_cert`, only the first two answer callers without a
/// certificate.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/_otv/metrics",
            get(|State(st): State<AppState>| async move {
                (
                    [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
                    st.metrics.render(
                        st.audit.is_writable(),
                        st.max_requests - st.request_slots.available_permits(),
                    ),
                )
            }),
        )
        .fallback(forward)
        .layer(middleware::from_fn_with_state(state.clone(), admit))
        // after the layer: probes cannot present a certificate
        .route(
            "/_otv/healthz",
            get(|| async { Json(json!({"status": "ok"})) }),
        )
        .route("/_otv/readyz", get(ready))
        .with_state(state)
}

/// The verified caller of a request, if the connection had a certificate.
fn caller(req: &Request) -> Option<Arc<tls::Caller>> {
    req.extensions()
        .get::<ConnectInfo<tls::Peer>>()
        .and_then(|ConnectInfo(peer)| peer.0.clone())
}

fn new_request_id() -> String {
    let mut rid = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rid);
    hex::encode(rid)
}

/// Refuse, and record, requests that are not worth inspecting: no client
/// certificate where one is required, or a made-up method. A method can be
/// any word, so an unknown one could carry data out; it is not logged either.
async fn admit(State(st): State<AppState>, req: Request, next: Next) -> Response {
    use axum::http::Method;
    let known_method = matches!(
        *req.method(),
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    );
    let caller = caller(&req);
    let (reason, status, msg) = if st.require_client_cert && caller.is_none() {
        (
            "no_client_certificate",
            StatusCode::UNAUTHORIZED,
            "client certificate required",
        )
    } else if !known_method {
        (
            "unsupported_method",
            StatusCode::METHOD_NOT_ALLOWED,
            "unsupported method",
        )
    } else {
        return next.run(req).await;
    };
    let method = known_method.then(|| req.method().as_str());
    let request_id = new_request_id();
    let path = loggable_path(&mask_path(
        &st.masker,
        req.uri().path(),
        &mut MaskStats::new(),
    ));
    let name = caller.as_ref().map(|c| c.name.clone());
    let detail = json!({"method": method, "path": path, "caller": caller.map(|c| c.to_json()), "reason": reason});
    st.blocked.record(reason, name, &request_id, detail).await;
    st.metrics.blocked(reason);
    error(status, &request_id, msg)
}

/// Headers for this hop only (RFC 9110, 7.6.1). `Proxy-Authorization` is meant
/// for us or a proxy before us: the upstream must not see that password.
/// `Expect` was answered when we read the body.
const HOP_BY_HOP: [HeaderName; 10] = [
    header::CONNECTION,
    header::EXPECT,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TRAILER,
    header::HOST,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::TE,
    header::UPGRADE,
];

fn strip_hop_by_hop(h: &mut HeaderMap) {
    // `Connection` names further ones
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named {
        h.remove(name);
    }
    for name in HOP_BY_HOP {
        h.remove(name);
    }
    h.remove("proxy-connection");
    h.remove("keep-alive");
}

/// Keep the caller coming through the proxy: a client that follows a redirect
/// to the upstream's own address would send its unmasked body there. Places
/// below `upstream` become paths on the proxy, others are taken out.
fn rewrite_location(h: &mut HeaderMap, upstream: &str, requested: &str) {
    for name in [header::LOCATION, header::CONTENT_LOCATION] {
        let Some(value) = h.remove(&name) else {
            continue;
        };
        let target = value.to_str().ok().and_then(|v| {
            let to = url::Url::parse(requested).ok()?.join(v).ok()?;
            let base = url::Url::parse(upstream).ok()?;
            let below = to
                .as_str()
                .strip_prefix(base.as_str().trim_end_matches('/'))?;
            match below.as_bytes().first() {
                None => Some("/".to_owned()),
                // "//host" would name another host
                Some(b'/') if !below.starts_with("//") => Some(below.to_owned()),
                Some(b'?' | b'#') => Some(format!("/{below}")),
                _ => None,
            }
        });
        if let Some(v) = target.and_then(|t| t.parse().ok()) {
            h.insert(name, v);
        }
    }
}

/// Headers added on the way that describe the internal network.
fn strip_internal(h: &mut HeaderMap) {
    for name in [
        "forwarded",
        "via",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-server",
        "x-real-ip",
        "x-original-forwarded-for",
        "x-envoy-external-address",
    ] {
        h.remove(name);
    }
}

/// Headers that carry credentials for the upstream. They are forwarded
/// untouched: masking them would break authentication and they are the
/// caller's own secrets, not customer data.
const CREDENTIAL_HEADERS: [&str; 6] = [
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-amz-security-token",
];

/// Query parameters that carry the caller's credential for the upstream, as
/// the headers above do (`?key=AIza…` for Gemini).
const CREDENTIAL_PARAMS: [&str; 5] = ["key", "api_key", "api-key", "apikey", "access_token"];

/// Characters escaped when a masked value is written back into a path
/// segment (RFC 3986 `pchar` minus what our markers need).
const SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'*')
    .remove(b'@')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=');

/// Percent-decode until nothing changes: servers behind servers decode twice.
/// `None` if it goes on for longer than anyone encodes in good faith.
fn decode_fully(s: &str) -> Option<String> {
    let mut text = s.to_owned();
    for _ in 0..4 {
        let next = percent_encoding::percent_decode_str(&text)
            .decode_utf8_lossy()
            .into_owned();
        if next == text {
            return Some(text);
        }
        text = next;
    }
    None
}

/// Does the path climb out of the upstream's base path, or could a server
/// read it that way?
fn path_escapes(path: &str) -> bool {
    path.split('/').any(|seg| match decode_fully(seg) {
        Some(d) => d.split(['/', '\\']).any(|p| matches!(p, "." | "..")),
        None => true,
    })
}

/// Mask each path segment after percent-decoding it, so `hong%40bank.kr`
/// is caught as well as `hong@bank.kr`. Untouched segments keep their
/// original encoding byte for byte.
pub fn mask_path(masker: &Masker, path: &str, stats: &mut MaskStats) -> String {
    path.split('/')
        .map(|seg| {
            let decoded = decode_fully(seg).unwrap_or_else(|| seg.to_owned());
            let masked = masker.mask_text(&decoded, stats);
            if masked == decoded {
                seg.to_owned()
            } else {
                percent_encoding::utf8_percent_encode(&masked, SEGMENT).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A masked path as the logs may hold it. API paths are ASCII; a segment that
/// is not may be a name no detector recognised.
fn loggable_path(masked: &str) -> String {
    masked
        .split('/')
        .map(|seg| match decode_fully(seg) {
            Some(d) if d.is_ascii() && d.len() <= 128 => seg,
            _ => "[NOT_LOGGED]",
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Mask query parameter names and values (`application/x-www-form-urlencoded`
/// decoding). Also used for form-encoded request bodies. Returns the original
/// string when nothing was found, and fails if a value cannot be inspected.
pub fn mask_query(
    masker: &Masker,
    query: &str,
    ins: &mut Inspection,
) -> Result<String, Uninspectable> {
    mask_pairs(masker, query, &[], ins)
}

/// [`mask_query`] with `credentials`: names whose value passes if it is one
/// credential and nothing else.
fn mask_pairs(
    masker: &Masker,
    query: &str,
    credentials: &[&str],
    ins: &mut Inspection,
) -> Result<String, Uninspectable> {
    let before = total(&ins.stats);
    let pairs = form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| {
            if credentials.contains(&k.as_ref()) && masker.is_secret(&v) {
                return Ok((k.into_owned(), v.into_owned()));
            }
            Ok((
                inspect_param(masker, &k, ins)?,
                inspect_param(masker, &v, ins)?,
            ))
        })
        .collect::<Result<Vec<(String, String)>, Uninspectable>>()?;
    if total(&ins.stats) == before {
        return Ok(query.to_owned());
    }
    Ok(form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish())
}

/// Mask one decoded parameter, also if it was percent-encoded twice.
fn inspect_param(
    masker: &Masker,
    text: &str,
    ins: &mut Inspection,
) -> Result<String, Uninspectable> {
    let before = total(&ins.stats);
    let masked = masker.inspect_text(text, ins)?;
    if total(&ins.stats) > before || !text.contains('%') {
        return Ok(masked);
    }
    let decoded = decode_fully(text).ok_or(Uninspectable)?;
    let masked = masker.inspect_text(&decoded, ins)?;
    Ok(if total(&ins.stats) > before {
        masked
    } else {
        text.to_owned()
    })
}

/// Mask header values in place. Errors if a non-credential header value is
/// not visible ASCII (it could not be inspected).
pub fn mask_headers(
    masker: &Masker,
    headers: &mut HeaderMap,
    ins: &mut Inspection,
) -> Result<(), String> {
    // A name cannot be masked: the upstream would not know the header. Case
    // is lost, so only what survives lower case is found.
    let identifies = |name: &str| !masker.detector().scan(name).is_empty();
    if headers.keys().any(|n| identifies(n.as_str())) {
        return Err("(name not logged)".into());
    }
    for (name, value) in headers.iter_mut() {
        if CREDENTIAL_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let failed = || name.as_str().to_owned();
        let text = value.to_str().map_err(|_| failed())?;
        let masked = inspect_param(masker, text, ins).map_err(|_| failed())?;
        if masked != text {
            *value = masked.parse().map_err(|_| failed())?;
        }
    }
    Ok(())
}

fn total(s: &MaskStats) -> usize {
    s.values().sum()
}

fn error(status: StatusCode, request_id: &str, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": msg, "request_id": request_id})),
    )
        .into_response()
}

/// Why a body was not forwarded.
enum Refusal {
    NotText,
    UnparsableJson,
    Attachment,
}

impl From<Uninspectable> for Refusal {
    fn from(_: Uninspectable) -> Self {
        Refusal::Attachment
    }
}

/// Mask a request body. Returns the new body, its kind and the totals.
fn mask_body(
    masker: &Masker,
    ctype: &str,
    bytes: &[u8],
    mut ins: Inspection,
) -> Result<(Vec<u8>, &'static str, Inspection), Refusal> {
    if bytes.is_empty() {
        return Ok((Vec::new(), "empty", ins));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::NotText)?;
    if masker.policy().restores() {
        ins.markers = Some(Markers::above(text));
    }
    // What the body is counts, not what the header calls it: JSON labelled as
    // a form or as text is still read field by field.
    let form = ctype.starts_with("application/x-www-form-urlencoded");
    let json = serde_json::from_str::<Value>(text).ok();
    if form && !json.as_ref().is_some_and(|v| v.is_object() || v.is_array()) {
        let out = mask_query(masker, text, &mut ins)?;
        return Ok((out.into_bytes(), "form", ins));
    }
    if let Some(mut v) = json {
        masker.inspect_json(&mut v, &mut ins)?;
        let out = serde_json::to_vec(&v).expect("serializable");
        return Ok((out, "json", ins));
    }
    // A JSON body we cannot parse (malformed, or nested past the parser's
    // depth limit) cannot be inspected field by field: refuse it.
    let looks_json = ctype.contains("json")
        || (ctype.is_empty() || ctype.starts_with("application/octet-stream"))
            && matches!(text.trim_start().as_bytes().first(), Some(b'{' | b'['));
    if looks_json {
        return Err(Refusal::UnparsableJson);
    }
    let out = masker.inspect_text(text, &mut ins)?;
    Ok((out.into_bytes(), "text", ins))
}

async fn forward(State(st): State<AppState>, req: Request) -> Response {
    let request_id = new_request_id();
    let app = caller(&req);
    let caller = app.as_ref().map(|c| c.to_json());

    let (parts, body) = req.into_parts();
    let inspection = || {
        let mut ins = Inspection::new(st.allow_binary);
        ins.pdf_reader = st.pdf_reader.clone();
        ins
    };
    let mut url_ins = inspection();
    let path_only = mask_path(&st.masker, parts.uri.path(), &mut url_ins.stats);
    let log_path = loggable_path(&path_only);
    // `header` names the offending header, for the log.
    let refuse = |reason: &'static str,
                  status: StatusCode,
                  msg: &'static str,
                  header: Option<&str>| {
        let mut detail = json!({"method": parts.method.as_str(), "path": log_path, "caller": caller, "reason": reason});
        if let Some(name) = header {
            detail["header"] = name.into();
        }
        let (st, request_id) = (&st, &request_id);
        let name = app.as_ref().map(|c| c.name.clone());
        async move {
            st.blocked.record(reason, name, request_id, detail).await;
            st.metrics.blocked(reason);
            error(status, request_id, msg)
        }
    };
    let refuse_attachment = || {
        refuse(
            "uninspectable_attachment",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "encoded attachment cannot be inspected",
            None,
        )
    };
    if path_escapes(parts.uri.path()) {
        return refuse(
            "unsafe_path",
            StatusCode::BAD_REQUEST,
            "path contains dot segments",
            None,
        )
        .await;
    }
    // Both are held until the answer is on its way. The body is not read
    // before there is room for it.
    if body.size_hint().lower() > st.max_body as u64 {
        return refuse(
            "body_too_large",
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
            None,
        )
        .await;
    }
    let size = body.size_hint().upper().unwrap_or(u64::MAX);
    let size = size.min(st.max_body as u64);
    // The caller's own share first: while one waits for that, it takes nothing
    // from the others.
    let turn = tokio::time::Instant::now() + st.queue_timeout;
    let place = match &app {
        Some(app) => {
            let Ok(place) = tokio::time::timeout_at(turn, st.callers.enter(app, size)).await else {
                return refuse(
                    "caller_limit",
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many requests of this application in flight",
                    None,
                )
                .await;
            };
            Some(place)
        }
        None => None,
    };
    let slots = async {
        let slot = st.request_slots.clone().acquire_owned();
        let slot = slot.await.expect("never closed");
        Arc::new((place, slot, st.body_memory.reserve(size).await))
    };
    let Ok(slots) = tokio::time::timeout_at(turn, slots).await else {
        return refuse(
            "too_many_requests",
            StatusCode::SERVICE_UNAVAILABLE,
            "too many requests in flight",
            None,
        )
        .await;
    };
    let path_q = match parts.uri.query() {
        Some(q) => match mask_pairs(&st.masker, q, &CREDENTIAL_PARAMS, &mut url_ins) {
            Ok(q) => format!("{path_only}?{q}"),
            Err(Uninspectable) => return refuse_attachment().await,
        },
        None => path_only.clone(),
    };

    let mut header_ins = Inspection::new(false);
    let mut headers = parts.headers.clone();
    strip_hop_by_hop(&mut headers);
    strip_internal(&mut headers);
    if let Err(name) = mask_headers(&st.masker, &mut headers, &mut header_ins) {
        return refuse(
            "uninspectable_header",
            StatusCode::BAD_REQUEST,
            "header cannot be inspected",
            Some(&name),
        )
        .await;
    }
    let header_stats = header_ins.stats;

    let bytes = match tokio::time::timeout(st.body_timeout, to_bytes(body, st.max_body)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            let too_large = std::error::Error::source(&e)
                .is_some_and(|e| e.is::<http_body_util::LengthLimitError>());
            let (reason, status, msg) = match too_large {
                true => (
                    "body_too_large",
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large",
                ),
                // the caller hung up, or the framing is wrong
                false => (
                    "body_incomplete",
                    StatusCode::BAD_REQUEST,
                    "request body could not be read",
                ),
            };
            return refuse(reason, status, msg, None).await;
        }
        Err(_) => {
            return refuse(
                "body_timeout",
                StatusCode::REQUEST_TIMEOUT,
                "request body took too long",
                None,
            )
            .await
        }
    };

    // Masking is pure CPU work, so it runs off the async workers: one large
    // body must not hold up health checks and other callers. The slots keep
    // many large bodies from starting more threads than there are cores.
    let ctype = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let bytes_in = bytes.len();
    let ins = inspection();
    let masker = st.masker.clone();
    let memory = st.mask_memory.reserve(mask_cost(&bytes)).await;
    let slot = st.mask_slots.clone().acquire_owned().await;
    // The work goes on if the caller hangs up, so it keeps what it occupies.
    let held = (slots.clone(), memory, slot);
    let masked = tokio::task::spawn_blocking(move || {
        let _held = held;
        mask_body(&masker, &ctype, &bytes, ins)
    })
    .await;
    let (out_body, body_kind, mut ins) = match masked {
        Ok(Ok(m)) => m,
        Ok(Err(Refusal::Attachment)) => return refuse_attachment().await,
        Ok(Err(refusal)) => {
            let (reason, status, msg) = match refusal {
                Refusal::NotText => (
                    "non_text_body",
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "non-text body cannot be inspected",
                ),
                _ => (
                    "unparsable_json",
                    StatusCode::BAD_REQUEST,
                    "JSON body could not be parsed for inspection",
                ),
            };
            return refuse(reason, status, msg, None).await;
        }
        // the masker panicked: nothing was inspected, so nothing leaves
        Err(_) => {
            return refuse(
                "internal_error",
                StatusCode::INTERNAL_SERVER_ERROR,
                "inspection failed",
                None,
            )
            .await;
        }
    };

    let markers = ins.markers.take().filter(|m| !m.is_empty());
    if markers.is_some() {
        // a compressed answer could not be restored
        headers.insert(
            header::ACCEPT_ENCODING,
            header::HeaderValue::from_static("identity"),
        );
    }

    // Audit first; if it fails, nothing leaves (fail closed).
    let detail = json!({
        "method": parts.method.as_str(),
        "caller": caller,
        "path": log_path, // already masked; query string omitted entirely
        "body_kind": body_kind,
        "bytes_in": bytes_in,
        "bytes_out": out_body.len(),
        "masked": {"body": ins.stats, "url": url_ins.stats, "headers": header_stats},
        "encoded": {"decoded": ins.decoded + url_ins.decoded, "pdf_as_text": ins.pdfs, "uninspected": ins.opaque + url_ins.opaque},
        "restorable": markers.as_ref().map_or(0, Markers::len),
        "policy": st.masker.policy(),
    });
    let mut outcome = Outcome {
        audit: st.audit.clone(),
        request_id: request_id.clone(),
        sent: false,
        recorded: false,
    };
    if let Err(e) = record(&st.audit, "egress", &request_id, detail).await {
        outcome.recorded = true; // there is no request to give an outcome for
        tracing::error!(%request_id, error = %e, "audit append failed; refusing to forward");
        st.metrics.blocked("audit_unavailable");
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            &request_id,
            "audit unavailable",
        );
    }
    let total = total(&ins.stats) + total(&url_ins.stats) + total(&header_stats);
    tracing::info!(%request_id, method = %parts.method, path = %log_path, masked = total, "egress");

    let url = format!("{}{}", st.upstream, path_q);
    outcome.sent = true;
    let started = std::time::Instant::now();
    let upstream = st
        .client
        .request(parts.method.clone(), &url)
        .headers(headers)
        .body(out_body)
        .send()
        .await;

    // What became of the request. The answer is already here, so a failure to
    // record it does not hold it back; the next request will be refused.
    let result = match &upstream {
        Ok(r) => json!({"status": r.status().as_u16()}),
        Err(e) if e.is_connect() => json!({"error": "not_connected"}),
        Err(e) if e.is_timeout() => json!({"error": "timeout"}),
        Err(_) => json!({"error": "failed"}),
    };
    if let Err(e) = outcome.record(result).await {
        tracing::error!(%request_id, error = %e, "audit append failed");
    }

    let resp = match upstream {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%request_id, error = describe(e), "upstream error");
            st.metrics.upstream_error();
            return error(
                StatusCode::BAD_GATEWAY,
                &request_id,
                "upstream request failed",
            );
        }
    };

    st.metrics.forwarded(
        &[&ins.stats, &url_ins.stats, &header_stats],
        started.elapsed(),
    );
    let status = resp.status();
    let mut rh = resp.headers().clone();
    strip_hop_by_hop(&mut rh);
    rewrite_location(&mut rh, &st.upstream, &url);
    let mut progress = answer::Progress::new(&st, &request_id);
    if parts.method == axum::http::Method::HEAD
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        progress.complete(); // there is no body to wait for
    }
    let body = match markers {
        None => Body::from_stream(resp.bytes_stream()),
        Some(markers) => match answer::restored(resp, &mut rh, markers, &st).await {
            Ok(body) => body,
            Err(e) => {
                progress.cut("failed");
                tracing::warn!(%request_id, error = describe(e), "upstream error");
                st.metrics.upstream_error();
                return error(
                    StatusCode::BAD_GATEWAY,
                    &request_id,
                    "upstream answer was cut off",
                );
            }
        },
    };
    let mut out = Response::new(progress.follow(body));
    *out.status_mut() = status;
    *out.headers_mut() = rh;
    out.headers_mut().insert(
        "x-otv-request-id",
        request_id.parse().expect("hex is a valid header"),
    );
    out.headers_mut().insert(
        "x-otv-masked",
        total.to_string().parse().expect("digits are valid"),
    );
    out
}
