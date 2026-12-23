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
//! * upstream redirects are never followed, so data cannot be bounced to
//!   another host;
//! * bodies above the configured limit are rejected (`413`);
//! * if the audit record cannot be written, nothing is forwarded (`503`).

#![forbid(unsafe_code)]

mod answer;
pub mod metrics;
pub mod pdf;
pub mod report;
pub mod tls;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use otv_core::{AuditLog, Inspection, Markers, MaskStats, Masker, Uninspectable};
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
    /// Counters exposed at `/_otv/metrics`.
    pub metrics: Arc<metrics::Metrics>,
}

/// One masking slot per core.
pub fn mask_slots() -> Arc<tokio::sync::Semaphore> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    Arc::new(tokio::sync::Semaphore::new(cores))
}

/// HTTP client with the proxy's security defaults: no redirects (a 3xx is
/// returned to the caller as is), bounded connect and total time.
pub fn upstream_client(timeout: std::time::Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(timeout)
        .build()
}

/// Build the axum router. `/_otv/healthz` and `/_otv/metrics` are served
/// locally; everything else is masked and forwarded. With
/// `require_client_cert`, only the health check answers callers without a
/// certificate.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/_otv/metrics",
            get(|State(st): State<AppState>| async move {
                (
                    [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
                    st.metrics.render(),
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
    let path = mask_path(&st.masker, req.uri().path(), &mut MaskStats::new());
    let _ = st.audit.append(
        "egress_blocked",
        &request_id,
        json!({"method": method, "path": path, "caller": caller.map(|c| c.to_json()), "reason": reason}),
    );
    st.metrics.blocked(reason);
    error(status, &request_id, msg)
}

const HOP_BY_HOP: [HeaderName; 6] = [
    header::CONNECTION,
    header::HOST,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::TE,
    header::UPGRADE,
];

fn strip_hop_by_hop(h: &mut HeaderMap) {
    for name in HOP_BY_HOP {
        h.remove(name);
    }
    h.remove("proxy-connection");
    h.remove("keep-alive");
}

/// Headers that carry credentials for the upstream. They are forwarded
/// untouched: masking them would break authentication and they are the
/// caller's own secrets, not customer data.
const CREDENTIAL_HEADERS: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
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

/// Mask each path segment after percent-decoding it, so `hong%40bank.kr`
/// is caught as well as `hong@bank.kr`. Untouched segments keep their
/// original encoding byte for byte.
pub fn mask_path(masker: &Masker, path: &str, stats: &mut MaskStats) -> String {
    path.split('/')
        .map(|seg| {
            let decoded = percent_encoding::percent_decode_str(seg).decode_utf8_lossy();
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
            Ok((masker.inspect_text(&k, ins)?, masker.inspect_text(&v, ins)?))
        })
        .collect::<Result<Vec<(String, String)>, Uninspectable>>()?;
    if total(&ins.stats) == before {
        return Ok(query.to_owned());
    }
    Ok(form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish())
}

/// Mask header values in place. Errors if a non-credential header value is
/// not visible ASCII (it could not be inspected).
pub fn mask_headers(
    masker: &Masker,
    headers: &mut HeaderMap,
    stats: &mut MaskStats,
) -> Result<(), String> {
    for (name, value) in headers.iter_mut() {
        if CREDENTIAL_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let text = value.to_str().map_err(|_| name.as_str().to_owned())?;
        let masked = masker.mask_text(text, stats);
        if masked != text {
            *value = masked.parse().map_err(|_| name.as_str().to_owned())?;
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
    if ctype.starts_with("application/x-www-form-urlencoded") {
        let out = mask_query(masker, text, &mut ins)?;
        return Ok((out.into_bytes(), "form", ins));
    }
    if let Ok(mut v) = serde_json::from_str::<Value>(text) {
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
    let caller = caller(&req).map(|c| c.to_json());

    let (parts, body) = req.into_parts();
    let inspection = || {
        let mut ins = Inspection::new(st.allow_binary);
        ins.pdf_reader = st.pdf_reader.clone();
        ins
    };
    let mut url_ins = inspection();
    let path_only = mask_path(&st.masker, parts.uri.path(), &mut url_ins.stats);
    let refuse_attachment = || {
        let _ = st.audit.append(
            "egress_blocked",
            &request_id,
            json!({"method": parts.method.as_str(), "path": path_only, "caller": caller, "reason": "uninspectable_attachment"}),
        );
        st.metrics.blocked("uninspectable_attachment");
        error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &request_id,
            "encoded attachment cannot be inspected",
        )
    };
    let path_q = match parts.uri.query() {
        Some(q) => match mask_pairs(&st.masker, q, &CREDENTIAL_PARAMS, &mut url_ins) {
            Ok(q) => format!("{path_only}?{q}"),
            Err(Uninspectable) => return refuse_attachment(),
        },
        None => path_only.clone(),
    };

    let mut header_stats = MaskStats::new();
    let mut headers = parts.headers.clone();
    strip_hop_by_hop(&mut headers);
    if let Err(name) = mask_headers(&st.masker, &mut headers, &mut header_stats) {
        let _ = st.audit.append(
            "egress_blocked",
            &request_id,
            json!({"method": parts.method.as_str(), "path": path_only, "caller": caller, "reason": "uninspectable_header", "header": name}),
        );
        st.metrics.blocked("uninspectable_header");
        return error(
            StatusCode::BAD_REQUEST,
            &request_id,
            "header value cannot be inspected",
        );
    }

    let bytes = match to_bytes(body, st.max_body).await {
        Ok(b) => b,
        Err(_) => {
            let _ = st.audit.append(
                "egress_blocked",
                &request_id,
                json!({"method": parts.method.as_str(), "path": path_only, "caller": caller, "reason": "body_too_large"}),
            );
            st.metrics.blocked("body_too_large");
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &request_id,
                "request body too large",
            );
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
    let slot = st.mask_slots.acquire().await.expect("never closed");
    let masked = tokio::task::spawn_blocking(move || mask_body(&masker, &ctype, &bytes, ins)).await;
    drop(slot);
    let (out_body, body_kind, mut ins) = match masked {
        Ok(Ok(m)) => m,
        Ok(Err(Refusal::Attachment)) => return refuse_attachment(),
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
            let _ = st.audit.append(
                "egress_blocked",
                &request_id,
                json!({"method": parts.method.as_str(), "path": path_only, "caller": caller, "reason": reason}),
            );
            st.metrics.blocked(reason);
            return error(status, &request_id, msg);
        }
        // the masker panicked: nothing was inspected, so nothing leaves
        Err(_) => {
            st.metrics.blocked("internal_error");
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &request_id,
                "inspection failed",
            );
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
        "path": path_only, // already masked; query string omitted entirely
        "body_kind": body_kind,
        "bytes_in": bytes_in,
        "bytes_out": out_body.len(),
        "masked": {"body": ins.stats, "url": url_ins.stats, "headers": header_stats},
        "encoded": {"decoded": ins.decoded + url_ins.decoded, "pdf_as_text": ins.pdfs, "uninspected": ins.opaque + url_ins.opaque},
        "restorable": markers.as_ref().map_or(0, Markers::len),
        "policy": st.masker.policy(),
    });
    if let Err(e) = st.audit.append("egress", &request_id, detail) {
        tracing::error!(%request_id, error = %e, "audit append failed; refusing to forward");
        st.metrics.blocked("audit_unavailable");
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            &request_id,
            "audit unavailable",
        );
    }
    let total = total(&ins.stats) + total(&url_ins.stats) + total(&header_stats);
    tracing::info!(%request_id, method = %parts.method, path = %path_only, masked = total, "egress");

    let url = format!("{}{}", st.upstream, path_q);
    let started = std::time::Instant::now();
    let upstream = st
        .client
        .request(parts.method.clone(), url)
        .headers(headers)
        .body(out_body)
        .send()
        .await;

    let resp = match upstream {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%request_id, error = %e, "upstream error");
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
    let body = match markers {
        None => Body::from_stream(resp.bytes_stream()),
        Some(markers) => match answer::restored(resp, &mut rh, markers).await {
            Ok(body) => body,
            Err(e) => {
                tracing::warn!(%request_id, error = %e, "upstream error");
                st.metrics.upstream_error();
                return error(
                    StatusCode::BAD_GATEWAY,
                    &request_id,
                    "upstream answer was cut off",
                );
            }
        },
    };
    let mut out = Response::new(body);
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
