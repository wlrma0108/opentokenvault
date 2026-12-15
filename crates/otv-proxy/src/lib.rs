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
//! text).
//!
//! Security posture (fail closed):
//! * bodies that are not UTF-8 text are rejected (`415`) – they cannot be inspected;
//! * header values that are not visible ASCII are rejected (`400`);
//! * upstream redirects are never followed, so data cannot be bounced to
//!   another host;
//! * bodies above the configured limit are rejected (`413`);
//! * if the audit record cannot be written, nothing is forwarded (`503`).

#![forbid(unsafe_code)]

pub mod metrics;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use otv_core::{AuditLog, MaskStats, Masker};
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
    /// Maximum request body size in bytes.
    pub max_body: usize,
    /// Counters exposed at `/_otv/metrics`.
    pub metrics: Arc<metrics::Metrics>,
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

/// Build the axum router. `/_otv/healthz` is served locally; everything
/// else is masked and forwarded.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/_otv/healthz",
            get(|| async { Json(json!({"status": "ok"})) }),
        )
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
        .with_state(state)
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
/// decoding). Also used for form-encoded request bodies. Returns the original string when nothing was found.
pub fn mask_query(masker: &Masker, query: &str, stats: &mut MaskStats) -> String {
    let before: usize = stats.values().sum();
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (masker.mask_text(&k, stats), masker.mask_text(&v, stats)))
        .collect();
    if stats.values().sum::<usize>() == before {
        return query.to_owned();
    }
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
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

async fn forward(State(st): State<AppState>, req: Request) -> Response {
    let mut rid = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rid);
    let request_id = hex::encode(rid);

    let (parts, body) = req.into_parts();
    let mut url_stats = MaskStats::new();
    let path_only = mask_path(&st.masker, parts.uri.path(), &mut url_stats);
    let path_q = match parts.uri.query() {
        Some(q) => format!("{path_only}?{}", mask_query(&st.masker, q, &mut url_stats)),
        None => path_only.clone(),
    };

    let mut header_stats = MaskStats::new();
    let mut headers = parts.headers.clone();
    strip_hop_by_hop(&mut headers);
    if let Err(name) = mask_headers(&st.masker, &mut headers, &mut header_stats) {
        let _ = st.audit.append(
            "egress_blocked",
            &request_id,
            json!({"method": parts.method.as_str(), "path": path_only, "reason": "uninspectable_header", "header": name}),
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
                json!({"method": parts.method.as_str(), "path": path_only, "reason": "body_too_large"}),
            );
            st.metrics.blocked("body_too_large");
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &request_id,
                "request body too large",
            );
        }
    };

    let mut stats = MaskStats::new();
    let (out_body, body_kind) = if bytes.is_empty() {
        (Vec::new(), "empty")
    } else {
        let Ok(text) = std::str::from_utf8(&bytes) else {
            let _ = st.audit.append(
                "egress_blocked",
                &request_id,
                json!({"method": parts.method.as_str(), "path": path_only, "reason": "non_text_body"}),
            );
            st.metrics.blocked("non_text_body");
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &request_id,
                "non-text body cannot be inspected",
            );
        };
        let ctype = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let looks_json = ctype.contains("json")
            || (ctype.is_empty() || ctype.starts_with("application/octet-stream"))
                && matches!(text.trim_start().as_bytes().first(), Some(b'{' | b'['));
        if ctype.starts_with("application/x-www-form-urlencoded") {
            (
                mask_query(&st.masker, text, &mut stats).into_bytes(),
                "form",
            )
        } else {
            match serde_json::from_str::<Value>(text) {
                Ok(mut v) => {
                    st.masker.mask_json(&mut v, &mut stats);
                    (serde_json::to_vec(&v).expect("serializable"), "json")
                }
                // A JSON body we cannot parse (malformed, or nested past the
                // parser's depth limit) may hide identifiers in `\uXXXX`
                // escapes that text matching cannot see: refuse it.
                Err(_) if looks_json => {
                    let _ = st.audit.append(
                        "egress_blocked",
                        &request_id,
                        json!({"method": parts.method.as_str(), "path": path_only, "reason": "unparsable_json"}),
                    );
                    st.metrics.blocked("unparsable_json");
                    return error(
                        StatusCode::BAD_REQUEST,
                        &request_id,
                        "JSON body could not be parsed for inspection",
                    );
                }
                Err(_) => (st.masker.mask_text(text, &mut stats).into_bytes(), "text"),
            }
        }
    };

    // Audit first; if it fails, nothing leaves (fail closed).
    let detail = json!({
        "method": parts.method.as_str(),
        "path": path_only, // already masked; query string omitted entirely
        "body_kind": body_kind,
        "bytes_in": bytes.len(),
        "bytes_out": out_body.len(),
        "masked": {"body": stats, "url": url_stats, "headers": header_stats},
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
    let total = total(&stats) + total(&url_stats) + total(&header_stats);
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

    st.metrics
        .forwarded(&[&stats, &url_stats, &header_stats], started.elapsed());
    let status = resp.status();
    let mut rh = resp.headers().clone();
    strip_hop_by_hop(&mut rh);
    let mut out = Response::new(Body::from_stream(resp.bytes_stream()));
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
