//! # otv-proxy
//!
//! A reverse proxy placed between internal applications and external
//! LLM / SaaS APIs. Every request body is scanned and masked by
//! [`otv_core::Masker`] **before** it leaves the network, and every request
//! is recorded in the hash-chained [`otv_core::AuditLog`].
//!
//! Security posture (fail closed):
//! * bodies that are not UTF-8 text are rejected (`415`) – they cannot be inspected;
//! * bodies above the configured limit are rejected (`413`);
//! * if the audit record cannot be written, nothing is forwarded (`503`).

#![forbid(unsafe_code)]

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
}

/// Build the axum router. `/_otv/healthz` is served locally; everything
/// else is masked and forwarded.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/_otv/healthz",
            get(|| async { Json(json!({"status": "ok"})) }),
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
    let path_q = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_owned();
    let path_only = parts.uri.path().to_owned();

    let bytes = match to_bytes(body, st.max_body).await {
        Ok(b) => b,
        Err(_) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &request_id,
                "request body too large",
            )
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
            return error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &request_id,
                "non-text body cannot be inspected",
            );
        };
        match serde_json::from_str::<Value>(text) {
            Ok(mut v) => {
                st.masker.mask_json(&mut v, &mut stats);
                (serde_json::to_vec(&v).expect("serializable"), "json")
            }
            Err(_) => (st.masker.mask_text(text, &mut stats).into_bytes(), "text"),
        }
    };

    // Audit first; if it fails, nothing leaves (fail closed).
    let detail = json!({
        "method": parts.method.as_str(),
        "path": path_only, // query string omitted: it may carry identifiers
        "body_kind": body_kind,
        "bytes_in": bytes.len(),
        "bytes_out": out_body.len(),
        "masked": stats,
        "policy": st.masker.policy(),
    });
    if let Err(e) = st.audit.append("egress", &request_id, detail) {
        tracing::error!(%request_id, error = %e, "audit append failed; refusing to forward");
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            &request_id,
            "audit unavailable",
        );
    }
    let total: usize = stats.values().sum();
    tracing::info!(%request_id, method = %parts.method, path = %path_only, masked = total, "egress");

    let mut headers = parts.headers.clone();
    strip_hop_by_hop(&mut headers);
    let url = format!("{}{}", st.upstream, path_q);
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
            return error(
                StatusCode::BAD_GATEWAY,
                &request_id,
                "upstream request failed",
            );
        }
    };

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
