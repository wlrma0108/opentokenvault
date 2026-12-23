//! Putting the originals back into the upstream's answer (restore mode).
//!
//! Only what can carry text is read: JSON and plain text are collected first,
//! server-sent events are rewritten as they arrive. Anything else, a
//! compressed answer or one over [`COLLECT_MAX`] goes to the caller with the
//! markers still in it. That is incomplete, but nothing leaks.

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap};
use futures_util::{stream, StreamExt};
use otv_core::{Markers, SseRestorer};
use serde_json::Value;

/// Largest answer that is collected in memory.
const COLLECT_MAX: usize = 32 * 1024 * 1024;

/// The body for the caller. Corrects `headers` if the length changes.
pub(crate) async fn restored(
    resp: reqwest::Response,
    headers: &mut HeaderMap,
    markers: Markers,
) -> reqwest::Result<Body> {
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let encoded = headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v != "identity");
    let events = ctype.starts_with("text/event-stream");
    let json = ctype.contains("json") && !ctype.contains("ndjson");
    if encoded || !(events || json || ctype.starts_with("text/")) {
        return Ok(Body::from_stream(resp.bytes_stream()));
    }
    headers.remove(header::CONTENT_LENGTH);
    let mut upstream = resp.bytes_stream().boxed();
    if events {
        return Ok(Body::from_stream(restored_events(upstream, markers)));
    }

    let mut collected = Vec::new();
    while let Some(chunk) = upstream.next().await {
        collected.extend_from_slice(&chunk?);
        if collected.len() > COLLECT_MAX {
            let head = stream::iter([Ok(Bytes::from(collected))]);
            return Ok(Body::from_stream(head.chain(upstream)));
        }
    }
    let Ok(text) = std::str::from_utf8(&collected) else {
        return Ok(collected.into());
    };
    if !text.contains("[REDACTED:") {
        return Ok(collected.into());
    }
    Ok(if json {
        match serde_json::from_str::<Value>(text) {
            Ok(mut v) => {
                markers.restore_json(&mut v);
                v.to_string().into()
            }
            Err(_) => collected.into(),
        }
    } else {
        markers.restore_text(text).into()
    })
}

type Upstream = stream::BoxStream<'static, reqwest::Result<Bytes>>;

fn restored_events(
    upstream: Upstream,
    markers: Markers,
) -> impl stream::Stream<Item = reqwest::Result<Bytes>> {
    let start = Some((upstream, SseRestorer::new(markers)));
    stream::unfold(start, |state| async {
        let (mut upstream, mut restorer) = state?;
        Some(match upstream.next().await {
            Some(Ok(chunk)) => {
                let out = restorer.push(&chunk);
                (Ok(out.into()), Some((upstream, restorer)))
            }
            Some(Err(e)) => (Err(e), None),
            None => (Ok(restorer.finish().into()), None),
        })
    })
    // an event that has only partly arrived gives nothing to send yet
    .filter(|item| std::future::ready(!item.as_ref().is_ok_and(Bytes::is_empty)))
}
