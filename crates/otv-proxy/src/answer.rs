//! The upstream's answer on its way to the caller: noticing when it breaks
//! off, and putting the originals back into it (restore mode).
//!
//! Only what can carry text is restored: JSON and plain text are collected
//! first, server-sent events are rewritten as they arrive. Anything else, a
//! compressed answer, one over [`COLLECT_MAX`] or one there is no memory for
//! goes to the caller with the markers still in it. That is incomplete, but
//! nothing leaks.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{header, HeaderMap};
use futures_util::{stream, StreamExt};
use hyper::body::{Frame, SizeHint};
use otv_core::{AuditLog, Markers, SseRestorer};
use serde_json::{json, Value};
use tokio::sync::OwnedSemaphorePermit;

use crate::{mask_cost, metrics::Metrics, AppState, BodyMemory, MASK_MEMORY};

/// Largest answer that is collected in memory.
const COLLECT_MAX: usize = 32 * 1024 * 1024;

/// Held back by one event stream without asking for memory.
const STREAM_FREE: usize = 64 * 1024;

/// Watches an answer that has begun. If it does not come to its end, that is
/// recorded: `egress_result` only says that it began.
pub(crate) struct Progress {
    audit: Arc<AuditLog>,
    metrics: Arc<Metrics>,
    request_id: String,
    /// Bytes handed to the caller's connection.
    bytes: u64,
    /// Length, if it is known. After that many bytes nobody asks for more.
    expected: Option<u64>,
    over: bool,
}

impl Progress {
    pub(crate) fn new(st: &AppState, request_id: &str) -> Self {
        Self {
            audit: st.audit.clone(),
            metrics: st.metrics.clone(),
            request_id: request_id.to_owned(),
            bytes: 0,
            expected: None,
            over: false,
        }
    }

    /// Nothing more will come, and nothing is missing.
    pub(crate) fn complete(&mut self) {
        self.over = true;
    }

    /// The answer ends here although it is not complete.
    pub(crate) fn cut(&mut self, reason: &'static str) {
        if std::mem::replace(&mut self.over, true) {
            return;
        }
        tracing::warn!(request_id = %self.request_id, reason, bytes = self.bytes, "answer cut off");
        self.metrics.answer_cut(reason);
        let detail = json!({"error": reason, "bytes": self.bytes});
        self.audit
            .submit("egress_answer_cut", &self.request_id, detail, |_| ());
    }

    /// Watch `body` from here on.
    pub(crate) fn follow(mut self, body: Body) -> Body {
        self.expected = body.size_hint().exact();
        Body::new(Followed {
            progress: self,
            body,
        })
    }
}

impl Drop for Progress {
    /// Dropped before the end: the caller hung up, or the proxy stops.
    fn drop(&mut self) {
        if self.expected.is_none_or(|n| self.bytes < n) {
            self.cut("cancelled");
        }
    }
}

struct Followed {
    progress: Progress,
    body: Body,
}

impl HttpBody for Followed {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let next = ready!(Pin::new(&mut self.body).poll_frame(cx));
        match &next {
            Some(Ok(frame)) => {
                self.progress.bytes += frame.data_ref().map_or(0, |d| d.len() as u64);
            }
            Some(Err(_)) => self.progress.cut("failed"),
            None => self.progress.complete(),
        }
        Poll::Ready(next)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Memory one answer occupies.
struct Room<'a> {
    memory: &'a BodyMemory,
    /// How long this answer may still wait for memory, over all requests for
    /// it: answers that hold some and wait for more could wait for each other.
    patience: Duration,
    held: Option<OwnedSemaphorePermit>,
    bytes: usize,
}

impl Room<'_> {
    /// Make it at least `bytes`. `false` if there is not enough for now.
    async fn grow(&mut self, bytes: usize) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        let Some(more) = wait(self.memory, bytes - self.bytes, &mut self.patience).await else {
            return false;
        };
        match &mut self.held {
            Some(held) => held.merge(more),
            None => self.held = Some(more),
        }
        self.bytes = bytes;
        true
    }
}

async fn wait(
    memory: &BodyMemory,
    bytes: usize,
    patience: &mut Duration,
) -> Option<OwnedSemaphorePermit> {
    let started = tokio::time::Instant::now();
    let room = tokio::time::timeout(*patience, memory.reserve(bytes as u64)).await;
    *patience = patience.saturating_sub(started.elapsed());
    room.ok()
}

/// Bytes that give their memory back once the connection has sent them.
struct Kept {
    bytes: Vec<u8>,
    _room: Option<Arc<OwnedSemaphorePermit>>,
}

impl AsRef<[u8]> for Kept {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The body for the caller. Corrects `headers` if the length changes.
pub(crate) async fn restored(
    resp: reqwest::Response,
    headers: &mut HeaderMap,
    markers: Markers,
    st: &AppState,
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
    let length = resp.content_length().unwrap_or(0);
    headers.remove(header::CONTENT_LENGTH);
    let mut upstream = resp.bytes_stream().boxed();
    if events {
        return Ok(Body::from_stream(restored_events(upstream, markers, st)));
    }

    let mut room = Room {
        memory: &st.answer_memory,
        patience: st.queue_timeout,
        held: None,
        bytes: 0,
    };
    let mut collected = Vec::new();
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    let mut fits = length <= COLLECT_MAX && room.grow(length).await;
    while fits {
        let Some(chunk) = upstream.next().await.transpose()? else {
            break;
        };
        let size = collected.len() + chunk.len();
        fits = size <= COLLECT_MAX
            && (size <= room.bytes || room.grow(size.next_power_of_two().max(1 << 14)).await);
        collected.extend_from_slice(&chunk);
    }
    let held = room.held.take().map(Arc::new);
    let collected = Bytes::from_owner(Kept {
        bytes: collected,
        _room: held.clone(),
    });
    if !fits {
        st.metrics.answer_not_restored();
        // an empty chunk would end the answer
        let head = stream::iter((!collected.is_empty()).then_some(Ok(collected)));
        return Ok(Body::from_stream(head.chain(upstream)));
    }
    let Ok(text) = std::str::from_utf8(&collected) else {
        return Ok(collected.into());
    };
    let found = text.matches("[REDACTED:").count();
    if found == 0 {
        return Ok(collected.into());
    }
    // a marker is short, and what it stands for can be a whole private key
    let grown = text.len() + found.saturating_mul(markers.longest());
    let cost = if json {
        mask_cost(&collected) as usize
    } else {
        0
    };
    // Parsed, a long list of numbers is far larger than its text. Answers with
    // text for people do not come near this.
    let ready = if grown > 2 * COLLECT_MAX || cost > 2 * MASK_MEMORY {
        None
    } else {
        wait(&st.mask_memory, grown + cost, &mut room.patience).await
    };
    let Some(memory) = ready else {
        st.metrics.answer_not_restored();
        return Ok(collected.into());
    };
    // as for masking: off the async workers, one per core
    let slot = st.mask_slots.clone().acquire_owned().await;
    let source = collected.clone();
    let done = tokio::task::spawn_blocking(move || {
        let _held = (memory, slot);
        let text = std::str::from_utf8(&source).ok()?;
        Some(if json {
            let mut v = serde_json::from_str::<Value>(text).ok()?;
            markers.restore_json(&mut v);
            v.to_string()
        } else {
            markers.restore_text(text)
        })
    })
    .await;
    Ok(match done {
        Ok(Some(text)) => Bytes::from_owner(Kept {
            bytes: text.into_bytes(),
            _room: held,
        })
        .into(),
        _ => collected.into(),
    })
}

type Upstream = stream::BoxStream<'static, reqwest::Result<Bytes>>;

struct Events {
    upstream: Upstream,
    restorer: SseRestorer,
    memory: BodyMemory,
    metrics: Arc<Metrics>,
    room: Option<OwnedSemaphorePermit>,
    /// Bytes `room` stands for.
    held: usize,
}

impl Events {
    /// The next bytes for the caller. Most events pass at once; memory is only
    /// asked for if a large one is still incomplete.
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = self.restorer.push(chunk);
        let waiting = self.restorer.waiting();
        if waiting <= STREAM_FREE {
            self.room = None;
            self.held = 0;
        } else if waiting > self.held {
            // give back first: this must not wait, others are being answered
            self.room = None;
            self.held = waiting.next_power_of_two();
            self.room = self.memory.try_reserve(self.held as u64);
            if self.room.is_none() {
                self.metrics.answer_not_restored();
                out.extend(self.restorer.give_up());
                self.held = 0;
            }
        }
        out
    }
}

fn restored_events(
    upstream: Upstream,
    markers: Markers,
    st: &AppState,
) -> impl stream::Stream<Item = reqwest::Result<Bytes>> {
    let start = Events {
        upstream,
        restorer: SseRestorer::new(markers),
        memory: st.answer_memory.clone(),
        metrics: st.metrics.clone(),
        room: None,
        held: 0,
    };
    stream::unfold(Some(start), |state| async {
        let mut events = state?;
        Some(match events.upstream.next().await {
            Some(Ok(chunk)) => {
                let out = events.push(&chunk);
                (Ok(out.into()), Some(events))
            }
            Some(Err(e)) => (Err(e), None),
            None => (Ok(events.restorer.finish().into()), None),
        })
    })
    // an event that has only partly arrived gives nothing to send yet
    .filter(|item| std::future::ready(!item.as_ref().is_ok_and(Bytes::is_empty)))
}
