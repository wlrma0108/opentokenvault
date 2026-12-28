//! Recording refused requests without letting them fill the disk.
//!
//! Refusing costs the caller nothing, not even a certificate, but each entry
//! in the audit log takes space and a sync. When the disk is full, nothing is
//! forwarded for anyone. So the first refusals with one reason and caller are
//! recorded one by one, and the rest of that minute as a number.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use otv_core::AuditLog;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Refusals with the same reason and caller that get an entry of their own in
/// one [`WINDOW`].
pub const LISTED: u64 = 20;

/// After this time the others are recorded as `egress_blocked_more`.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Records refusals. Cheap to clone.
#[derive(Clone)]
pub struct Blocked(Arc<Inner>);

type Key = (&'static str, Option<String>);

struct Inner {
    audit: Arc<AuditLog>,
    window: Duration,
    open: Mutex<HashMap<Key, Count>>,
}

struct Count {
    since: OffsetDateTime,
    seen: u64,
}

impl Blocked {
    /// Records to `audit`, with [`WINDOW`] as the window outside of tests.
    pub fn new(audit: Arc<AuditLog>, window: Duration) -> Self {
        Self(Arc::new(Inner {
            audit,
            window,
            open: Mutex::default(),
        }))
    }

    /// Record one refusal. `caller` is a verified one, so there are only as
    /// many as the company's CA has named. Must be called within a runtime.
    pub(crate) async fn record(
        &self,
        reason: &'static str,
        caller: Option<String>,
        request_id: &str,
        detail: Value,
    ) {
        let key = (reason, caller);
        let seen = {
            let mut open = self.0.open.lock().expect("blocked mutex");
            let count = open.entry(key.clone()).or_insert_with(|| {
                tokio::spawn(close_later(Arc::downgrade(&self.0), key));
                Count {
                    since: OffsetDateTime::now_utc(),
                    seen: 0,
                }
            });
            count.seen += 1;
            count.seen
        };
        if seen <= LISTED {
            // refused either way, also if this cannot be written
            let _ = crate::record(&self.0.audit, "egress_blocked", request_id, detail).await;
        }
    }
}

async fn close_later(inner: Weak<Inner>, key: Key) {
    let Some(window) = inner.upgrade().map(|i| i.window) else {
        return;
    };
    tokio::time::sleep(window).await;
    // gone: written on drop
    if let Some(inner) = inner.upgrade() {
        let count = inner.open.lock().expect("blocked mutex").remove(&key);
        if let Some(count) = count {
            inner.write(key, &count);
        }
    }
}

impl Inner {
    fn write(&self, (reason, caller): Key, count: &Count) {
        let more = count.seen.saturating_sub(LISTED);
        if more == 0 {
            return;
        }
        let detail = json!({
            "reason": reason,
            "caller": caller.map(|name| json!({"name": name})),
            "count": more,
            "since": count.since.format(&Rfc3339).expect("formattable"),
        });
        self.audit.submit("egress_blocked_more", "", detail, |_| ());
    }
}

impl Drop for Inner {
    /// The proxy stops: do not lose the numbers counted so far.
    fn drop(&mut self) {
        let open = std::mem::take(self.open.get_mut().expect("blocked mutex"));
        for (key, count) in open {
            self.write(key, &count);
        }
    }
}
