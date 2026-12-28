//! Minimal Prometheus text-format metrics, no extra dependencies.
//!
//! Exposed at `/_otv/metrics`. Counts never include request content.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

use otv_core::{MaskStats, PiiKind};

/// Process-wide counters.
#[derive(Default)]
pub struct Metrics {
    forwarded: AtomicU64,
    upstream_errors: AtomicU64,
    upstream_seconds_micros: AtomicU64,
    masked: [AtomicU64; PiiKind::ALL.len()],
    blocked: Mutex<BTreeMap<&'static str, u64>>,
    cut: Mutex<BTreeMap<&'static str, u64>>,
    not_restored: AtomicU64,
}

impl Metrics {
    /// A request was refused before leaving (`reason` is a fixed label).
    pub fn blocked(&self, reason: &'static str) {
        *self
            .blocked
            .lock()
            .expect("metrics mutex")
            .entry(reason)
            .or_insert(0) += 1;
    }

    /// A request was forwarded upstream after masking.
    pub fn forwarded(&self, stats: &[&MaskStats], upstream_time: std::time::Duration) {
        self.forwarded.fetch_add(1, Relaxed);
        self.upstream_seconds_micros
            .fetch_add(upstream_time.as_micros() as u64, Relaxed);
        for s in stats {
            for (kind, n) in s.iter() {
                let i = PiiKind::ALL
                    .iter()
                    .position(|k| k == kind)
                    .expect("known kind");
                self.masked[i].fetch_add(*n as u64, Relaxed);
            }
        }
    }

    /// The upstream call failed (connect error, timeout).
    pub fn upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Relaxed);
    }

    /// An answer broke off: `failed` upstream, or `cancelled` by the caller.
    pub fn answer_cut(&self, reason: &'static str) {
        *self
            .cut
            .lock()
            .expect("metrics mutex")
            .entry(reason)
            .or_insert(0) += 1;
    }

    /// An answer went to the caller with markers in it: too large, or no
    /// memory left for it (restore mode).
    pub fn answer_not_restored(&self) {
        self.not_restored.fetch_add(1, Relaxed);
    }

    /// Render in Prometheus exposition format.
    pub fn render(&self, audit_writable: bool, in_flight: usize) -> String {
        let mut out = String::new();
        out.push_str("# HELP otv_requests_in_flight Requests between their arrival and the start of the answer.\n# TYPE otv_requests_in_flight gauge\n");
        out.push_str(&format!("otv_requests_in_flight {in_flight}\n"));
        out.push_str("# HELP otv_audit_writable 1 if the audit log can be written; while 0 every request is refused.\n# TYPE otv_audit_writable gauge\n");
        out.push_str(&format!(
            "otv_audit_writable {}\n",
            u8::from(audit_writable)
        ));
        out.push_str("# HELP otv_requests_forwarded_total Requests forwarded upstream after masking.\n# TYPE otv_requests_forwarded_total counter\n");
        out.push_str(&format!(
            "otv_requests_forwarded_total {}\n",
            self.forwarded.load(Relaxed)
        ));
        out.push_str("# HELP otv_requests_blocked_total Requests refused before leaving, by reason.\n# TYPE otv_requests_blocked_total counter\n");
        for (reason, n) in self.blocked.lock().expect("metrics mutex").iter() {
            out.push_str(&format!(
                "otv_requests_blocked_total{{reason=\"{reason}\"}} {n}\n"
            ));
        }
        out.push_str("# HELP otv_answers_cut_total Answers that broke off after they had begun: failed upstream or cancelled by the caller.\n# TYPE otv_answers_cut_total counter\n");
        for (reason, n) in self.cut.lock().expect("metrics mutex").iter() {
            out.push_str(&format!(
                "otv_answers_cut_total{{reason=\"{reason}\"}} {n}\n"
            ));
        }
        out.push_str("# HELP otv_answers_not_restored_total Answers passed on with markers because of their size or for lack of memory.\n# TYPE otv_answers_not_restored_total counter\n");
        out.push_str(&format!(
            "otv_answers_not_restored_total {}\n",
            self.not_restored.load(Relaxed)
        ));
        out.push_str("# HELP otv_upstream_errors_total Upstream calls that failed.\n# TYPE otv_upstream_errors_total counter\n");
        out.push_str(&format!(
            "otv_upstream_errors_total {}\n",
            self.upstream_errors.load(Relaxed)
        ));
        out.push_str("# HELP otv_upstream_seconds_total Time spent waiting for upstream response headers.\n# TYPE otv_upstream_seconds_total counter\n");
        out.push_str(&format!(
            "otv_upstream_seconds_total {:.6}\n",
            self.upstream_seconds_micros.load(Relaxed) as f64 / 1e6
        ));
        out.push_str("# HELP otv_masked_total Identifiers masked, by kind.\n# TYPE otv_masked_total counter\n");
        for (i, kind) in PiiKind::ALL.iter().enumerate() {
            out.push_str(&format!(
                "otv_masked_total{{kind=\"{}\"}} {}\n",
                kind.label().to_ascii_lowercase(),
                self.masked[i].load(Relaxed)
            ));
        }
        out
    }
}
