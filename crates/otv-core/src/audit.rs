//! Append-only, hash-chained audit log (JSON Lines).
//!
//! Each line is an [`AuditEntry`] whose `hash` is
//! `SHA-256(canonical JSON of the entry without "hash")` and whose
//! `prev_hash` is the previous line's `hash` (genesis: 64 zeros). Editing,
//! reordering, inserting or deleting any line in the middle breaks the chain
//! and is reported by [`verify`].
//!
//! Truncating the *tail*, or rewriting the whole file from scratch, cannot be
//! detected from the file alone. Record the head hash externally from time to
//! time (WORM storage, a ticket, a transparency log) and check later with
//! [`verify_with_anchor`]: the anchored entry must still be in the chain, so
//! any truncation below it or any full rewrite fails. Merkle checkpoints
//! with inclusion proofs are the next step.
//!
//! The log never contains raw personal data, only counts per kind.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Hash used as `prev_hash` of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Audit errors.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// I/O failure.
    #[error("audit I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A line could not be parsed.
    #[error("line {line}: malformed entry: {source}")]
    Malformed {
        /// 1-based line number.
        line: usize,
        /// Parse error.
        source: serde_json::Error,
    },
    /// The externally anchored head is not in the chain (truncated or rewritten).
    #[error(
        "anchored entry {anchor} not found among {entries} entries (log truncated or rewritten)"
    )]
    AnchorMissing {
        /// The anchor that was expected.
        anchor: String,
        /// Entries present.
        entries: u64,
    },
    /// Another process holds the log open for writing.
    #[error("audit log is locked by another writer")]
    Locked,
    /// An earlier write failed; the writer refuses to continue.
    #[error("an earlier audit write failed; reopen the log to verify and recover")]
    Failed,
    /// The chain is broken at `line`.
    #[error("line {line}: chain broken: {reason}")]
    Broken {
        /// 1-based line number.
        line: usize,
        /// Human-readable reason.
        reason: String,
    },
}

/// One audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// 0-based sequence number.
    pub seq: u64,
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// Event type, e.g. `egress`.
    pub event: String,
    /// Correlation id.
    pub request_id: String,
    /// Event-specific details (must not contain raw PII).
    pub detail: Value,
    /// Hash of the previous entry.
    pub prev_hash: String,
    /// Hash of this entry.
    pub hash: String,
}

#[derive(Serialize)]
struct HashInput<'a> {
    seq: u64,
    ts: &'a str,
    event: &'a str,
    request_id: &'a str,
    detail: &'a Value,
    prev_hash: &'a str,
}

impl AuditEntry {
    fn compute_hash(&self) -> String {
        let input = HashInput {
            seq: self.seq,
            ts: &self.ts,
            event: &self.event,
            request_id: &self.request_id,
            detail: &self.detail,
            prev_hash: &self.prev_hash,
        };
        // serde_json with the default (BTreeMap-backed) Map serializes object
        // keys in sorted order, which makes this encoding canonical.
        let bytes = serde_json::to_vec(&input).expect("serializable");
        hex::encode(Sha256::digest(bytes))
    }
}

/// Result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Number of entries.
    pub entries: u64,
    /// Hash of the last entry (or [`GENESIS`] if empty). Anchor this.
    pub head_hash: String,
}

/// Verify a log file end to end.
pub fn verify(path: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    let file = File::open(path)?;
    verify_reader(BufReader::new(file))
}

/// Verify the chain *and* that an entry with hash `anchor` (recorded
/// externally earlier) is still part of it.
pub fn verify_with_anchor(
    path: impl AsRef<Path>,
    anchor: &str,
) -> Result<VerifyReport, AuditError> {
    let file = File::open(path)?;
    let mut found = anchor == GENESIS;
    let report = verify_reader_with(BufReader::new(file), |e| found |= e.hash == anchor)?;
    if !found {
        return Err(AuditError::AnchorMissing {
            anchor: anchor.to_owned(),
            entries: report.entries,
        });
    }
    Ok(report)
}

fn verify_reader(reader: impl BufRead) -> Result<VerifyReport, AuditError> {
    verify_reader_with(reader, |_| {})
}

fn verify_reader_with(
    reader: impl BufRead,
    mut visit: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError> {
    let mut prev = GENESIS.to_owned();
    let mut n = 0u64;
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        let lineno = i + 1;
        if line.trim().is_empty() {
            continue;
        }
        let e: AuditEntry =
            serde_json::from_str(&line).map_err(|source| AuditError::Malformed {
                line: lineno,
                source,
            })?;
        let broken = |reason: String| AuditError::Broken {
            line: lineno,
            reason,
        };
        if e.seq != n {
            return Err(broken(format!("expected seq {n}, found {}", e.seq)));
        }
        if e.prev_hash != prev {
            return Err(broken("prev_hash does not match previous entry".into()));
        }
        if e.compute_hash() != e.hash {
            return Err(broken("entry hash mismatch (content modified)".into()));
        }
        visit(&e);
        prev = e.hash;
        n += 1;
    }
    Ok(VerifyReport {
        entries: n,
        head_hash: prev,
    })
}

struct State {
    file: File,
    next_seq: u64,
    head: String,
    /// Set after a failed write: the file may end in a torn line, so any
    /// further append would be unverifiable. Re-open (which verifies) to recover.
    failed: bool,
}

/// Writer handle. Verifies the existing chain on open; `Sync`.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<State>,
}

impl AuditLog {
    /// Open (or create) a log. Refuses to append to a broken chain.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600); // audit metadata is still sensitive
        }
        let file = opts.open(&path)?;
        // One writer per file: two processes appending would fork the chain.
        file.try_lock().map_err(|_| AuditError::Locked)?;
        // Verify only after taking the lock, so nobody appends in between.
        let report = verify(&path)?;
        Ok(Self {
            path,
            state: Mutex::new(State {
                file,
                next_seq: report.entries,
                head: report.head_hash,
                failed: false,
            }),
        })
    }

    /// Path of the underlying file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append an event and fsync it. Returns the written entry.
    pub fn append(
        &self,
        event: &str,
        request_id: &str,
        detail: Value,
    ) -> Result<AuditEntry, AuditError> {
        let mut st = self.state.lock().expect("audit mutex poisoned");
        if st.failed {
            return Err(AuditError::Failed);
        }
        let ts = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("formattable");
        let mut e = AuditEntry {
            seq: st.next_seq,
            ts,
            event: event.to_owned(),
            request_id: request_id.to_owned(),
            detail,
            prev_hash: st.head.clone(),
            hash: String::new(),
        };
        e.hash = e.compute_hash();
        let mut line = serde_json::to_vec(&e).expect("serializable");
        line.push(b'\n');
        if let Err(e) = st.file.write_all(&line).and_then(|()| st.file.sync_data()) {
            st.failed = true;
            return Err(e.into());
        }
        st.next_seq += 1;
        st.head = e.hash.clone();
        Ok(e)
    }

    /// Current head hash.
    pub fn head(&self) -> String {
        self.state
            .lock()
            .expect("audit mutex poisoned")
            .head
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write_three(dir: &tempfile::TempDir) -> PathBuf {
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        for i in 0..3 {
            log.append(
                "egress",
                &format!("req-{i}"),
                json!({"findings": {"rrn": i}}),
            )
            .unwrap();
        }
        p
    }

    #[test]
    fn chain_verifies_and_reopen_continues() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        let r = verify(&p).unwrap();
        assert_eq!(r.entries, 3);
        let log = AuditLog::open(&p).unwrap();
        assert_eq!(log.head(), r.head_hash);
        let e = log.append("egress", "req-3", json!({})).unwrap();
        assert_eq!(e.seq, 3);
        assert_eq!(verify(&p).unwrap().entries, 4);
    }

    #[test]
    fn second_writer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let first = AuditLog::open(&p).unwrap();
        assert!(matches!(AuditLog::open(&p), Err(AuditError::Locked)));
        drop(first);
        assert!(AuditLog::open(&p).is_ok(), "lock is released on drop");
    }

    #[cfg(unix)]
    #[test]
    fn log_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        AuditLog::open(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn modification_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        let s = std::fs::read_to_string(&p)
            .unwrap()
            .replacen("\"rrn\":1", "\"rrn\":0", 1);
        std::fs::write(&p, s).unwrap();
        let err = verify(&p).unwrap_err();
        assert!(matches!(err, AuditError::Broken { line: 2, .. }), "{err}");
        assert!(
            AuditLog::open(&p).is_err(),
            "must refuse to append to a broken chain"
        );
    }

    #[test]
    fn anchor_detects_tail_truncation_and_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        let anchor = verify(&p).unwrap().head_hash;
        AuditLog::open(&p)
            .unwrap()
            .append("egress", "req-3", json!({}))
            .unwrap();
        assert_eq!(verify_with_anchor(&p, &anchor).unwrap().entries, 4);

        // truncate to the first two lines: still a valid chain, but the anchor is gone
        let lines: Vec<String> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
        assert!(verify(&p).is_ok());
        assert!(matches!(
            verify_with_anchor(&p, &anchor),
            Err(AuditError::AnchorMissing { entries: 2, .. })
        ));

        // full rewrite with a fresh, internally valid chain
        std::fs::remove_file(&p).unwrap();
        AuditLog::open(&p)
            .unwrap()
            .append("egress", "forged", json!({}))
            .unwrap();
        assert!(verify(&p).is_ok());
        assert!(verify_with_anchor(&p, &anchor).is_err());
    }

    #[test]
    fn deletion_and_reorder_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        let lines: Vec<String> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();

        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(matches!(
            verify(&p),
            Err(AuditError::Broken { line: 2, .. })
        ));

        std::fs::write(&p, format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2])).unwrap();
        assert!(matches!(
            verify(&p),
            Err(AuditError::Broken { line: 1, .. })
        ));
    }
}
