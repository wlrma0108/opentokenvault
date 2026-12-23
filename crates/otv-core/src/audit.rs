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
//! any truncation below it or any full rewrite fails.
//!
//! With a signing key ([`AuditLog::open_signed`]) every entry also carries an
//! Ed25519 signature of its hash. Whoever can write the file but does not
//! hold the key can then no longer rewrite it unnoticed, and an auditor only
//! needs the public key. Two limits remain: root on the proxy host can read
//! the key, and a cut-off tail leaves a shorter log whose signatures are all
//! valid, so anchoring the head hash is still needed against truncation.
//!
//! The log never contains raw personal data, only counts per kind.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
    /// An entry is unsigned, or not signed by the expected key.
    #[error("line {line}: {reason}")]
    Signature {
        /// 1-based line number.
        line: usize,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// The log is signed but was opened without a signing key.
    #[error("the log is signed; open it with its signing key, or start a new file")]
    SigningMode,
    /// A key could not be read.
    #[error("invalid {0}: expected an Ed25519 key in PEM form")]
    Key(&'static str),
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

/// What is signed: a fixed prefix, so that a signature made for the audit
/// log means nothing in any other protocol, and the entry hash, which covers
/// the content, the position and the whole chain before it.
fn signed_message(hash: &str) -> Vec<u8> {
    [b"otv-audit-v1\0", hash.as_bytes()].concat()
}

/// Signs audit entries. The private key is wiped from memory on drop.
pub struct AuditSigner(SigningKey);

impl AuditSigner {
    /// Read a PKCS#8 PEM key (`openssl genpkey -algorithm ed25519`).
    pub fn from_pem(pem: &str) -> Result<Self, AuditError> {
        SigningKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(|_| AuditError::Key("audit signing key"))
    }

    /// The matching public key.
    pub fn verifier(&self) -> AuditVerifier {
        AuditVerifier(self.0.verifying_key())
    }

    fn sign(&self, hash: &str) -> String {
        hex::encode(self.0.sign(&signed_message(hash)).to_bytes())
    }
}

/// Checks entry signatures. Holds only the public key.
#[derive(Debug, Clone)]
pub struct AuditVerifier(VerifyingKey);

impl AuditVerifier {
    /// Read a public key in PEM form (`openssl pkey -pubout`).
    pub fn from_pem(pem: &str) -> Result<Self, AuditError> {
        VerifyingKey::from_public_key_pem(pem)
            .map(Self)
            .map_err(|_| AuditError::Key("audit public key"))
    }

    /// First 16 hex digits of the key's SHA-256, to compare keys by eye.
    pub fn key_id(&self) -> String {
        hex::encode(&Sha256::digest(self.0.as_bytes())[..8])
    }

    fn check(&self, entry: &AuditEntry) -> Result<(), &'static str> {
        let sig = entry.sig.as_deref().ok_or("entry is not signed")?;
        let sig = hex::decode(sig)
            .ok()
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or("malformed signature")?;
        self.0
            .verify_strict(&signed_message(&entry.hash), &sig)
            .map_err(|_| "signature does not match the public key")
    }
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
    /// Ed25519 signature of `hash`, hex. Absent in unsigned logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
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
        // `append` sorted the keys of `detail`; other orders in a file were
        // not written by it and change the hash.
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
    /// The log carries signatures. They were only checked if a key was given.
    pub signed: bool,
}

/// Verify a log file end to end (chain only).
pub fn verify(path: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    verify_with(path, None, None)
}

/// Verify the chain *and* that an entry with hash `anchor` (recorded
/// externally earlier) is still part of it.
pub fn verify_with_anchor(
    path: impl AsRef<Path>,
    anchor: &str,
) -> Result<VerifyReport, AuditError> {
    verify_with(path, Some(anchor), None)
}

/// Verify the chain and, if given, that `anchor` is still part of it and
/// that every entry is signed by `key`.
pub fn verify_with(
    path: impl AsRef<Path>,
    anchor: Option<&str>,
    key: Option<&AuditVerifier>,
) -> Result<VerifyReport, AuditError> {
    verify_each(path, anchor, key, |_| {})
}

/// [`verify_with`], and hand every entry to `visit`. What `visit` collected
/// means something only if the result is `Ok`.
pub fn verify_each(
    path: impl AsRef<Path>,
    anchor: Option<&str>,
    key: Option<&AuditVerifier>,
    mut visit: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError> {
    let file = File::open(path)?;
    let mut found = anchor.is_none_or(|a| a == GENESIS);
    let report = verify_reader_with(BufReader::new(file), |line, e| {
        found |= anchor == Some(e.hash.as_str());
        visit(e);
        match key {
            Some(key) => key
                .check(e)
                .map_err(|reason| AuditError::Signature { line, reason }),
            None => Ok(()),
        }
    })?;
    if !found {
        return Err(AuditError::AnchorMissing {
            anchor: anchor.unwrap_or_default().to_owned(),
            entries: report.entries,
        });
    }
    Ok(report)
}

fn verify_reader_with(
    mut reader: impl BufRead,
    mut visit: impl FnMut(usize, &AuditEntry) -> Result<(), AuditError>,
) -> Result<VerifyReport, AuditError> {
    let mut prev = GENESIS.to_owned();
    let mut n = 0u64;
    let mut signed = false;
    let mut line = Vec::new();
    for lineno in 1.. {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let broken = |reason: String| AuditError::Broken {
            line: lineno,
            reason,
        };
        if line.pop() != Some(b'\n') {
            return Err(broken("incomplete last line (write interrupted?)".into()));
        }
        let e: AuditEntry =
            serde_json::from_slice(&line).map_err(|source| AuditError::Malformed {
                line: lineno,
                source,
            })?;
        // The hash covers the parsed values. Unknown fields, duplicate keys
        // and spacing do not survive parsing, so compare the bytes as well.
        if serde_json::to_vec(&e).expect("serializable") != line {
            return Err(broken("line is not in the form the log writes".into()));
        }
        if e.seq != n {
            return Err(broken(format!("expected seq {n}, found {}", e.seq)));
        }
        if e.prev_hash != prev {
            return Err(broken("prev_hash does not match previous entry".into()));
        }
        if e.compute_hash() != e.hash {
            return Err(broken("entry hash mismatch (content modified)".into()));
        }
        visit(lineno, &e)?;
        signed |= e.sig.is_some();
        prev = e.hash;
        n += 1;
    }
    Ok(VerifyReport {
        entries: n,
        head_hash: prev,
        signed,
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

/// Cut an unfinished last line off the log. Returns it, if there was one.
///
/// A crash or power loss during a write leaves such a line. Its request was
/// never forwarded: that only happens after the whole line is on disk.
fn take_torn_tail(path: &Path, file: &File) -> std::io::Result<Option<Vec<u8>>> {
    let mut reader = File::open(path)?;
    let len = reader.metadata()?.len();
    let mut window = 4096u64;
    loop {
        let from = len.saturating_sub(window);
        reader.seek(SeekFrom::Start(from))?;
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail)?;
        let keep = match tail.iter().rposition(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if from > 0 => {
                window *= 4;
                continue;
            }
            None => 0,
        };
        let torn = tail.split_off(keep);
        if torn.is_empty() {
            return Ok(None);
        }
        // keep a copy before cutting: nothing is lost if we stop in between
        let mut copy = File::create(torn_path(path, len))?;
        copy.write_all(&torn)?;
        copy.sync_all()?;
        file.set_len(len - torn.len() as u64)?;
        file.sync_all()?;
        return Ok(Some(torn));
    }
}

/// Where the unfinished line of a log of `len` bytes is kept.
fn torn_path(path: &Path, len: u64) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".torn-{len}"));
    path.with_file_name(name)
}

/// Writer handle. Verifies the existing chain on open; `Sync`.
pub struct AuditLog {
    path: PathBuf,
    signer: Option<AuditSigner>,
    state: Mutex<State>,
}

impl AuditLog {
    /// Open (or create) an unsigned log. Refuses to append to a broken chain
    /// or to a signed log. An unfinished last line, left by a crash during a
    /// write, is moved to `<file>.torn-<n>` and the recovery is logged.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        Self::open_with(path.into(), None)
    }

    /// Open (or create) a log whose entries are signed. Refuses to append
    /// unless every existing entry was signed with the same key: to start
    /// signing, or to change the key, start a new file.
    pub fn open_signed(path: impl Into<PathBuf>, signer: AuditSigner) -> Result<Self, AuditError> {
        Self::open_with(path.into(), Some(signer))
    }

    fn open_with(path: PathBuf, signer: Option<AuditSigner>) -> Result<Self, AuditError> {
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
        // Only after taking the lock, so nobody appends in between.
        let len = file.metadata()?.len();
        let torn = take_torn_tail(&path, &file)?;
        let mut last = None;
        let report = verify_reader_with(BufReader::new(File::open(&path)?), |line, e| {
            if signer.is_some() && e.sig.is_none() {
                return Err(AuditError::Signature {
                    line,
                    reason: "entry is not signed",
                });
            }
            last = Some((line, e.clone()));
            Ok(())
        })?;
        match (&signer, last) {
            (None, _) if report.signed => return Err(AuditError::SigningMode),
            // The last hash covers every entry before it, so its signature
            // vouches for the whole file: restarting stays fast on long logs.
            (Some(s), Some((line, e))) => s
                .verifier()
                .check(&e)
                .map_err(|reason| AuditError::Signature { line, reason })?,
            _ => {}
        }
        let log = Self {
            path,
            signer,
            state: Mutex::new(State {
                file,
                next_seq: report.entries,
                head: report.head_hash,
                failed: false,
            }),
        };
        if let Some(torn) = torn {
            let saved_as = torn_path(&log.path, len);
            let name = saved_as.file_name().unwrap_or_default().to_string_lossy();
            log.append(
                "log_recovered",
                "",
                json!({"bytes": torn.len(), "saved_as": name}),
            )?;
        }
        Ok(log)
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
        mut detail: Value,
    ) -> Result<AuditEntry, AuditError> {
        // sorted keys make the encoding canonical
        detail.sort_all_objects();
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
            sig: None,
        };
        e.hash = e.compute_hash();
        e.sig = self.signer.as_ref().map(|s| s.sign(&e.hash));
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

    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};

    /// (private PEM, public PEM) of a fixed test key.
    fn key_pair(seed: u8) -> (String, String) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        (
            key.to_pkcs8_pem(Default::default()).unwrap().to_string(),
            key.verifying_key()
                .to_public_key_pem(Default::default())
                .unwrap(),
        )
    }

    fn other_signer() -> AuditSigner {
        AuditSigner::from_pem(&key_pair(2).0).unwrap()
    }

    fn signer() -> AuditSigner {
        AuditSigner::from_pem(&key_pair(1).0).unwrap()
    }

    fn check(p: &Path) -> Result<VerifyReport, AuditError> {
        let key = AuditVerifier::from_pem(&key_pair(1).1).unwrap();
        verify_with(p, None, Some(&key))
    }

    /// Three signed entries.
    fn write_signed(dir: &tempfile::TempDir, signer: AuditSigner) -> PathBuf {
        let p = dir.path().join("signed.jsonl");
        let log = AuditLog::open_signed(&p, signer).unwrap();
        for i in 0..3 {
            log.append("egress", &format!("req-{i}"), json!({"rrn": i}))
                .unwrap();
        }
        p
    }

    #[test]
    fn signed_log_verifies_with_the_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_signed(&dir, signer());
        assert_eq!(check(&p).unwrap().entries, 3);
        // reopening with the same key continues the log
        let log = AuditLog::open_signed(&p, signer()).unwrap();
        log.append("egress", "req-3", json!({})).unwrap();
        assert_eq!(check(&p).unwrap().entries, 4);
        // the chain alone can still be checked without the key
        assert_eq!(verify(&p).unwrap().entries, 4);
    }

    #[test]
    fn rewrite_without_the_key_is_detected_without_an_anchor() {
        let dir = tempfile::tempdir().unwrap();
        // a valid chain, but unsigned
        let p = write_three(&dir);
        assert!(verify(&p).is_ok());
        assert!(matches!(
            check(&p),
            Err(AuditError::Signature { line: 1, .. })
        ));
        // a valid chain signed with someone else's key
        let p = write_signed(&dir, other_signer());
        assert!(verify(&p).is_ok());
        assert!(matches!(
            check(&p),
            Err(AuditError::Signature { line: 1, .. })
        ));
    }

    #[test]
    fn signature_cannot_be_moved_to_another_entry() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_signed(&dir, signer());
        let mut entries: Vec<AuditEntry> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        entries[1].sig = entries[0].sig.clone();
        let text: String = entries
            .iter()
            .map(|e| serde_json::to_string(e).unwrap() + "\n")
            .collect();
        std::fs::write(&p, text).unwrap();
        assert!(matches!(
            check(&p),
            Err(AuditError::Signature { line: 2, .. })
        ));
    }

    #[test]
    fn signed_and_unsigned_entries_never_mix_in_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let signed = write_signed(&dir, signer());
        assert!(matches!(
            AuditLog::open(&signed),
            Err(AuditError::SigningMode)
        ));
        let unsigned = write_three(&dir);
        assert!(AuditLog::open_signed(&unsigned, signer()).is_err());
        assert!(AuditLog::open_signed(&signed, other_signer()).is_err());
    }

    #[test]
    fn unsigned_entries_keep_the_old_format() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        assert!(!std::fs::read_to_string(&p).unwrap().contains("sig"));
    }

    #[test]
    fn bad_keys_are_rejected() {
        assert!(AuditSigner::from_pem("not a key").is_err());
        assert!(AuditSigner::from_pem(&key_pair(1).1).is_err());
        assert!(AuditVerifier::from_pem(&key_pair(1).0).is_err());
        assert_eq!(
            signer().verifier().key_id(),
            AuditVerifier::from_pem(&key_pair(1).1).unwrap().key_id()
        );
    }

    /// Replace `from` with `to` once in the file.
    fn tamper(p: &Path, from: &str, to: &str) {
        let s = std::fs::read_to_string(p).unwrap();
        assert!(s.contains(from));
        std::fs::write(p, s.replacen(from, to, 1)).unwrap();
    }

    #[test]
    fn edits_that_parsing_would_ignore_are_detected() {
        for (from, to) in [
            // a field the entry type does not know
            ("{\"seq\":1,", "{\"approved_by\":\"CISO\",\"seq\":1,"),
            // a duplicate key: the parser keeps the last one, a reader sees the first
            ("{\"rrn\":1}", "{\"rrn\":0,\"rrn\":1}"),
            ("\"seq\":1,", "\"seq\": 1,"),
            ("\n", "\n\n"),
            ("\n", "\r\n"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let p = write_three(&dir);
            tamper(&p, from, to);
            assert!(verify(&p).is_err(), "{from:?} -> {to:?}");
        }
    }

    #[test]
    fn a_torn_last_line_is_set_aside_and_the_recovery_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_signed(&dir, signer());
        let torn = "{\"seq\":3,\"ts\":\"20";
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(torn.as_bytes()).unwrap();
        drop(f);
        assert!(verify(&p).is_err(), "verification itself never repairs");

        let log = AuditLog::open_signed(&p, signer()).unwrap();
        log.append("egress", "req-3", json!({})).unwrap();
        assert_eq!(check(&p).unwrap().entries, 5);
        let recovery: AuditEntry =
            serde_json::from_str(std::fs::read_to_string(&p).unwrap().lines().nth(3).unwrap())
                .unwrap();
        assert_eq!(recovery.event, "log_recovered");
        assert_eq!(recovery.detail["bytes"], torn.len());
        let saved = dir
            .path()
            .join(recovery.detail["saved_as"].as_str().unwrap());
        assert_eq!(std::fs::read_to_string(saved).unwrap(), torn);
    }

    #[test]
    fn a_broken_line_that_is_not_the_torn_tail_still_stops_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_three(&dir);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"seq\":3\n").unwrap();
        drop(f);
        assert!(AuditLog::open(&p).is_err());
    }

    /// Logs written before serde_json kept insertion order, and verifiers in
    /// other languages, rely on sorted keys.
    #[test]
    fn keys_are_sorted_whatever_order_the_caller_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.append("e", "r", serde_json::json!({"b": {"z": 1, "a": 2}, "a": 0}))
            .unwrap();
        let line = std::fs::read_to_string(&path).unwrap();
        assert!(
            line.contains(r#""detail":{"a":0,"b":{"a":2,"z":1}}"#),
            "{line}"
        );
        verify(&path).unwrap();
    }
}
