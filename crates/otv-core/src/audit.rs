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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    /// An earlier write failed and the log could not be recovered yet. The
    /// writer keeps trying.
    #[error("the audit log cannot be written; waiting for it to recover")]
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
        save_copy(&torn_path(path, len), &torn)?;
        file.set_len(len - torn.len() as u64)?;
        file.sync_all()?;
        return Ok(Some(torn));
    }
}

/// Is `file` still what `path` names, and as long as we left it? If the log is
/// moved, deleted or cut while it is open, writing goes on without an error,
/// into a file nobody will find or behind a gap.
fn still_the_log(path: &Path, file: &File, len: u64) -> std::io::Result<()> {
    let changed = |what: &str| Err(std::io::Error::other(format!("the audit log was {what}")));
    let open = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let named = std::fs::metadata(path)?;
        if (named.dev(), named.ino()) != (open.dev(), open.ino()) {
            return changed("replaced");
        }
    }
    if open.len() != len {
        return changed("changed by someone else");
    }
    Ok(())
}

/// Make a file created in the directory of `path` survive a power loss. Not
/// every file system can do that; then there is nothing more to do.
fn sync_directory(path: &Path) {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let _ = File::open(dir.unwrap_or(Path::new("."))).and_then(|d| d.sync_all());
}

fn save_copy(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut copy =
        private(OpenOptions::new().write(true).create(true).truncate(true)).open(path)?;
    copy.write_all(bytes)?;
    copy.sync_all()?;
    sync_directory(path);
    Ok(())
}

/// Files that hold audit metadata are for their owner only.
fn private(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

/// Where the unfinished line of a log of `len` bytes is kept.
fn torn_path(path: &Path, len: u64) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".torn-{len}"));
    path.with_file_name(name)
}

/// Called with the outcome once an entry is on disk, or could not be written.
type Done = Box<dyn FnOnce(Result<AuditEntry, AuditError>) + Send>;

struct Job {
    event: String,
    request_id: String,
    detail: Value,
    done: Done,
}

/// What the handle and its writer thread share.
struct Shared {
    head: Mutex<String>,
    writable: AtomicBool,
}

/// Entries written and synced together at most.
const MAX_BATCH: usize = 1024;

/// Pause between attempts to recover the log after a failed write.
const RETRY_EVERY: Duration = Duration::from_secs(1);

/// Writer handle. Verifies the existing chain on open; `Sync`.
///
/// One thread owns the file. Entries that arrive while it waits for the disk
/// are written and synced together, so a slow disk delays each caller but
/// does not limit how many are served. A caller hears of its entry only after
/// the sync that covers it.
pub struct AuditLog {
    path: PathBuf,
    shared: Arc<Shared>,
    /// `None` only while dropping.
    jobs: Option<Sender<Job>>,
    thread: Option<std::thread::JoinHandle<()>>,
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
        let writer = Writer::open(path.clone(), signer)?;
        let shared = writer.shared.clone();
        let (jobs, queue) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("audit-log".into())
            .spawn(move || writer.run(&queue))?;
        Ok(Self {
            path,
            shared,
            jobs: Some(jobs),
            thread: Some(thread),
        })
    }

    /// Path of the underlying file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append an event and fsync it. Returns the written entry. Blocks; async
    /// callers use [`AuditLog::submit`].
    pub fn append(
        &self,
        event: &str,
        request_id: &str,
        detail: Value,
    ) -> Result<AuditEntry, AuditError> {
        let (tx, rx) = mpsc::channel();
        self.submit(event, request_id, detail, move |r| {
            let _ = tx.send(r);
        });
        rx.recv().unwrap_or(Err(AuditError::Failed))
    }

    /// Append an event without waiting. `done` gets the entry once it is on
    /// disk, or the error. It runs on the writer thread, so it must be quick.
    /// If the writer is gone, `done` is dropped without being called.
    pub fn submit(
        &self,
        event: &str,
        request_id: &str,
        detail: Value,
        done: impl FnOnce(Result<AuditEntry, AuditError>) + Send + 'static,
    ) {
        let job = Job {
            event: event.to_owned(),
            request_id: request_id.to_owned(),
            detail,
            done: Box::new(done),
        };
        // an error returns the job, and dropping it drops `done`
        let _ = self.jobs.as_ref().expect("open").send(job);
    }

    /// Can entries be written? `false` from a failed write until the log has
    /// recovered.
    pub fn is_writable(&self) -> bool {
        self.shared.writable.load(Ordering::Relaxed)
            && self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Current head hash.
    pub fn head(&self) -> String {
        self.shared
            .head
            .lock()
            .expect("audit mutex poisoned")
            .clone()
    }
}

impl Drop for AuditLog {
    /// Writes what is queued and releases the file lock.
    fn drop(&mut self) {
        self.jobs = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Verify a log that is about to be continued.
fn verify_for_writing(
    path: &Path,
    signer: Option<&AuditSigner>,
) -> Result<VerifyReport, AuditError> {
    let mut last = None;
    let report = verify_reader_with(BufReader::new(File::open(path)?), |line, e| {
        if signer.is_some() && e.sig.is_none() {
            return Err(AuditError::Signature {
                line,
                reason: "entry is not signed",
            });
        }
        last = Some((line, e.clone()));
        Ok(())
    })?;
    match (signer, last) {
        (None, _) if report.signed => Err(AuditError::SigningMode),
        // The last hash covers every entry before it, so its signature
        // vouches for the whole file: restarting stays fast on long logs.
        (Some(s), Some((line, e))) => s
            .verifier()
            .check(&e)
            .map(|()| report)
            .map_err(|reason| AuditError::Signature { line, reason }),
        _ => Ok(report),
    }
}

/// The thread that owns the file.
struct Writer {
    path: PathBuf,
    signer: Option<AuditSigner>,
    /// `None` after a failure, until the log has been opened again.
    file: Option<File>,
    /// Length of the file up to the last synced entry. Whatever follows after
    /// a failed write was never confirmed to anyone.
    len: u64,
    next_seq: u64,
    head: String,
    shared: Arc<Shared>,
    /// Set after a failed write: when to try to recover.
    retry_at: Option<Instant>,
}

impl Writer {
    fn open(path: PathBuf, signer: Option<AuditSigner>) -> Result<Self, AuditError> {
        let file = private(OpenOptions::new().create(true).append(true)).open(&path)?;
        sync_directory(&path);
        // One writer per file: two processes appending would fork the chain.
        file.try_lock().map_err(|_| AuditError::Locked)?;
        // Only after taking the lock, so nobody appends in between.
        let len = file.metadata()?.len();
        let torn = take_torn_tail(&path, &file)?;
        let report = verify_for_writing(&path, signer.as_ref())?;
        let shared = Arc::new(Shared {
            head: Mutex::new(report.head_hash.clone()),
            writable: AtomicBool::new(true),
        });
        let mut writer = Writer {
            path: path.clone(),
            signer,
            len: file.metadata()?.len(),
            file: Some(file),
            next_seq: report.entries,
            head: report.head_hash,
            shared,
            retry_at: None,
        };
        if let Some(torn) = torn {
            writer.log_recovery(&torn_path(&path, len), torn.len())?;
        }
        Ok(writer)
    }

    fn run(mut self, queue: &Receiver<Job>) {
        loop {
            // while the log is down, look after it even if nobody writes:
            // an instance that is not ready gets no requests
            let first = match self.retry_at {
                None => queue.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(at) => queue.recv_timeout(at.saturating_duration_since(Instant::now())),
            };
            if self.retry_at.is_some_and(|at| at <= Instant::now()) {
                self.try_recover();
            }
            let first = match first {
                Ok(job) => job,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let mut batch = vec![first];
            batch.extend(queue.try_iter().take(MAX_BATCH - 1));
            self.write_batch(batch);
        }
    }

    fn write_batch(&mut self, batch: Vec<Job>) {
        if self.file.is_none() {
            for job in batch {
                (job.done)(Err(AuditError::Failed));
            }
            return;
        }
        let mut dones = Vec::with_capacity(batch.len());
        let events = batch.into_iter().map(|job| {
            dones.push(job.done);
            (job.event, job.request_id, job.detail)
        });
        let events: Vec<_> = events.collect();
        match self.write(events) {
            Ok(entries) => {
                for (done, entry) in dones.into_iter().zip(entries) {
                    done(Ok(entry));
                }
            }
            Err(e) => {
                self.file = None;
                self.retry_at = Some(Instant::now() + RETRY_EVERY);
                self.shared.writable.store(false, Ordering::Relaxed);
                for done in dones {
                    let same = std::io::Error::new(e.kind(), e.to_string());
                    done(Err(same.into()));
                }
            }
        }
    }

    /// Write and sync entries as one piece. On an error none of them counts.
    fn write(&mut self, events: Vec<(String, String, Value)>) -> std::io::Result<Vec<AuditEntry>> {
        let ts = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("formattable");
        let mut lines = Vec::new();
        let mut entries: Vec<AuditEntry> = Vec::with_capacity(events.len());
        for (seq, (event, request_id, mut detail)) in (self.next_seq..).zip(events) {
            // sorted keys make the encoding canonical
            detail.sort_all_objects();
            let mut e = AuditEntry {
                seq,
                ts: ts.clone(),
                event,
                request_id,
                detail,
                prev_hash: entries.last().map_or(&self.head, |e| &e.hash).clone(),
                hash: String::new(),
                sig: None,
            };
            e.hash = e.compute_hash();
            e.sig = self.signer.as_ref().map(|s| s.sign(&e.hash));
            serde_json::to_writer(&mut lines, &e).expect("serializable");
            lines.push(b'\n');
            entries.push(e);
        }
        let file = self.file.as_mut().expect("checked by the caller");
        still_the_log(&self.path, file, self.len)?;
        file.write_all(&lines)?;
        file.sync_data()?;
        self.len += lines.len() as u64;
        self.next_seq += entries.len() as u64;
        if let Some(last) = entries.last() {
            self.head.clone_from(&last.hash);
            let mut head = self.shared.head.lock().expect("audit mutex poisoned");
            head.clone_from(&last.hash);
        }
        Ok(entries)
    }

    fn try_recover(&mut self) {
        let started = Instant::now();
        match self.recover() {
            Ok(()) => {
                self.retry_at = None;
                self.shared.writable.store(true, Ordering::Relaxed);
            }
            Err(_) => {
                self.file = None;
                // a long log takes a while to verify: do not do only that
                let pause = RETRY_EVERY.max(started.elapsed() * 10);
                self.retry_at = Some(Instant::now() + pause);
            }
        }
    }

    /// Open the log again, move what the failed write left behind to
    /// `<file>.torn-<n>`, and continue only from the entry confirmed last.
    fn recover(&mut self) -> Result<(), AuditError> {
        // not `create`: a log that is gone must not be started over
        let file = OpenOptions::new().append(true).open(&self.path)?;
        file.try_lock().map_err(|_| AuditError::Locked)?;
        let len = file.metadata()?.len();
        let mut saved = None;
        if len > self.len {
            let mut rest = Vec::new();
            let mut reader = File::open(&self.path)?;
            reader.seek(SeekFrom::Start(self.len))?;
            reader.read_to_end(&mut rest)?;
            let to = torn_path(&self.path, len);
            save_copy(&to, &rest)?;
            file.set_len(self.len)?;
            file.sync_all()?;
            saved = Some((to, rest.len()));
        }
        let report = verify_for_writing(&self.path, self.signer.as_ref())?;
        if report.entries != self.next_seq || report.head_hash != self.head {
            return Err(AuditError::Broken {
                line: usize::try_from(report.entries).unwrap_or(usize::MAX),
                reason: "not the log that was being written".into(),
            });
        }
        self.file = Some(file);
        let (saved_as, bytes) = saved.unwrap_or_default();
        self.log_recovery(&saved_as, bytes)
    }

    fn log_recovery(&mut self, saved_as: &Path, bytes: usize) -> Result<(), AuditError> {
        let name = saved_as.file_name().map(|n| n.to_string_lossy());
        let detail = json!({"bytes": bytes, "saved_as": name});
        self.write(vec![("log_recovered".into(), String::new(), detail)])?;
        Ok(())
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

    /// Hand one entry to the writer and return the outcome.
    fn write_one(w: &mut Writer, id: &str) -> Result<AuditEntry, AuditError> {
        let (tx, rx) = mpsc::channel();
        w.write_batch(vec![Job {
            event: "egress".into(),
            request_id: id.into(),
            detail: json!({}),
            done: Box::new(move |r| tx.send(r).unwrap()),
        }]);
        rx.recv().unwrap()
    }

    #[test]
    fn a_failed_write_is_recovered_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut w = Writer::open(p.clone(), None).unwrap();
        write_one(&mut w, "a").unwrap();

        // a handle that cannot write stands in for a full disk
        w.file = Some(File::open(&p).unwrap());
        assert!(matches!(write_one(&mut w, "b"), Err(AuditError::Io(_))));
        assert!(!w.shared.writable.load(Ordering::Relaxed));
        assert!(matches!(write_one(&mut w, "c"), Err(AuditError::Failed)));
        // the failed write left one whole entry and a piece of another
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"whole\":1}\n{\"torn").unwrap();

        w.try_recover();
        assert!(w.shared.writable.load(Ordering::Relaxed));
        assert_eq!(write_one(&mut w, "d").unwrap().seq, 2);
        assert_eq!(verify(&p).unwrap().entries, 3);
        let log = std::fs::read_to_string(&p).unwrap();
        assert!(log.lines().nth(1).unwrap().contains("log_recovered"));
        let torn = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|f| f.unwrap().path())
            .find(|f| f.to_string_lossy().contains(".torn-"))
            .unwrap();
        assert_eq!(std::fs::read(torn).unwrap(), b"{\"whole\":1}\n{\"torn");
    }

    #[test]
    fn recovery_refuses_another_log() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut w = Writer::open(p.clone(), None).unwrap();
        for id in ["a", "b"] {
            write_one(&mut w, id).unwrap();
        }
        w.file = None;
        let good = std::fs::read(&p).unwrap();
        // removed: must not start over
        std::fs::remove_file(&p).unwrap();
        w.try_recover();
        assert!(w.file.is_none() && !p.exists());
        // cut short
        let first = good.iter().position(|b| *b == b'\n').unwrap() + 1;
        std::fs::write(&p, &good[..first]).unwrap();
        w.try_recover();
        assert!(w.file.is_none());
        std::fs::write(&p, &good).unwrap();
        w.try_recover();
        assert!(w.file.is_some());
    }

    #[test]
    fn entries_from_many_threads_form_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        std::thread::scope(|s| {
            for t in 0..8 {
                let log = &log;
                s.spawn(move || {
                    for i in 0..50 {
                        let id = format!("{t}-{i}");
                        let e = log.append("egress", &id, json!({})).unwrap();
                        assert_eq!(e.request_id, id);
                    }
                });
            }
        });
        assert_eq!(verify(&p).unwrap().entries, 400);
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

    #[test]
    fn a_log_that_was_cut_while_open_is_not_continued() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut w = Writer::open(p.clone(), None).unwrap();
        write_one(&mut w, "a").unwrap();
        // what logrotate's copytruncate does
        OpenOptions::new()
            .write(true)
            .open(&p)
            .unwrap()
            .set_len(0)
            .unwrap();
        assert!(matches!(write_one(&mut w, "b"), Err(AuditError::Io(_))));
        w.try_recover();
        assert!(!w.shared.writable.load(Ordering::Relaxed));
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
    }
}
