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
//! A log that reaches its size limit ([`LogOptions::max_file`]) goes on in a
//! new file. The full one is renamed to `<file>.<number of its first entry>`
//! and may then be moved to an archive while the log is in use. The chain runs
//! across the files, and [`verify`] follows it through all that lie next to
//! the log.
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
    /// Something is wrong in a file that was completed earlier.
    #[error("{file}: {source}")]
    InFile {
        /// Name of the file.
        file: String,
        /// What is wrong.
        source: Box<AuditError>,
    },
    /// The first entries are not there.
    #[error("the log starts at entry {first}: the files before it are missing")]
    MissingStart {
        /// Number of the first entry present.
        first: u64,
    },
    /// Earlier files of the log are there, but the log itself is not.
    #[error("the log is missing although earlier files of it exist")]
    Missing,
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
    /// Number of the first one. Not 0 if earlier files were missing.
    pub first_seq: u64,
    /// Number of files read.
    pub files: usize,
    /// Hash of the last entry (or [`GENESIS`] if empty). Anchor this.
    pub head_hash: String,
    /// The log carries signatures. They were only checked if a key was given.
    pub signed: bool,
}

/// What to check besides the chain.
#[derive(Debug, Clone, Copy, Default)]
pub struct Checks<'a> {
    /// Hash of an entry, recorded externally earlier, that must still be part
    /// of the chain.
    pub anchor: Option<&'a str>,
    /// Key that must have signed every entry.
    pub key: Option<&'a AuditVerifier>,
    /// Accept a log whose first files are missing, e.g. deleted after the
    /// retention period. Also accepted if `anchor` is the last entry of the
    /// missing part.
    pub partial: bool,
}

/// Verify a log end to end (chain only).
pub fn verify(path: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    verify_with(path, Checks::default())
}

/// Verify the chain *and* that an entry with hash `anchor` (recorded
/// externally earlier) is still part of it.
pub fn verify_with_anchor(
    path: impl AsRef<Path>,
    anchor: &str,
) -> Result<VerifyReport, AuditError> {
    let checks = Checks {
        anchor: Some(anchor),
        ..Checks::default()
    };
    verify_with(path, checks)
}

/// Verify the chain and whatever else `checks` asks for.
pub fn verify_with(path: impl AsRef<Path>, checks: Checks<'_>) -> Result<VerifyReport, AuditError> {
    verify_each(path, checks, |_| {})
}

/// [`verify_with`], and hand every entry to `visit`. What `visit` collected
/// means something only if the result is `Ok`.
pub fn verify_each(
    path: impl AsRef<Path>,
    checks: Checks<'_>,
    mut visit: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError> {
    let Checks {
        anchor,
        key,
        partial,
    } = checks;
    let path = path.as_ref();
    // The log first, then the files before it: if it is renamed in between, we
    // still hold it, and leave out its new name below.
    let mut log = BufReader::new(File::open(path)?);
    let first = first_seq(&mut log)?;
    let mut earlier = earlier_files(path)?;
    if let Some(first) = first {
        if let Some((n, _)) = earlier.last().filter(|(n, _)| *n > first) {
            return Err(AuditError::Broken {
                line: 1,
                reason: format!("the log starts at entry {first}, but an earlier file at {n}"),
            });
        }
        earlier.retain(|(n, _)| *n < first);
    }

    let mut found = anchor.is_none_or(|a| a == GENESIS);
    let mut from_anchor = false;
    let mut check = |line: usize, e: &AuditEntry| {
        found |= anchor == Some(e.hash.as_str());
        visit(e);
        match key {
            Some(key) => key
                .check(e)
                .map_err(|reason| AuditError::Signature { line, reason }),
            None => Ok(()),
        }
    };
    let mut report: Option<VerifyReport> = None;
    let files = earlier.iter().map(|(_, p)| Some(p)).chain([None]);
    for file in files {
        let next = report.as_ref().map(VerifyReport::end);
        let start = next.is_none();
        let mut each = |line: usize, e: &AuditEntry| {
            from_anchor |= start && line == 1 && anchor == Some(e.prev_hash.as_str());
            check(line, e)
        };
        let part = match file {
            Some(p) => File::open(p)
                .map_err(AuditError::from)
                .and_then(|f| verify_reader_with(BufReader::new(f), next, &mut each))
                .map_err(|source| AuditError::InFile {
                    file: p.file_name().unwrap_or_default().to_string_lossy().into(),
                    source: Box::new(source),
                }),
            None => verify_reader_with(&mut log, next, &mut each),
        }?;
        report = Some(match report {
            None => part,
            Some(all) => VerifyReport {
                entries: all.entries + part.entries,
                first_seq: all.first_seq,
                files: all.files + 1,
                head_hash: part.head_hash,
                signed: all.signed || part.signed,
            },
        });
    }
    let report = report.expect("the log itself was read");
    if report.first_seq > 0 && !partial && !from_anchor {
        return Err(AuditError::MissingStart {
            first: report.first_seq,
        });
    }
    if !found && !from_anchor {
        return Err(AuditError::AnchorMissing {
            anchor: anchor.unwrap_or_default().to_owned(),
            entries: report.entries,
        });
    }
    Ok(report)
}

impl VerifyReport {
    /// Number and `prev_hash` of the entry that comes next.
    fn end(&self) -> (u64, String) {
        (self.first_seq + self.entries, self.head_hash.clone())
    }
}

/// Verify one file. It must go on from `next` (number and `prev_hash`);
/// without that, it may start anywhere.
fn verify_reader_with(
    mut reader: impl BufRead,
    next: Option<(u64, String)>,
    mut visit: impl FnMut(usize, &AuditEntry) -> Result<(), AuditError>,
) -> Result<VerifyReport, AuditError> {
    let continues = next.as_ref().is_some_and(|(n, _)| *n > 0);
    let mut start = next;
    let mut prev = GENESIS.to_owned();
    let mut first_seq = 0;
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
        if lineno == 1 {
            (n, prev) = start.take().unwrap_or(match e.seq {
                0 => (0, GENESIS.to_owned()),
                n => (n, e.prev_hash.clone()),
            });
            first_seq = n;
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
    // a file is only ever started with an entry in it
    if continues && start.is_some() {
        return Err(AuditError::Broken {
            line: 1,
            reason: "empty although the log goes on here".into(),
        });
    }
    Ok(VerifyReport {
        entries: n - first_seq,
        first_seq,
        files: 1,
        head_hash: prev,
        signed,
    })
}

/// The number of the first entry, if it can be read. Leaves the position at
/// the start.
fn first_seq(log: &mut BufReader<File>) -> std::io::Result<Option<u64>> {
    let mut line = Vec::new();
    log.read_until(b'\n', &mut line)?;
    log.seek(SeekFrom::Start(0))?;
    Ok(serde_json::from_slice::<AuditEntry>(&line)
        .ok()
        .map(|e| e.seq))
}

/// `path` with something added to the file name.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

/// The name of a completed file whose first entry is `first`. Twelve digits,
/// so that names sort in order.
fn completed_path(path: &Path, first: u64) -> PathBuf {
    beside(path, &format!(".{first:012}"))
}

/// The next file, until it takes the place of the log.
fn next_path(path: &Path) -> PathBuf {
    beside(path, ".next")
}

/// Completed files of the log at `path` with the number of their first entry,
/// in order.
fn earlier_files(path: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for file in std::fs::read_dir(directory(path))? {
        let file = file?;
        let number = file.file_name().to_str().and_then(|f| {
            let digits = f.strip_prefix(name)?.strip_prefix('.')?;
            let all = digits.len() >= 12 && digits.bytes().all(|b| b.is_ascii_digit());
            all.then(|| digits.parse().ok())?
        });
        if let Some(n) = number {
            found.push((n, file.path()));
        }
    }
    found.sort();
    Ok(found)
}

/// Number and `prev_hash` of the entry after the last one in `path`.
fn end_of(path: &Path, signer: Option<&AuditSigner>) -> Result<(u64, String), AuditError> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut window = 4096u64;
    let last = loop {
        let from = len.saturating_sub(window);
        file.seek(SeekFrom::Start(from))?;
        let mut tail = Vec::new();
        file.read_to_end(&mut tail)?;
        let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
        match body.iter().rposition(|b| *b == b'\n') {
            Some(i) => break body[i + 1..].to_vec(),
            None if from == 0 => break body.to_vec(),
            None => window *= 4,
        }
    };
    let broken = |reason: &str| AuditError::Broken {
        line: 1,
        reason: reason.into(),
    };
    let e: AuditEntry =
        serde_json::from_slice(&last).map_err(|_| broken("last entry cannot be read"))?;
    if e.compute_hash() != e.hash {
        return Err(broken("last entry was modified"));
    }
    if let Some(s) = signer {
        s.verifier().check(&e).map_err(broken)?;
    }
    Ok((e.seq + 1, e.hash))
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
    let _ = File::open(directory(path)).and_then(|d| d.sync_all());
}

fn directory(path: &Path) -> &Path {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    dir.unwrap_or(Path::new("."))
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
    beside(path, &format!(".torn-{len}"))
}

/// Open and lock the log as it is. If a move to the next file stopped halfway,
/// the log is put back first: nobody was told that the next file holds
/// anything. That file is left to [`set_next_aside`].
fn open_existing(path: &Path) -> Result<File, AuditError> {
    let lock = |file: &Path| {
        let file = OpenOptions::new().append(true).open(file)?;
        file.try_lock().map_err(|_| AuditError::Locked)?;
        Ok::<_, AuditError>(file)
    };
    let gone = || Ok::<_, std::io::Error>(!path.try_exists()? && next_path(path).try_exists()?);
    let file = match earlier_files(path)?.pop() {
        Some((_, last)) if gone()? => {
            let file = lock(&last)?;
            // the writer that had the lock may have finished the move
            if !gone()? {
                return Err(AuditError::Locked);
            }
            std::fs::rename(&last, path)?;
            sync_directory(path);
            file
        }
        Some(_) if !path.try_exists()? => return Err(AuditError::Missing),
        _ => lock(path)?,
    };
    // likewise: then this is no longer the log
    still_the_log(path, &file, file.metadata()?.len()).map_err(|_| AuditError::Locked)?;
    Ok(file)
}

/// Move what is left of a next file out of the way. Returns where, and its size.
fn set_next_aside(path: &Path, seq: u64) -> std::io::Result<Option<(PathBuf, usize)>> {
    let next = next_path(path);
    if !next.try_exists()? {
        return Ok(None);
    }
    let to = beside(path, &format!(".torn-next-{seq}"));
    let len = std::fs::metadata(&next)?.len();
    std::fs::rename(&next, &to)?;
    sync_directory(path);
    Ok(Some((to, usize::try_from(len).unwrap_or(usize::MAX))))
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

/// How to keep a log.
#[derive(Default)]
pub struct LogOptions {
    /// Sign every entry.
    pub signer: Option<AuditSigner>,
    /// Go on in a new file once the log has this many bytes. 0: never.
    pub max_file: u64,
}

/// Writer handle. Verifies the existing chain on open; `Sync`.
///
/// One thread owns the file. Entries that arrive while it waits for the disk
/// are written and synced together, so a slow disk delays each caller but
/// does not limit how many are served. A caller hears of its entry only after
/// the sync that covers it.
pub struct AuditLog {
    path: PathBuf,
    missing_before: u64,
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
        Self::open_with(path, LogOptions::default())
    }

    /// Open (or create) a log whose entries are signed. Refuses to append
    /// unless every existing entry was signed with the same key: to start
    /// signing, or to change the key, start a new file.
    pub fn open_signed(path: impl Into<PathBuf>, signer: AuditSigner) -> Result<Self, AuditError> {
        let options = LogOptions {
            signer: Some(signer),
            ..LogOptions::default()
        };
        Self::open_with(path, options)
    }

    /// Open (or create) a log. Only the current file is verified, and that it
    /// goes on where the one before it ends: a restart takes no longer after
    /// years of use. [`verify`] reads everything.
    pub fn open_with(path: impl Into<PathBuf>, options: LogOptions) -> Result<Self, AuditError> {
        let path = path.into();
        let writer = Writer::open(path.clone(), options)?;
        let missing_before = writer.missing_before;
        let shared = writer.shared.clone();
        let (jobs, queue) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("audit-log".into())
            .spawn(move || writer.run(&queue))?;
        Ok(Self {
            path,
            missing_before,
            shared,
            jobs: Some(jobs),
            thread: Some(thread),
        })
    }

    /// Path of the underlying file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// On opening, the entries before this number were not there. Normal once
    /// completed files have been moved to an archive; otherwise the start of
    /// the log was cut off.
    pub fn missing_before(&self) -> u64 {
        self.missing_before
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

/// Verify a log that is about to be continued. The flag says whether the
/// entries before it are there (or there are none).
fn verify_for_writing(
    path: &Path,
    signer: Option<&AuditSigner>,
) -> Result<(VerifyReport, bool), AuditError> {
    let next = match earlier_files(path)?.pop() {
        Some((_, before)) => Some(end_of(&before, signer).map_err(|source| {
            let name = before.file_name().unwrap_or_default();
            AuditError::InFile {
                file: name.to_string_lossy().into(),
                source: Box::new(source),
            }
        })?),
        None => None,
    };
    let linked = next.is_some();
    let mut last = None;
    let report = verify_reader_with(BufReader::new(File::open(path)?), next, |line, e| {
        if signer.is_some() && e.sig.is_none() {
            return Err(AuditError::Signature {
                line,
                reason: "entry is not signed",
            });
        }
        last = Some((line, e.clone()));
        Ok(())
    })?;
    let linked = linked || report.first_seq == 0;
    let report = match (signer, last) {
        (None, _) if report.signed => Err(AuditError::SigningMode),
        // The last hash covers every entry before it, so its signature
        // vouches for the whole file: restarting stays fast on long logs.
        (Some(s), Some((line, e))) => s
            .verifier()
            .check(&e)
            .map(|()| report)
            .map_err(|reason| AuditError::Signature { line, reason }),
        _ => Ok(report),
    }?;
    Ok((report, linked))
}

/// The thread that owns the file.
struct Writer {
    path: PathBuf,
    options: LogOptions,
    /// `None` after a failure, until the log has been opened again.
    file: Option<File>,
    /// Length of the file up to the last synced entry. Whatever follows after
    /// a failed write was never confirmed to anyone.
    len: u64,
    /// Number of the first entry in the file.
    first_seq: u64,
    next_seq: u64,
    /// See [`AuditLog::missing_before`].
    missing_before: u64,
    head: String,
    shared: Arc<Shared>,
    /// Set after a failed write: when to try to recover.
    retry_at: Option<Instant>,
}

impl Writer {
    fn open(path: PathBuf, options: LogOptions) -> Result<Self, AuditError> {
        if !path.try_exists()?
            && !next_path(&path).try_exists()?
            && earlier_files(&path)?.is_empty()
        {
            private(OpenOptions::new().create(true).append(true)).open(&path)?;
            sync_directory(&path);
        }
        // One writer per file: two processes appending would fork the chain.
        let file = open_existing(&path)?;
        // Only after taking the lock, so nobody appends in between.
        let len = file.metadata()?.len();
        let torn = take_torn_tail(&path, &file)?;
        let (report, linked) = verify_for_writing(&path, options.signer.as_ref())?;
        let (next_seq, _) = report.end();
        let aside = set_next_aside(&path, next_seq)?;
        let shared = Arc::new(Shared {
            head: Mutex::new(report.head_hash.clone()),
            writable: AtomicBool::new(true),
        });
        let mut writer = Writer {
            path: path.clone(),
            options,
            len: file.metadata()?.len(),
            file: Some(file),
            first_seq: report.first_seq,
            next_seq,
            missing_before: if linked { 0 } else { report.first_seq },
            head: report.head_hash,
            shared,
            retry_at: None,
        };
        if let Some(torn) = torn {
            writer.log_recovery(&torn_path(&path, len), torn.len())?;
        }
        if let Some((to, len)) = aside {
            writer.log_recovery(&to, len)?;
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
            e.sig = self.options.signer.as_ref().map(|s| s.sign(&e.hash));
            serde_json::to_writer(&mut lines, &e).expect("serializable");
            lines.push(b'\n');
            entries.push(e);
        }
        let file = self.file.as_mut().expect("checked by the caller");
        still_the_log(&self.path, file, self.len)?;
        if self.options.max_file > 0 && self.len >= self.options.max_file {
            self.start_next_file(&lines)?;
        } else {
            file.write_all(&lines)?;
            file.sync_data()?;
            self.len += lines.len() as u64;
        }
        self.next_seq += entries.len() as u64;
        if let Some(last) = entries.last() {
            self.head.clone_from(&last.hash);
            let mut head = self.shared.head.lock().expect("audit mutex poisoned");
            head.clone_from(&last.hash);
        }
        Ok(entries)
    }

    /// Complete the current file and go on with `lines` in a new one. The new
    /// file is on disk before anything is renamed, so whatever happens in
    /// between, [`open_existing`] finds the log as it was.
    fn start_next_file(&mut self, lines: &[u8]) -> std::io::Result<()> {
        let next = next_path(&self.path);
        let mut file = private(OpenOptions::new().append(true).create_new(true)).open(&next)?;
        file.try_lock()?;
        file.write_all(lines)?;
        file.sync_all()?;
        let completed = completed_path(&self.path, self.first_seq);
        if completed.try_exists()? {
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        std::fs::rename(&self.path, completed)?;
        std::fs::rename(&next, &self.path)?;
        sync_directory(&self.path);
        self.file = Some(file);
        self.len = lines.len() as u64;
        self.first_seq = self.next_seq;
        Ok(())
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
        let file = open_existing(&self.path)?;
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
        let (report, _) = verify_for_writing(&self.path, self.options.signer.as_ref())?;
        if report.end() != (self.next_seq, self.head.clone()) {
            return Err(AuditError::Broken {
                line: usize::try_from(report.entries).unwrap_or(usize::MAX),
                reason: "not the log that was being written".into(),
            });
        }
        let aside = set_next_aside(&self.path, self.next_seq)?;
        self.file = Some(file);
        let (saved_as, bytes) = saved.or(aside).unwrap_or_default();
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
        let mut w = Writer::open(p.clone(), LogOptions::default()).unwrap();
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
        let mut w = Writer::open(p.clone(), LogOptions::default()).unwrap();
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
            Err(AuditError::Broken { line: 2, .. })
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
        let checks = Checks {
            key: Some(&key),
            ..Checks::default()
        };
        verify_with(p, checks)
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
        let mut w = Writer::open(p.clone(), LogOptions::default()).unwrap();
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

    /// Files of `max_file` bytes; three entries fill one.
    fn small_files() -> LogOptions {
        LogOptions {
            max_file: 700,
            ..LogOptions::default()
        }
    }

    fn names(dir: &tempfile::TempDir) -> Vec<String> {
        let files = std::fs::read_dir(dir.path()).unwrap();
        let mut names: Vec<_> = files
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// A log of ten entries in four files.
    fn write_files(dir: &tempfile::TempDir) -> PathBuf {
        let p = dir.path().join("audit.jsonl");
        // reopened every time: a restart changes nothing
        for i in 0..10 {
            let log = AuditLog::open_with(&p, small_files()).unwrap();
            assert_eq!(log.append("egress", "r", json!({})).unwrap().seq, i);
            assert_eq!(log.missing_before(), 0);
        }
        let expected = [
            "audit.jsonl",
            "audit.jsonl.000000000000",
            "audit.jsonl.000000000003",
            "audit.jsonl.000000000006",
        ];
        assert_eq!(names(dir), expected);
        p
    }

    #[test]
    fn the_chain_runs_across_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_files(&dir);
        let r = verify(&p).unwrap();
        assert_eq!((r.entries, r.first_seq, r.files), (10, 0, 4));
        let mut seen = Vec::new();
        verify_each(&p, Checks::default(), |e| seen.push(e.seq)).unwrap();
        assert_eq!(seen, (0..10).collect::<Vec<_>>());

        // a change in a completed file is found, and named
        let second = completed_path(&p, 3);
        let good = std::fs::read_to_string(&second).unwrap();
        std::fs::write(&second, good.replacen("egress", "ingress", 1)).unwrap();
        let e = verify(&p).unwrap_err().to_string();
        assert!(e.starts_with("audit.jsonl.000000000003: line 1"), "{e}");
        // so is a missing one, a shortened one and one in the wrong place
        std::fs::write(&second, &good[..good.find('\n').unwrap() + 1]).unwrap();
        assert!(verify(&p).is_err());
        std::fs::remove_file(&second).unwrap();
        assert!(verify(&p).is_err());
        std::fs::copy(completed_path(&p, 6), &second).unwrap();
        assert!(verify(&p).is_err());
        std::fs::write(&second, good).unwrap();
        verify(&p).unwrap();
    }

    #[test]
    fn completed_files_can_be_moved_away() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_files(&dir);
        let mut before = String::new();
        verify_each(&p, Checks::default(), |e| {
            if e.seq == 5 {
                before.clone_from(&e.hash);
            }
        })
        .unwrap();
        std::fs::remove_file(completed_path(&p, 0)).unwrap();
        std::fs::remove_file(completed_path(&p, 3)).unwrap();

        // the start is missing, and that must not pass for a whole log
        assert!(matches!(
            verify(&p),
            Err(AuditError::MissingStart { first: 6 })
        ));
        let partial = Checks {
            partial: true,
            ..Checks::default()
        };
        assert_eq!(verify_with(&p, partial).unwrap().entries, 4);
        // the hash noted when they were moved proves that nothing is between
        assert_eq!(verify_with_anchor(&p, &before).unwrap().first_seq, 6);
        assert!(verify_with_anchor(&p, &"0".repeat(63)).is_err());

        let log = AuditLog::open_with(&p, small_files()).unwrap();
        assert_eq!(log.missing_before(), 0, "the file before it is there");
        drop(log);
        std::fs::remove_file(completed_path(&p, 6)).unwrap();
        let log = AuditLog::open_with(&p, small_files()).unwrap();
        assert_eq!(log.missing_before(), 9);
        assert_eq!(log.append("egress", "r", json!({})).unwrap().seq, 10);
    }

    #[test]
    fn a_log_is_not_started_over_while_earlier_files_exist() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_files(&dir);
        let log = std::fs::read(&p).unwrap();
        std::fs::write(&p, "").unwrap();
        assert!(AuditLog::open_with(&p, small_files()).is_err(), "emptied");
        assert!(verify(&p).is_err());
        std::fs::remove_file(&p).unwrap();
        assert!(matches!(
            AuditLog::open_with(&p, small_files()),
            Err(AuditError::Missing)
        ));
        // an older file in its place
        std::fs::copy(completed_path(&p, 3), &p).unwrap();
        assert!(AuditLog::open_with(&p, small_files()).is_err());
        assert!(verify(&p).is_err());
        std::fs::write(&p, log).unwrap();
        AuditLog::open_with(&p, small_files()).unwrap();
    }

    #[test]
    fn a_crash_while_starting_a_file_loses_nothing() {
        let torn = b"{\"seq\":10,\"ts";
        // before the first rename, and between the two
        for renamed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let p = write_files(&dir);
            std::fs::write(next_path(&p), torn).unwrap();
            if renamed {
                std::fs::rename(&p, completed_path(&p, 9)).unwrap();
            }
            let log = AuditLog::open_with(&p, small_files()).unwrap();
            assert_eq!(log.append("egress", "r", json!({})).unwrap().seq, 11);
            drop(log);
            assert_eq!(verify(&p).unwrap().entries, 12);
            assert!(!next_path(&p).exists());
            let kept = beside(&p, ".torn-next-10");
            assert_eq!(std::fs::read(kept).unwrap(), torn);
        }
    }

    #[test]
    fn a_file_that_cannot_be_started_is_recovered_from() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut w = Writer::open(p.clone(), small_files()).unwrap();
        for _ in 0..3 {
            write_one(&mut w, "a").unwrap();
        }
        // in the way of the completed file: found only after the new one exists
        let taken = completed_path(&p, 0);
        std::fs::create_dir(&taken).unwrap();
        assert!(matches!(write_one(&mut w, "b"), Err(AuditError::Io(_))));
        std::fs::remove_dir(&taken).unwrap();
        w.try_recover();
        assert_eq!(write_one(&mut w, "c").unwrap().seq, 4);
        let r = verify(&p).unwrap();
        assert_eq!((r.entries, r.files), (5, 2));
    }

    #[test]
    fn the_lock_holds_across_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open_with(&p, small_files()).unwrap();
        for _ in 0..20 {
            log.append("egress", "r", json!({})).unwrap();
            let second = AuditLog::open_with(&p, small_files());
            assert!(matches!(second, Err(AuditError::Locked)));
        }
    }

    #[test]
    fn a_log_can_be_verified_while_files_are_completed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open_with(&p, small_files()).unwrap();
        log.append("egress", "r", json!({})).unwrap();
        std::thread::scope(|s| {
            let writer = s.spawn(|| {
                for _ in 0..300 {
                    log.append("egress", "r", json!({})).unwrap();
                }
            });
            while !writer.is_finished() {
                match verify(&p) {
                    Ok(_) => {}
                    // between the two renames
                    Err(AuditError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => panic!("{e}"),
                }
            }
        });
        assert_eq!(verify(&p).unwrap().entries, 301);
    }
}
