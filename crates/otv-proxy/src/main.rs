use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use otv_core::{audit, AuditSigner, AuditVerifier, MaskMode, MaskStats, Masker, Policy};
use otv_proxy::{router, server, upstream_client, AppState};

#[derive(Parser)]
#[command(
    name = "otv-proxy",
    version,
    about = "OpenTokenVault egress masking proxy"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Redact,
    Partial,
    Restore,
}

impl From<Mode> for MaskMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Redact => MaskMode::Redact,
            Mode::Partial => MaskMode::Partial,
            Mode::Restore => MaskMode::Restore,
        }
    }
}

#[derive(clap::Args)]
struct PolicyArgs {
    /// Masking mode for every kind (ignored when --policy is given).
    #[arg(long, env = "OTV_MODE", value_enum, default_value = "redact")]
    mode: Mode,
    /// JSON policy file with per-kind modes, e.g.
    /// {"default":"redact","overrides":{"card_number":"partial"}}
    #[arg(long, env = "OTV_POLICY")]
    policy: Option<PathBuf>,
}

impl PolicyArgs {
    fn load(&self) -> Result<Policy, Box<dyn std::error::Error>> {
        Ok(match &self.policy {
            Some(p) => serde_json::from_slice(&std::fs::read(p)?)
                .map_err(|e| format!("invalid policy file {}: {e}", p.display()))?,
            None => {
                let mut p = Policy::uniform(self.mode.into());
                // no part of a 고유식별정보 may remain (see PolicyError::UniqueIdPartial)
                if matches!(self.mode, Mode::Partial) {
                    for kind in otv_core::PiiKind::ALL {
                        if kind.is_unique_identifier() {
                            p.overrides.insert(kind, MaskMode::Redact);
                        }
                    }
                }
                p
            }
        })
    }
}

/// The hop from the application to the proxy, before masking.
#[derive(clap::Args)]
struct TlsArgs {
    /// Server certificate chain (PEM). Serves HTTPS instead of HTTP.
    #[arg(long, env = "OTV_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Private key (PEM) of the server certificate.
    #[arg(long, env = "OTV_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// CA (PEM) that signs client certificates. Callers must then present
    /// one, and the audit log names the caller of every request.
    #[arg(long, env = "OTV_TLS_CLIENT_CA", requires = "tls_cert")]
    tls_client_ca: Option<PathBuf>,
    /// Accept plain HTTP from other hosts, e.g. behind a service mesh that
    /// already encrypts this hop.
    #[arg(long, env = "OTV_ALLOW_PLAINTEXT")]
    allow_plaintext: bool,
}

fn read_key(path: &Path) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_or(0, |m| m.permissions().mode());
        if mode & 0o007 != 0 && path.extension().is_some_and(|e| e == "key") {
            tracing::warn!(key = %path.display(), "private key is accessible to every user of this host");
        }
    }
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn audit_verifier(
    path: Option<&Path>,
) -> Result<Option<AuditVerifier>, Box<dyn std::error::Error>> {
    Ok(match path {
        Some(p) => Some(AuditVerifier::from_pem(&read_key(p)?)?),
        None => None,
    })
}

fn parse_day(s: &str) -> Result<time::Date, String> {
    time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]"))
        .map_err(|_| "expected a day such as 2026-12-31".into())
}

/// Requests arrive unmasked, so without TLS only this host may connect
/// unless the operator says otherwise.
fn check_listen(listen: SocketAddr, tls: bool, allow_plaintext: bool) -> Result<(), String> {
    if tls || listen.ip().is_loopback() {
        return Ok(());
    }
    if !allow_plaintext {
        return Err(format!(
            "refusing plain HTTP on {listen}: requests carry unmasked customer data on this hop. \
            Set --tls-cert and --tls-key (and --tls-client-ca to authenticate callers), \
            or pass --allow-plaintext if something else encrypts it."
        ));
    }
    tracing::warn!(%listen, "plain HTTP: unmasked data reaches the proxy unencrypted");
    Ok(())
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Pdf {
    Text,
    Block,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // there is only ever one
enum Cmd {
    /// Run the proxy.
    Serve {
        /// Address to listen on.
        #[arg(long, env = "OTV_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// Upstream base URL (e.g. https://api.example.com).
        #[arg(long, env = "OTV_UPSTREAM")]
        upstream: String,
        /// Reach the upstream through this HTTP proxy, e.g. the company's
        /// forward proxy. http_proxy and https_proxy are ignored.
        #[arg(long, env = "OTV_UPSTREAM_PROXY")]
        upstream_proxy: Option<String>,
        /// Accept a plain-HTTP upstream on another host.
        #[arg(long, env = "OTV_ALLOW_PLAINTEXT_UPSTREAM")]
        allow_plaintext_upstream: bool,
        /// Requests in flight at the same time, most of them waiting for the
        /// upstream's answer. More wait for --queue-timeout-secs.
        #[arg(long, env = "OTV_MAX_REQUESTS", default_value_t = 1024)]
        max_requests: usize,
        /// Bytes of request bodies held in memory at the same time.
        #[arg(long, env = "OTV_MAX_BODY_MEMORY", default_value_t = 512 * 1024 * 1024)]
        max_body_memory: usize,
        /// Requests in flight per application, as named by its client
        /// certificate. More get 429. Default: half of --max-requests. An
        /// application also gets no more than half of --max-body-memory.
        #[arg(long, env = "OTV_MAX_REQUESTS_PER_CALLER")]
        max_requests_per_caller: Option<usize>,
        /// Bytes of answers held in memory at the same time to put the
        /// originals back (restore mode). An answer that finds no room is
        /// passed on with its markers.
        #[arg(long, env = "OTV_MAX_ANSWER_MEMORY", default_value_t = 256 * 1024 * 1024)]
        max_answer_memory: usize,
        /// Seconds a request waits for its turn before it is refused with 503.
        #[arg(long, env = "OTV_QUEUE_TIMEOUT_SECS", default_value_t = 5)]
        queue_timeout_secs: u64,
        /// Seconds a caller has to send the head of a request. Idle
        /// connections are closed after the same time.
        #[arg(long, env = "OTV_HEADER_TIMEOUT_SECS", default_value_t = 20)]
        header_timeout_secs: u64,
        /// Seconds a caller may take nothing of its answer before the
        /// connection is closed.
        #[arg(long, env = "OTV_WRITE_TIMEOUT_SECS", default_value_t = 30)]
        write_timeout_secs: u64,
        /// Open connections per client address (IPv6: per /64). Default: half
        /// of all connections. Raise it if every caller comes through one
        /// load balancer.
        #[arg(long, env = "OTV_MAX_CONNECTIONS_PER_ADDRESS")]
        max_connections_per_address: Option<usize>,
        /// Seconds to finish requests in flight after SIGTERM. A second signal
        /// ends the wait.
        #[arg(long, env = "OTV_DRAIN_TIMEOUT_SECS", default_value_t = 300)]
        drain_timeout_secs: u64,
        /// Seconds a caller has to send its request body.
        #[arg(long, env = "OTV_BODY_TIMEOUT_SECS", default_value_t = 30)]
        body_timeout_secs: u64,
        /// Audit log path (JSON Lines, hash-chained).
        #[arg(long, env = "OTV_AUDIT_LOG", default_value = "otv-audit.jsonl")]
        audit_log: PathBuf,
        /// Go on in a new file once the audit log has this many bytes. The full
        /// one is renamed to <log>.<number of its first entry> and may be moved
        /// away. 0: never.
        #[arg(long, env = "OTV_AUDIT_MAX_FILE", default_value_t = 256 * 1024 * 1024)]
        audit_max_file: u64,
        /// Ed25519 private key (PKCS#8 PEM) that signs every audit entry.
        #[arg(long, env = "OTV_AUDIT_KEY")]
        audit_key: Option<PathBuf>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Max request body in bytes.
        #[arg(long, env = "OTV_MAX_BODY", default_value_t = 4 * 1024 * 1024)]
        max_body: usize,
        /// Upstream request timeout in seconds (LLM calls can be slow).
        #[arg(long, env = "OTV_TIMEOUT_SECS", default_value_t = 300)]
        timeout_secs: u64,
        /// Forward images and other attachments that are not text although their
        /// content cannot be inspected. Each one is counted in the audit log.
        #[arg(long, env = "OTV_ALLOW_BINARY_ATTACHMENTS")]
        allow_binary_attachments: bool,
        /// What to do with PDF attachments: send their masked text in their
        /// place, or refuse them.
        #[arg(long, env = "OTV_PDF", value_enum, default_value = "text")]
        pdf: Pdf,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Exit 0 if the proxy at URL answers its health check (for container
    /// HEALTHCHECK in images without curl).
    Health {
        #[arg(
            long,
            env = "OTV_HEALTH_URL",
            default_value = "http://127.0.0.1:8080/_otv/healthz"
        )]
        url: String,
        /// CA certificate (PEM) that signed the proxy's own certificate. The
        /// host in the URL must be a name in that certificate.
        #[arg(long, env = "OTV_HEALTH_CA")]
        ca: Option<PathBuf>,
    },
    /// Print the text of a PDF on stdin. Run by the proxy itself.
    #[command(hide = true)]
    ReadPdf,
    /// Mask stdin and print the result (counts go to stderr).
    Scan {
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Verify an audit log's hash chain and print its head hash. Completed
    /// files next to the log (<log>.000000000000, ...) are part of it.
    VerifyAudit {
        path: PathBuf,
        /// A head hash recorded earlier. Fails if that entry is no longer in
        /// the chain (tail truncation or full rewrite).
        #[arg(long)]
        anchor: Option<String>,
        /// Ed25519 public key (PEM). Fails unless every entry is signed by it.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Accept that the first files of the log are missing. Not needed if
        /// --anchor is the last entry of the missing part.
        #[arg(long)]
        partial: bool,
    },
    /// Verify an audit log and describe a period of it as Markdown: what was
    /// sent, masked and refused, by system and by day.
    Report {
        path: PathBuf,
        /// First day, e.g. 2026-12-01 (Korean time).
        #[arg(long, value_parser = parse_day)]
        from: Option<time::Date>,
        /// Last day, included.
        #[arg(long, value_parser = parse_day)]
        to: Option<time::Date>,
        /// As for verify-audit.
        #[arg(long)]
        anchor: Option<String>,
        /// As for verify-audit.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// As for verify-audit.
        #[arg(long)]
        partial: bool,
    },
    /// Demo upstream that echoes what it receives (for local demos only).
    EchoUpstream {
        #[arg(long, default_value = "127.0.0.1:9999")]
        listen: SocketAddr,
    },
}

/// Validate the upstream base URL. Masked traffic is still business data,
/// so plain HTTP is only accepted for loopback (demos, sidecars).
fn check_upstream(raw: &str, allow_plaintext: bool) -> Result<String, Box<dyn std::error::Error>> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid --upstream {raw:?}: {e}"))?;
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("--upstream must not contain credentials, a query or a fragment".into());
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" if !allow_plaintext => {
            return Err(format!(
                "refusing plain HTTP to {url}: use https, or pass --allow-plaintext-upstream"
            )
            .into())
        }
        "http" => {
            tracing::warn!(upstream = %url, "upstream is plain HTTP on a non-loopback host; use HTTPS in production")
        }
        other => {
            return Err(format!("--upstream scheme must be http or https, got {other:?}").into())
        }
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// How often the TLS files are checked for a renewed certificate.
const TLS_RELOAD_EVERY: Duration = Duration::from_secs(30);

/// Unmasked requests are in this process's memory. Keep them out of core
/// dumps, and out of reach of other processes of the same user (`ptrace`,
/// `/proc/<pid>/mem`). Root can still read them.
fn protect_memory() {
    #[cfg(unix)]
    {
        use rustix::process::{setrlimit, Resource, Rlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        if let Err(e) = setrlimit(Resource::Core, none) {
            tracing::warn!(error = %e, "core dumps could not be turned off");
        }
    }
    #[cfg(target_os = "linux")]
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::warn!(error = %e, "memory is readable by other processes of this user");
    }
}

/// Raise the limit on open files as far as allowed. Returns the limit.
fn raise_open_files() -> usize {
    #[cfg(unix)]
    {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        let limit = getrlimit(Resource::Nofile);
        let raised = Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        };
        let now = match setrlimit(Resource::Nofile, raised) {
            Ok(()) => limit.maximum,
            Err(_) => limit.current,
        };
        // None: unlimited
        now.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX))
    }
    #[cfg(not(unix))]
    1024
}

/// Ctrl-C locally, SIGTERM from Docker/Kubernetes: stop accepting, finish
/// in-flight requests (their audit lines are already written).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown signal received; draining");
}

async fn echo(
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::Json<serde_json::Value> {
    let hdrs: serde_json::Map<String, serde_json::Value> = headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("x-"))
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").into()))
        .collect();
    axum::Json(serde_json::json!({
        "upstream_received": {
            "method": method.as_str(),
            "uri": uri.to_string(),
            "x_headers": hdrs,
            "body": String::from_utf8_lossy(&body),
        }
    }))
}

fn main() -> std::process::ExitCode {
    // Before anything else starts threads or opens files: this one reads
    // hostile input, and gives up its rights first.
    let result = if std::env::args_os().nth(1).is_some_and(|a| a == "read-pdf") {
        otv_proxy::pdf::read_stdin().map_err(Into::into)
    } else {
        tokio::runtime::Runtime::new()
            .map_err(Into::into)
            .and_then(|rt| rt.block_on(run()))
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Logs go to stderr so `scan` output on stdout stays clean.
    // OTV_LOG_FORMAT=json for log shippers (one JSON object per line).
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter);
    if std::env::var("OTV_LOG_FORMAT").is_ok_and(|v| v == "json") {
        builder.json().init();
    } else {
        builder.init();
    }

    match Cli::parse().cmd {
        Cmd::ReadPdf => unreachable!("handled in main"),
        Cmd::Serve {
            listen,
            upstream,
            upstream_proxy,
            allow_plaintext_upstream,
            max_requests,
            max_body_memory,
            max_requests_per_caller,
            max_answer_memory,
            queue_timeout_secs,
            header_timeout_secs,
            write_timeout_secs,
            max_connections_per_address,
            drain_timeout_secs,
            body_timeout_secs,
            audit_log,
            audit_max_file,
            audit_key,
            policy,
            max_body,
            timeout_secs,
            allow_binary_attachments,
            pdf,
            tls,
        } => {
            protect_memory();
            let tls_files = match (tls.tls_cert, tls.tls_key) {
                (Some(cert), Some(key)) => Some(otv_proxy::tls::TlsFiles {
                    cert,
                    key,
                    client_ca: tls.tls_client_ca.clone(),
                }),
                _ => None,
            };
            let tls_config = tls_files.as_ref().map(|f| f.load()).transpose()?;
            check_listen(listen, tls_config.is_some(), tls.allow_plaintext)?;
            let upstream = check_upstream(&upstream, allow_plaintext_upstream)?;
            let via = upstream_proxy
                .as_deref()
                .map(reqwest::Proxy::all)
                .transpose()?;
            let policy = policy.load()?;
            let signer = match &audit_key {
                Some(path) => {
                    let signer = AuditSigner::from_pem(&read_key(path)?)?;
                    tracing::info!(key_id = %signer.verifier().key_id(), "audit entries are signed");
                    Some(signer)
                }
                None => None,
            };
            let options = otv_core::LogOptions {
                signer,
                max_file: audit_max_file,
            };
            let audit = Arc::new(otv_core::AuditLog::open_with(&audit_log, options)?);
            if audit.missing_before() > 0 {
                tracing::warn!(
                    first = audit.missing_before(),
                    "the audit log starts in the middle; expected only if its earlier files were moved to an archive"
                );
            }
            let state = AppState {
                client: upstream_client(Duration::from_secs(timeout_secs), via)?,
                upstream: upstream.clone(),
                masker: Arc::new(Masker::new(policy)?),
                audit: audit.clone(),
                mask_slots: otv_proxy::mask_slots(),
                max_body,
                allow_binary: allow_binary_attachments,
                pdf_reader: match pdf {
                    Pdf::Text => Some(otv_proxy::pdf::reader(std::env::current_exe()?)),
                    Pdf::Block => None,
                },
                require_client_cert: tls.tls_client_ca.is_some(),
                request_slots: otv_proxy::request_slots(max_requests),
                max_requests,
                body_memory: otv_proxy::BodyMemory::new(max_body_memory),
                callers: otv_proxy::callers::Callers::new(
                    max_requests_per_caller.unwrap_or(max_requests.div_ceil(2)),
                    max_body_memory / 2,
                ),
                answer_memory: otv_proxy::BodyMemory::new(max_answer_memory),
                blocked: otv_proxy::blocked::Blocked::new(
                    audit.clone(),
                    otv_proxy::blocked::WINDOW,
                ),
                mask_memory: otv_proxy::BodyMemory::new(otv_proxy::MASK_MEMORY),
                queue_timeout: Duration::from_secs(queue_timeout_secs),
                body_timeout: Duration::from_secs(body_timeout_secs),
                metrics: Default::default(),
            };
            let limits = server::Limits {
                header_timeout: Duration::from_secs(header_timeout_secs),
                // each request needs a second descriptor for the upstream,
                // and a few must be left to reopen the audit log
                max_connections: (raise_open_files().saturating_sub(64) / 2).clamp(16, 1 << 16),
            };
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, tls = tls_config.is_some(), client_certs = state.require_client_cert, %upstream, audit = %audit_log.display(), head = %audit.head(), "otv-proxy listening");
            let per_address =
                max_connections_per_address.unwrap_or(limits.max_connections.div_ceil(2));
            let write_timeout = Duration::from_secs(write_timeout_secs);
            let front = server::Front::new(listener, per_address, write_timeout);
            let hurry = async {
                tokio::select! {
                    () = shutdown_signal() => {}
                    () = tokio::time::sleep(Duration::from_secs(drain_timeout_secs)) => {}
                }
            };
            let app = router(state);
            let cut = match tls_files.zip(tls_config) {
                Some((files, config)) => {
                    let (reloaded, config) = tokio::sync::watch::channel(config);
                    tokio::spawn(files.watch(TLS_RELOAD_EVERY, reloaded));
                    let listener = otv_proxy::tls::TlsListener::new(front, config);
                    server::serve(listener, app, limits, shutdown_signal(), hurry).await
                }
                None => server::serve(front, app, limits, shutdown_signal(), hurry).await,
            };
            if cut > 0 {
                tracing::warn!(
                    connections = cut,
                    "stopped before every request was finished"
                );
            }
        }
        Cmd::Scan { policy } => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let mut stats = MaskStats::new();
            print!(
                "{}",
                Masker::new(policy.load()?)?.mask_text(&input, &mut stats)
            );
            eprintln!("masked: {}", serde_json::to_string(&stats)?);
        }
        Cmd::VerifyAudit {
            path,
            anchor,
            public_key,
            partial,
        } => {
            let key = audit_verifier(public_key.as_deref())?;
            let checks = otv_core::Checks {
                anchor: anchor.as_deref(),
                key: key.as_ref(),
                partial,
            };
            match audit::verify_with(&path, checks) {
                Ok(r) => {
                    let signed = match &key {
                        Some(k) => format!(" signed_by={}", k.key_id()),
                        None if r.signed => " signatures=unchecked (pass --public-key)".into(),
                        None => String::new(),
                    };
                    let first = match r.first_seq {
                        0 => String::new(),
                        n => format!(" first={n} (earlier files missing)"),
                    };
                    println!(
                        "OK entries={} files={}{first} head={}{signed}",
                        r.entries, r.files, r.head_hash
                    );
                }
                Err(e) => {
                    eprintln!("TAMPERED: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Report {
            path,
            from,
            to,
            anchor,
            public_key,
            partial,
        } => {
            let options = otv_proxy::report::Options {
                from,
                to,
                anchor,
                key: audit_verifier(public_key.as_deref())?,
                partial,
            };
            match otv_proxy::report::render(&path, &options) {
                Ok(report) => print!("{report}"),
                Err(e) => {
                    eprintln!("TAMPERED: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Health { url, ca } => {
            let mut client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3));
            if let Some(path) = ca {
                let pem = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                client = client.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
            }
            let ok = client
                .build()?
                .get(&url)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
            if !ok {
                eprintln!("unhealthy: {url}");
                std::process::exit(1);
            }
        }
        Cmd::EchoUpstream { listen } => {
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, "echo upstream listening (demo only)");
            axum::serve(listener, axum::Router::new().fallback(echo)).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_loopback_only_unless_allowed() {
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert!(check_listen(local, false, false).is_ok());
        assert!(check_listen(public, false, false).is_err());
        assert!(check_listen(public, true, false).is_ok());
        assert!(check_listen(public, false, true).is_ok());
    }

    #[test]
    fn tls_flags_only_work_together() {
        let parse = |args: &[&str]| {
            let base = ["otv-proxy", "serve", "--upstream", "http://127.0.0.1:9"];
            Cli::try_parse_from(base.iter().chain(args)).is_ok()
        };
        assert!(parse(&["--tls-cert", "c", "--tls-key", "k"]));
        assert!(!parse(&["--tls-cert", "c"]));
        assert!(!parse(&["--tls-key", "k"]));
        // a client CA without a server certificate must not silently serve HTTP
        assert!(!parse(&["--tls-client-ca", "ca"]));
    }
}
