use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use otv_core::vault::Kek;
use otv_core::{audit, MaskMode, MaskStats, Masker, Policy, Vault};
use otv_proxy::{router, upstream_client, AppState};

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
    Tokenize,
}

impl From<Mode> for MaskMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Redact => MaskMode::Redact,
            Mode::Partial => MaskMode::Partial,
            Mode::Tokenize => MaskMode::Tokenize,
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

#[derive(Subcommand)]
enum Cmd {
    /// Run the proxy.
    Serve {
        /// Address to listen on.
        #[arg(long, env = "OTV_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// Upstream base URL (e.g. https://api.example.com).
        #[arg(long, env = "OTV_UPSTREAM")]
        upstream: String,
        /// Audit log path (JSON Lines, hash-chained).
        #[arg(long, env = "OTV_AUDIT_LOG", default_value = "otv-audit.jsonl")]
        audit_log: PathBuf,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Max request body in bytes.
        #[arg(long, env = "OTV_MAX_BODY", default_value_t = 4 * 1024 * 1024)]
        max_body: usize,
        /// Upstream request timeout in seconds (LLM calls can be slow).
        #[arg(long, env = "OTV_TIMEOUT_SECS", default_value_t = 300)]
        timeout_secs: u64,
        /// Allow `tokenize` with in-memory keys. Tokens then die with the
        /// process and differ between replicas, so this is for demos only.
        #[arg(long, env = "OTV_ALLOW_EPHEMERAL_VAULT")]
        allow_ephemeral_vault: bool,
        /// Forward images, PDFs and other binary attachments although their
        /// content cannot be inspected. Each one is counted in the audit log.
        #[arg(long, env = "OTV_ALLOW_BINARY_ATTACHMENTS")]
        allow_binary_attachments: bool,
    },
    /// Exit 0 if the proxy at URL answers its health check (for container
    /// HEALTHCHECK in images without curl).
    Health {
        #[arg(long, default_value = "http://127.0.0.1:8080/_otv/healthz")]
        url: String,
    },
    /// Mask stdin and print the result (counts go to stderr).
    Scan {
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Verify an audit log's hash chain and print its head hash.
    VerifyAudit {
        path: PathBuf,
        /// A head hash recorded earlier. Fails if that entry is no longer in
        /// the chain (tail truncation or full rewrite).
        #[arg(long)]
        anchor: Option<String>,
    },
    /// Demo upstream that echoes what it receives (for local demos only).
    EchoUpstream {
        #[arg(long, default_value = "127.0.0.1:9999")]
        listen: SocketAddr,
    },
}

/// Validate the upstream base URL. Masked traffic is still business data,
/// so plain HTTP is only accepted for loopback (demos, sidecars).
fn check_upstream(raw: &str) -> Result<String, Box<dyn std::error::Error>> {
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
        "http" => {
            tracing::warn!(upstream = %url, "upstream is plain HTTP on a non-loopback host; use HTTPS in production")
        }
        other => {
            return Err(format!("--upstream scheme must be http or https, got {other:?}").into())
        }
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn demo_vault() -> Arc<Vault> {
    // MVP: ephemeral keys. Production wiring goes through a KMS/HSM.
    let mut idx = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut idx);
    Arc::new(Vault::new(Kek::generate(), idx))
}

fn tokenizes(policy: &Policy) -> bool {
    policy.default == MaskMode::Tokenize
        || policy.overrides.values().any(|m| *m == MaskMode::Tokenize)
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

fn masker(policy: Policy) -> Result<Masker, Box<dyn std::error::Error>> {
    let tokenizes = tokenizes(&policy);
    if tokenizes {
        tracing::warn!(
            "tokenize mode: reversible tokens will leave the network; ensure policy approval"
        );
    }
    Ok(Masker::new(policy, tokenizes.then(demo_vault))?)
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
        Cmd::Serve {
            listen,
            upstream,
            audit_log,
            policy,
            max_body,
            timeout_secs,
            allow_ephemeral_vault,
            allow_binary_attachments,
        } => {
            let upstream = check_upstream(&upstream)?;
            let policy = policy.load()?;
            if tokenizes(&policy) && !allow_ephemeral_vault {
                return Err(
                    "tokenize needs a persistent vault, which is not implemented yet; \
                    tokens from in-memory keys die with the process and differ per replica. \
                    Pass --allow-ephemeral-vault for a demo."
                        .into(),
                );
            }
            let audit = Arc::new(otv_core::AuditLog::open(&audit_log)?);
            let state = AppState {
                client: upstream_client(Duration::from_secs(timeout_secs))?,
                upstream: upstream.clone(),
                masker: Arc::new(masker(policy)?),
                audit: audit.clone(),
                max_body,
                allow_binary: allow_binary_attachments,
                metrics: Default::default(),
            };
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, %upstream, audit = %audit_log.display(), head = %audit.head(), "otv-proxy listening");
            axum::serve(listener, router(state))
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        Cmd::Scan { policy } => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let mut stats = MaskStats::new();
            print!("{}", masker(policy.load()?)?.mask_text(&input, &mut stats));
            eprintln!("masked: {}", serde_json::to_string(&stats)?);
        }
        Cmd::VerifyAudit { path, anchor } => {
            let res = match &anchor {
                Some(a) => audit::verify_with_anchor(&path, a),
                None => audit::verify(&path),
            };
            match res {
                Ok(r) => println!("OK entries={} head={}", r.entries, r.head_hash),
                Err(e) => {
                    eprintln!("TAMPERED: {e}");
                    std::process::exit(2);
                }
            }
        }
        Cmd::Health { url } => {
            let ok = reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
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
