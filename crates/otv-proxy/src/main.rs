use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use otv_core::vault::Kek;
use otv_core::{audit, MaskMode, MaskStats, Masker, Policy, Vault};
use otv_proxy::{router, AppState};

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
        /// Masking mode for all kinds. `tokenize` sends reversible tokens
        /// outside and needs a policy/legal review.
        #[arg(long, env = "OTV_MODE", value_enum, default_value = "redact")]
        mode: Mode,
        /// Max request body in bytes.
        #[arg(long, env = "OTV_MAX_BODY", default_value_t = 4 * 1024 * 1024)]
        max_body: usize,
    },
    /// Mask stdin and print the result (counts go to stderr).
    Scan {
        #[arg(long, value_enum, default_value = "redact")]
        mode: Mode,
    },
    /// Verify an audit log's hash chain and print its head hash.
    VerifyAudit { path: PathBuf },
}

fn demo_vault() -> Arc<Vault> {
    // MVP: ephemeral keys. Production wiring goes through a KMS/HSM.
    let mut idx = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut idx);
    Arc::new(Vault::new(Kek::generate(), idx))
}

fn masker(mode: Mode) -> Masker {
    let vault = matches!(mode, Mode::Tokenize).then(demo_vault);
    Masker::new(Policy::uniform(mode.into()), vault).expect("vault present when tokenizing")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match Cli::parse().cmd {
        Cmd::Serve {
            listen,
            upstream,
            audit_log,
            mode,
            max_body,
        } => {
            if matches!(mode, Mode::Tokenize) {
                tracing::warn!("tokenize mode: reversible tokens will leave the network; ensure policy approval");
            }
            let audit = Arc::new(otv_core::AuditLog::open(&audit_log)?);
            let state = AppState {
                client: reqwest::Client::builder().build()?,
                upstream: upstream.trim_end_matches('/').to_owned(),
                masker: Arc::new(masker(mode)),
                audit: audit.clone(),
                max_body,
            };
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, %upstream, audit = %audit_log.display(), head = %audit.head(), "otv-proxy listening");
            axum::serve(listener, router(state))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
        Cmd::Scan { mode } => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let mut stats = MaskStats::new();
            print!("{}", masker(mode).mask_text(&input, &mut stats));
            eprintln!("masked: {}", serde_json::to_string(&stats)?);
        }
        Cmd::VerifyAudit { path } => match audit::verify(&path) {
            Ok(r) => println!("OK entries={} head={}", r.entries, r.head_hash),
            Err(e) => {
                eprintln!("TAMPERED: {e}");
                std::process::exit(2);
            }
        },
    }
    Ok(())
}
