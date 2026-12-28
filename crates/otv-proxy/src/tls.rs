//! TLS for the internal hop (application -> proxy).
//!
//! Requests reach the proxy *before* masking, so this hop carries the
//! original customer data. With a client CA configured, callers must also
//! prove who they are (mutual TLS), and the audit log records the caller of
//! every request.
//!
//! A certificate that does not chain to the client CA fails the handshake. A
//! caller that sends none completes it and is refused by the router with
//! `401`: the attempt is then in the audit log, and health probes, which
//! cannot present certificates, keep working.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::serve::Listener;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::server::{Conn, Front};

/// A client that has not finished the handshake by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress at once; more wait in the kernel's accept queue.
const MAX_HANDSHAKES: usize = 512;

/// Error loading TLS files.
#[derive(Debug)]
pub struct TlsError(String);

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsError {}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let err = |e: &dyn std::fmt::Display| TlsError(format!("{}: {e}", path.display()));
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| err(&e))?;
    if certs.is_empty() {
        return Err(err(&"no certificate in file"));
    }
    Ok(certs)
}

/// Where the TLS files are.
#[derive(Debug, Clone)]
pub struct TlsFiles {
    /// Certificate chain (PEM).
    pub cert: PathBuf,
    /// Its private key (PEM).
    pub key: PathBuf,
    /// For mutual TLS: the CA (PEM) that signs client certificates.
    pub client_ca: Option<PathBuf>,
}

impl TlsFiles {
    /// Read the files.
    pub fn load(&self) -> Result<Arc<ServerConfig>, TlsError> {
        server_config(&self.cert, &self.key, self.client_ca.as_deref())
    }

    /// Changes when the content of a file does; `None` if one is not there.
    fn fingerprint(&self) -> Option<[u8; 32]> {
        let mut all = Sha256::new();
        for path in [Some(&self.cert), Some(&self.key), self.client_ca.as_ref()] {
            let Some(path) = path else { continue };
            all.update(Sha256::digest(std::fs::read(path).ok()?));
        }
        Some(all.finalize().into())
    }

    /// Look at the files every `every` and use them for new connections once
    /// they have changed, so that a renewed certificate needs no restart.
    /// Files that do not fit together yet (the key is new, the certificate is
    /// not) are tried again; until then the old ones stay in use.
    pub async fn watch(self, every: Duration, use_now: watch::Sender<Arc<ServerConfig>>) {
        let mut current = self.fingerprint();
        loop {
            tokio::time::sleep(every).await;
            let found = self.fingerprint();
            if found.is_none() || found == current {
                continue;
            }
            match self.load() {
                Ok(config) => {
                    current = found;
                    use_now.send_replace(config);
                    tracing::info!(cert = %self.cert.display(), "TLS files reloaded");
                }
                Err(e) => tracing::warn!(error = %e, "TLS files changed but cannot be used"),
            }
        }
    }
}

/// Server configuration from PEM files: certificate chain, private key and,
/// for mutual TLS, the CA that signs client certificates.
pub fn server_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain = certificates(cert)?;
    let private_key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| TlsError(format!("{}: {e}", key.display())))?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError(e.to_string()))?;
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(path) => {
            let err = |e: &dyn std::fmt::Display| TlsError(format!("{}: {e}", path.display()));
            let mut roots = RootCertStore::empty();
            for ca in certificates(path)? {
                roots.add(ca).map_err(|e| err(&e))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated() // refused with 401 by the router
                .build()
                .map_err(|e| err(&e))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let config = builder
        .with_single_cert(chain, private_key)
        .map_err(|e| TlsError(format!("{}: {e}", cert.display())))?;
    Ok(Arc::new(config))
}

/// The application behind a verified client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// First DNS or URI alternative name (`loan-review.apps.svc`,
    /// `spiffe://…`), else the common name.
    pub name: String,
    /// SHA-256 of the certificate, hex.
    pub cert_sha256: String,
}

impl Caller {
    fn from_der(der: &[u8]) -> Self {
        Self {
            name: certificate_name(der).unwrap_or_default(),
            cert_sha256: hex::encode(Sha256::digest(der)),
        }
    }

    /// Audit log form.
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "cert_sha256": self.cert_sha256})
    }
}

fn certificate_name(der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let alternative = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|ext| {
            ext.value.general_names.iter().find_map(|n| match n {
                GeneralName::DNSName(s) | GeneralName::URI(s) => Some((*s).to_owned()),
                _ => None,
            })
        });
    alternative.or_else(|| {
        let cn = cert.subject().iter_common_name().next()?;
        cn.as_str().ok().map(str::to_owned)
    })
}

/// Who is on the other end of a connection; `None` without a certificate.
/// Available to handlers as `ConnectInfo<Peer>`.
#[derive(Debug, Clone)]
pub struct Peer(pub Option<Arc<Caller>>);

impl Peer {
    /// The caller at the other end of a TLS connection.
    pub fn of(stream: &TlsStream<Conn>) -> Self {
        let certs = stream.get_ref().1.peer_certificates();
        Peer(
            certs
                .and_then(|c| c.first())
                .map(|c| Arc::new(Caller::from_der(c))),
        )
    }
}

/// Accepts TCP connections and hands out those that completed a TLS
/// handshake. Handshakes run concurrently, so a client that connects and
/// stays silent does not hold up the others.
pub struct TlsListener {
    ready: mpsc::Receiver<(TlsStream<Conn>, SocketAddr)>,
    local_addr: io::Result<SocketAddr>,
}

impl TlsListener {
    /// Start accepting on `tcp`. Must be called inside a Tokio runtime;
    /// accepting stops when the listener is dropped. Every handshake uses the
    /// latest `config`.
    pub fn new(mut tcp: Front, config: watch::Receiver<Arc<ServerConfig>>) -> Self {
        let local_addr = tcp.local_addr();
        let (tx, ready) = mpsc::channel(MAX_HANDSHAKES);
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        tokio::spawn(async move {
            loop {
                let slot = slots.clone().acquire_owned().await.expect("never closed");
                let (stream, addr) = tokio::select! {
                    conn = Listener::accept(&mut tcp) => conn,
                    () = tx.closed() => return,
                };
                let tx = tx.clone();
                let acceptor = TlsAcceptor::from(config.borrow().clone());
                tokio::spawn(async move {
                    let _slot = slot;
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, addr)).await;
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(client = %addr, error = %e, "TLS handshake failed")
                        }
                        Err(_) => tracing::warn!(client = %addr, "TLS handshake timed out"),
                    }
                });
            }
        });
        Self { ready, local_addr }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<Conn>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(conn) => conn,
            // only if the accept task died; there is nothing left to hand out
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        match &self.local_addr {
            Ok(a) => Ok(*a),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}
