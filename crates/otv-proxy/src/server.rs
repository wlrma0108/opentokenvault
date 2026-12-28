//! Accepting connections with limits.
//!
//! `axum::serve` waits forever for the head of a request, so a few hundred
//! clients that connect and stay silent use up the file descriptors and lock
//! everybody else out.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::{watch, Semaphore};
use tower_service::Service;

use crate::tls::{Peer, TlsListener};

/// A listener that can tell who is on the other end of a connection.
pub trait PeerListener: Listener {
    /// The caller behind `io`.
    fn peer(io: &Self::Io) -> Peer;
}

impl PeerListener for tokio::net::TcpListener {
    fn peer(_: &Self::Io) -> Peer {
        Peer(None)
    }
}

impl PeerListener for TlsListener {
    fn peer(io: &Self::Io) -> Peer {
        Peer::of(io)
    }
}

/// Limits on connections.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Time a client has to send the head of a request, from the moment the
    /// connection is open or the previous answer is finished. A connection
    /// that is idle for this long is closed.
    pub header_timeout: Duration,
    /// Open connections; more wait in the kernel's accept queue.
    pub max_connections: usize,
}

/// Serve `app` until `shutdown` resolves, then finish the requests that are
/// already here.
pub async fn serve<L: PeerListener>(
    mut listener: L,
    app: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let all = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    let slots = Arc::new(Semaphore::new(all as usize));
    let (stop, stopped) = watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let next = async {
            let slot = slots.clone().acquire_owned().await.expect("never closed");
            (slot, listener.accept().await.0)
        };
        let (slot, io) = tokio::select! {
            conn = next => conn,
            () = &mut shutdown => break,
        };
        let (app, mut stopped) = (app.clone(), stopped.clone());
        let peer = L::peer(&io);
        tokio::spawn(async move {
            let _slot = slot;
            let handler = service_fn(move |req: hyper::Request<Incoming>| {
                let mut req = req.map(Body::new);
                req.extensions_mut().insert(ConnectInfo(peer.clone()));
                app.clone().call(req)
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .serve_connection(TokioIo::new(io), handler);
            let mut conn = std::pin::pin!(conn);
            // errors are the client's: it hung up, or was too slow
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stopped.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    drop(listener);
    let _ = stop.send(());
    let _ = slots.acquire_many(all).await;
}
