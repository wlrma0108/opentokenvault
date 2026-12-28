//! Accepting connections with limits.
//!
//! `axum::serve` waits forever for the head of a request and for a client
//! that does not read its answer, so a few hundred idle clients use up the
//! file descriptors and lock everybody else out.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::time::{sleep, Sleep};
use tower_service::Service;

use crate::tls::{Peer, TlsListener};

/// Largest request head (request line and headers).
const MAX_HEAD: usize = 64 * 1024;

/// A TCP listener whose connections are counted per client address and fail
/// when the client stops reading.
pub struct Front {
    tcp: TcpListener,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_address: usize,
    write_timeout: Duration,
}

impl Front {
    /// At most `max_per_address` open connections per client address; more
    /// are closed at once. A connection fails if the client takes nothing
    /// for `write_timeout` while there is something to send.
    pub fn new(tcp: TcpListener, max_per_address: usize, write_timeout: Duration) -> Self {
        Self {
            tcp,
            open: Arc::default(),
            max_per_address,
            write_timeout,
        }
    }
}

/// What counts as one client: an IPv4 address, or an IPv6 /64, which is the
/// least a single host is given.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let net = u128::from(v6) & !u128::from(u64::MAX);
            Ipv6Addr::from(net).into()
        }
        v4 => v4,
    }
}

/// One counted connection; given back on drop.
struct AddressSlot {
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
    key: IpAddr,
}

impl AddressSlot {
    /// `None` if `key` has `max` connections already.
    fn take(open: &Arc<Mutex<HashMap<IpAddr, usize>>>, key: IpAddr, max: usize) -> Option<Self> {
        let mut counts = open.lock().expect("no panic while held");
        let n = counts.entry(key).or_insert(0);
        if *n >= max.max(1) {
            return None;
        }
        *n += 1;
        Some(Self {
            open: open.clone(),
            key,
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut counts = self.open.lock().expect("no panic while held");
        if let Some(n) = counts.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

impl Listener for Front {
    type Io = Conn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Conn, SocketAddr) {
        loop {
            // axum's accept: retries on errors such as EMFILE
            let (tcp, addr) = Listener::accept(&mut self.tcp).await;
            let key = client_key(addr.ip());
            let Some(slot) = AddressSlot::take(&self.open, key, self.max_per_address) else {
                tracing::debug!(client = %addr, "too many connections from this address");
                continue;
            };
            // Streamed answers are many small writes: do not hold them back
            // until the client has confirmed the one before.
            let _ = tcp.set_nodelay(true);
            let conn = Conn {
                tcp,
                write_timeout: self.write_timeout,
                stalled: None,
                _slot: slot,
            };
            return (conn, addr);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// A connection from [`Front`].
pub struct Conn {
    tcp: TcpStream,
    write_timeout: Duration,
    /// Runs while the client is not taking what we send.
    stalled: Option<Pin<Box<Sleep>>>,
    _slot: AddressSlot,
}

impl Conn {
    /// Passes `written` on, unless nothing could be written for too long.
    fn watch(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.stalled = None;
            return written;
        }
        let after = self.write_timeout;
        let timer = self.stalled.get_or_insert_with(|| Box::pin(sleep(after)));
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.tcp).poll_write(cx, buf);
        self.watch(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs);
        self.watch(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// A listener that can tell who is on the other end of a connection.
pub trait PeerListener: Listener {
    /// The caller behind `io`.
    fn peer(io: &Self::Io) -> Peer;
}

impl PeerListener for Front {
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
/// already here, but only until `hurry` resolves too. It is first polled
/// after `shutdown`. Returns the number of connections that were cut off.
pub async fn serve<L: PeerListener>(
    mut listener: L,
    app: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
    hurry: impl Future<Output = ()>,
) -> usize {
    let all = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    let slots = Arc::new(Semaphore::new(all as usize));
    let (stop, stopped) = watch::channel(());
    let mut tasks = tokio::task::JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let next = async {
            let slot = slots.clone().acquire_owned().await.expect("never closed");
            (slot, listener.accept().await.0)
        };
        let (slot, io) = tokio::select! {
            conn = next => conn,
            // forget connections that have ended
            Some(_) = tasks.join_next() => continue,
            () = &mut shutdown => break,
        };
        let (app, mut stopped) = (app.clone(), stopped.clone());
        let peer = L::peer(&io);
        tasks.spawn(async move {
            let _slot = slot;
            let handler = service_fn(move |req: hyper::Request<Incoming>| {
                let mut req = req.map(Body::new);
                req.extensions_mut().insert(ConnectInfo(peer.clone()));
                app.clone().call(req)
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .max_buf_size(MAX_HEAD)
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
    let done = async { while tasks.join_next().await.is_some() {} };
    tokio::select! {
        () = done => return 0,
        () = hurry => {}
    }
    // Requests that are dropped here still record that they were cut off.
    let cut = tasks.len();
    tasks.shutdown().await;
    cut
}
