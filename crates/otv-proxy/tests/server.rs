//! Connection limits, on real sockets.

use std::time::{Duration, Instant};

use axum::routing::get;
use axum::Router;
use otv_proxy::server::{serve, Limits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start(
    max_connections: usize,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = Router::new().route("/", get(|| async { "hi" })).route(
        "/slow",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(900)).await;
            "done"
        }),
    );
    let limits = Limits {
        header_timeout: Duration::from_millis(400),
        max_connections,
    };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve(l, app, limits, async {
        let _ = stopped.await;
    }));
    (addr, stop, server)
}

async fn talk(addr: std::net::SocketAddr, bytes: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
    let mut out = Vec::new();
    let read = s.read_to_end(&mut out);
    let _ = tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("closed by the server");
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn silent_and_unfinished_connections_are_closed() {
    let (addr, _stop, _) = start(8).await;
    // unfinished head, nothing at all, and idle after an answer
    for (sent, expect) in [
        ("GET / HTTP/1.1\r\nhost: x\r\nx-a: ", ""),
        ("", ""),
        ("GET / HTTP/1.1\r\nhost: x\r\n\r\n", "hi"),
    ] {
        let started = Instant::now();
        let got = talk(addr, sent.as_bytes()).await;
        assert!(got.ends_with(expect), "{sent:?}: {got}");
        assert!(started.elapsed() < Duration::from_secs(2), "{sent:?}");
    }
}

#[tokio::test]
async fn silent_connections_only_delay_others() {
    let (addr, _stop, _) = start(8).await;
    let mut silent = Vec::new();
    for _ in 0..20 {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    let req = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    assert!(talk(addr, req).await.ends_with("hi"));
}

#[tokio::test]
async fn an_answer_may_take_longer_than_the_header_timeout() {
    let (addr, _stop, _) = start(8).await;
    let req = b"GET /slow HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    assert!(talk(addr, req).await.ends_with("done"));
}

#[tokio::test]
async fn shutdown_finishes_requests_in_flight() {
    let (addr, stop, server) = start(8).await;
    let req = b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n";
    let answer = tokio::spawn(async move { talk(addr, req).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.send(()).unwrap();
    assert!(answer.await.unwrap().ends_with("done"));
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("the server ends")
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err());
}
