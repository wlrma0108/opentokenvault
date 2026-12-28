//! Connection limits, on real sockets.

use std::time::{Duration, Instant};

use axum::routing::get;
use axum::Router;
use otv_proxy::server::{serve, Front, Limits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Server = tokio::task::JoinHandle<usize>;

async fn start(
    max_connections: usize,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    Server,
) {
    start_with(max_connections, max_connections).await
}

async fn start_with(
    max_connections: usize,
    per_address: usize,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    Server,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = Router::new()
        .route("/", get(|| async { "hi" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(900)).await;
                "done"
            }),
        )
        .route("/never", get(std::future::pending::<()>))
        .route("/big", get(|| async { vec![0u8; 64 << 20] }));
    let limits = Limits {
        header_timeout: Duration::from_millis(400),
        max_connections,
    };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let front = Front::new(l, per_address, Duration::from_millis(400));
    let shutdown = async {
        let _ = stopped.await;
    };
    let hurry = async { tokio::time::sleep(Duration::from_millis(1500)).await };
    let server = tokio::spawn(serve(front, app, limits, shutdown, hurry));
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
    let cut = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("the server ends")
        .unwrap();
    assert_eq!(cut, 0);
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn a_client_that_does_not_read_is_cut_off() {
    let (addr, _stop, _) = start(1).await;
    let mut stuck = TcpStream::connect(addr).await.unwrap();
    stuck
        .write_all(b"GET /big HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    // it holds the only connection until the write timeout
    let req = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    assert!(talk(addr, req).await.ends_with("hi"));

    // a client that does read, but slowly, keeps its connection
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /big HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 8 << 20];
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(slow.read(&mut buf).await.unwrap() > 0);
    }
}

#[tokio::test]
async fn shutdown_does_not_wait_forever() {
    let (addr, stop, server) = start(8).await;
    let mut waiting = TcpStream::connect(addr).await.unwrap();
    waiting
        .write_all(b"GET /never HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.send(()).unwrap();
    let cut = tokio::time::timeout(Duration::from_secs(4), server).await;
    assert_eq!(cut.expect("the server ends").unwrap(), 1);
}

#[tokio::test]
async fn one_address_cannot_take_every_connection() {
    let (addr, _stop, _) = start_with(8, 2).await;
    let _one = TcpStream::connect(addr).await.unwrap();
    let _two = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    assert_eq!(talk(addr, b"").await, "", "the third is closed at once");
    assert!(started.elapsed() < Duration::from_millis(300));
    // another address is served, and so is the first once it has let go
    let other = tokio::net::TcpSocket::new_v4().unwrap();
    other.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut other = other.connect(addr).await.unwrap();
    let req = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    other.write_all(req).await.unwrap();
    let mut got = String::new();
    other.read_to_string(&mut got).await.unwrap();
    assert!(got.ends_with("hi"));
    drop((_one, _two));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(talk(addr, req).await.ends_with("hi"));
}

#[tokio::test]
async fn an_endless_request_head_is_refused() {
    let (addr, _stop, _) = start(8).await;
    let head = format!("GET / HTTP/1.1\r\nhost: x\r\nx-a: {}", "a".repeat(80_000));
    assert!(talk(addr, head.as_bytes())
        .await
        .starts_with("HTTP/1.1 431"));
}
