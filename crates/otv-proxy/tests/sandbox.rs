//! What the PDF reader can still do. One test only: the filter stays for the
//! whole process.
#![cfg(target_os = "linux")]

#[test]
fn the_pdf_reader_can_only_compute() {
    let here = std::env::current_exe().unwrap();
    assert!(std::fs::File::open(&here).is_ok());
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let parent = rustix::process::getppid();

    otv_proxy::pdf::give_up_system_calls().unwrap();

    // still possible: memory, on this and that size
    assert_eq!(
        vec![1u8; 64 << 20].iter().filter(|b| **b == 1).count(),
        64 << 20
    );
    // files, sockets, processes and signals to others are not
    assert!(std::fs::File::open(&here).is_err());
    assert!(std::fs::write("/tmp/otv-sandbox", "x").is_err());
    assert!(std::net::TcpStream::connect(addr).is_err());
    assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
    assert!(std::process::Command::new(&here).spawn().is_err());
    if let Some(parent) = parent {
        assert!(rustix::process::test_kill_process(parent).is_err());
    }
}
