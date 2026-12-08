use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn bin(name: &str) -> std::path::PathBuf {
    if let Ok(p) = std::env::var(format!("CARGO_BIN_EXE_{}", name)) {
        return std::path::PathBuf::from(p);
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(name)
}

#[test]
fn origin_connects_via_tcp_fallback() {
    let port = 19000 + (std::process::id() % 1000);
    let listen = format!("127.0.0.1:{}", port);
    let addr: SocketAddr = listen.parse().unwrap();

    let mut relay = Command::new(bin("tunneld-relay"))
        .args(["--listen", &listen])
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relay");

    let mut relay_stderr = relay.stderr.take();

    // Wait for the relay to start listening instead of a fixed sleep.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            break;
        }
        sleep(Duration::from_millis(100));
    }

    let origin_status = Command::new(bin("tunneld-origin"))
        .args(["--relay", &format!("tcp://{}", listen)])
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("run origin");

    let _ = relay.kill();
    let _ = relay.wait();

    let mut stderr_buf = String::new();
    if let Some(mut s) = relay_stderr.take() {
        let _ = s.read_to_string(&mut stderr_buf);
    }

    assert!(
        origin_status.success(),
        "origin did not exit successfully; relay stderr:\n{}",
        stderr_buf
    );
}