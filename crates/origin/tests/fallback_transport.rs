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
        .args(["--listen", &listen, "--dev-mode"])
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

    let mut origin = Command::new(bin("tunneld-origin"))
        .args(["--relay", &format!("tcp://{}", listen), "--dev-mode"])
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn origin");

    let mut origin_stderr = origin.stderr.take();

    // Give the origin time to connect and register.
    sleep(Duration::from_secs(2));

    let _ = std::process::Command::new("kill")
        .args(["-INT", &origin.id().to_string()])
        .status();
    let _ = origin.wait();

    let mut buf = String::new();
    if let Some(mut s) = origin_stderr.take() {
        let _ = s.read_to_string(&mut buf);
    }

    let _ = relay.kill();
    let _ = relay.wait();

    let mut relay_stderr_buf = String::new();
    if let Some(mut s) = relay_stderr.take() {
        let _ = s.read_to_string(&mut relay_stderr_buf);
    }

    assert!(
        buf.contains("registered"),
        "origin did not register; origin stderr:\n{}\nrelay stderr:\n{}",
        buf,
        relay_stderr_buf
    );
}
