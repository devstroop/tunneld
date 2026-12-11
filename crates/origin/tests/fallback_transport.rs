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

    let mut edge = Command::new(bin("tunneld-edge"))
        .args([
            "--listen",
            &listen,
            "--admin-listen",
            "127.0.0.1:0",
            "--dev-mode",
        ])
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn edge");

    let mut edge_stderr = edge.stderr.take();

    // Wait for the edge to start listening instead of a fixed sleep.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            break;
        }
        sleep(Duration::from_millis(100));
    }

    let origin_bin = bin("tunneld-origin");
    let mut origin = Command::new(&origin_bin)
        .args([
            "--edge",
            &format!("tcp://{}", listen),
            "--management-listen",
            "127.0.0.1:0",
            "--dev-mode",
        ])
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn origin");

    let origin_stdout = origin.stdout.take().expect("origin stdout");
    let stdout_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let mut r = origin_stdout;
        let _ = r.read_to_string(&mut s);
        s
    });

    let registered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let registered_clone = std::sync::Arc::clone(&registered);
    let origin_stderr = origin.stderr.take().expect("origin stderr");
    let stderr_handle = std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(origin_stderr);
        let mut lines = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("registered") {
                registered_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            lines.push(line);
        }
        lines.join("\n")
    });

    // Wait for the origin to connect and register (up to 15s, e.g. slow dyld on external volumes).
    let reg_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < reg_deadline {
        if registered.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        if origin.try_wait().ok().flatten().is_some() {
            break;
        }
        sleep(Duration::from_millis(50));
    }

    let exit_before_kill = origin.try_wait().ok().flatten();
    let _ = std::process::Command::new("kill")
        .args(["-INT", &origin.id().to_string()])
        .status();
    let status = origin.wait();

    let out_buf = stdout_handle.join().unwrap_or_default();
    let buf = stderr_handle.join().unwrap_or_default();

    let _ = edge.kill();
    let _ = edge.wait();

    let mut edge_stderr_buf = String::new();
    if let Some(mut s) = edge_stderr.take() {
        let _ = s.read_to_string(&mut edge_stderr_buf);
    }

    assert!(
        buf.contains("registered") || out_buf.contains("registered"),
        "origin ({:?}, before_kill={:?}, status={:?}) did not register;\norigin stdout:\n{}\norigin stderr:\n{}\nedge stderr:\n{}",
        origin_bin,
        exit_before_kill,
        status,
        out_buf,
        buf,
        edge_stderr_buf
    );
}
