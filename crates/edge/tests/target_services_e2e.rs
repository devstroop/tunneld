use arc_swap::ArcSwap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tunneld_core::tls::dev_client_config;
use tunneld_edge::registry::EdgeState;
use tunneld_edge::server::{run_edge, EdgeConfig};
use tunneld_origin::ingress::{IngressRule, IngressTable};
use tunneld_origin::{run_origin, SharedIngress};

fn make_rule(service_url: &str) -> IngressRule {
    IngressRule {
        hostname: "*".into(),
        path: "*".into(),
        service_url: service_url.into(),
        methods: Vec::new(),
        weight: 1,
        health_check_path: None,
        healthy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        rate_limit: None,
        rate_limiting: None,
        rate_limiter: None,
        ratelimit: None,
        headers: None,
        header_rewrite: None,
        headers_rewrite: None,
        header_manipulation: None,
        cors: None,
        cors_policy: None,
        cors_config: None,
        jwt: None,
        jwt_verification: None,
        jwt_auth: None,
        jwt_config: None,
        middleware: Vec::new(),
        middlewares: Vec::new(),
        middleware_chain: Vec::new(),
        middleware_pipeline: Vec::new(),
        chain: Vec::new(),
        ca_pool: None,
        origin_server_name: None,
        no_tls_verify: false,
    }
}

async fn run_e2e(service_url: &str) -> String {
    let quic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    drop(quic_listener);
    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    drop(eyeball_listener);

    let tunnel_id = [9u8; 16];
    let state = Arc::new(EdgeState::new());
    state.claim_hostname("dev", "example.com", tunnel_id);

    let edge_cfg = EdgeConfig {
        quic_listen: quic_addr,
        eyeball_listen: eyeball_addr,
        access_token: None,
        access_token_hash: None,
    };
    tokio::spawn(run_edge(edge_cfg, state.clone()));

    let ingress_table = IngressTable {
        rules: vec![make_rule(service_url)],
        ..Default::default()
    };
    let shared: SharedIngress = Arc::new(ArcSwap::from_pointee(ingress_table));
    tokio::spawn(run_origin(quic_addr, tunnel_id, shared, "dev".into()));

    let connector = tokio_rustls::TlsConnector::from(dev_client_config());
    let req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    let mut last = String::new();
    for _ in 0..100 {
        if let Ok(tcp) = tokio::net::TcpStream::connect(eyeball_addr).await {
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            if let Ok(mut tls) = connector.connect(server_name, tcp).await {
                let _ = tls.write_all(req.as_bytes()).await;
                let _ = tls.flush().await;
                let mut buf = Vec::new();
                if tls.read_to_end(&mut buf).await.is_ok() {
                    last = String::from_utf8_lossy(&buf).to_string();
                }
            }
        }
        if last.contains("Hello World") || last.contains("200") || last.contains("404") {
            // require body for hello
            if service_url == "hello_world" && !last.contains("Hello World") {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            if service_url.starts_with("http_status:") && !last.contains("404") {
                // maybe status code in first line
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    last
}

#[tokio::test]
async fn hello_world_target() {
    let resp = run_e2e("hello_world").await;
    println!("HELLO RESP:\n{}", resp);
    assert!(resp.contains("200"));
    assert!(resp.contains("Hello World"));
}

#[tokio::test]
async fn http_status_404_target() {
    let resp = run_e2e("http_status:404").await;
    println!("STATUS RESP:\n{}", resp);
    assert!(resp.contains("404"));
}

#[tokio::test]
async fn unix_socket_target() {
    let _ = std::fs::create_dir_all("/tmp/opencode");
    let sock_path = format!("/tmp/opencode/test-{}.sock", std::process::id());
    let _ = std::fs::remove_file(&sock_path);
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let resp = "HTTP/1.1 200 OK
Content-Length: 15
Connection: close

hello from unix";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                });
            }
        }
    });

    let service_url = format!("unix://{}", sock_path);
    let resp = run_e2e(&service_url).await;
    println!("UNIX RESP:\n{}", resp);
    assert!(resp.contains("200"));
    assert!(resp.contains("hello from unix"));
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test]
async fn ws_upgrade_target() {
    // upstream raw TCP server that upgrades and echoes
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = upstream_listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    // read request headers
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1];
                    loop {
                        if s.read(&mut tmp).await.unwrap_or(0) == 0 {
                            return;
                        }
                        buf.push(tmp[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                    // echo loop
                    let mut b = [0u8; 1024];
                    loop {
                        let n = match s.read(&mut b).await {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        if s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                });
            }
        }
    });

    let service_url = format!("ws://{}", upstream_addr);
    // custom request with upgrade headers
    let quic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    drop(quic_listener);
    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    drop(eyeball_listener);

    let tunnel_id = [11u8; 16];
    let state = Arc::new(EdgeState::new());
    state.claim_hostname("dev", "example.com", tunnel_id);
    let edge_cfg = EdgeConfig {
        quic_listen: quic_addr,
        eyeball_listen: eyeball_addr,
        access_token: None,
        access_token_hash: None,
    };
    tokio::spawn(run_edge(edge_cfg, state.clone()));
    let ingress_table = IngressTable {
        rules: vec![make_rule(&service_url)],
        ..Default::default()
    };
    let shared: SharedIngress = Arc::new(ArcSwap::from_pointee(ingress_table));
    tokio::spawn(run_origin(quic_addr, tunnel_id, shared, "dev".into()));

    let connector = tokio_rustls::TlsConnector::from(dev_client_config());
    // wait for registration
    tokio::time::sleep(Duration::from_millis(500)).await;
    let tcp = tokio::net::TcpStream::connect(eyeball_addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    let req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    // read response headers
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    loop {
        if tls.read(&mut tmp).await.unwrap_or(0) == 0 {
            break;
        }
        buf.push(tmp[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let resp = String::from_utf8_lossy(&buf);
    println!("WS RESP HEADERS:\n{}", resp);
    assert!(resp.contains("101"));
    // echo test
    tls.write_all(b"hello ws").await.unwrap();
    tls.flush().await.unwrap();
    let mut echo = [0u8; 1024];
    let n = tls.read(&mut echo).await.unwrap_or(0);
    if n == 0 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let n = tls.read(&mut echo).await.unwrap_or(0);
        assert!(n > 0);
        assert_eq!(&echo[..n], b"hello ws");
    } else {
        assert_eq!(&echo[..n], b"hello ws");
    }
}
