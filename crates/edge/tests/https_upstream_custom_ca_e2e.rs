use arc_swap::ArcSwap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tunneld_edge::registry::EdgeState;
use tunneld_edge::server::{run_edge, EdgeConfig};
use tunneld_origin::ingress::{IngressRule, IngressTable};
use tunneld_origin::{run_origin, SharedIngress};

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("spawn command");
    assert!(status.success(), "command failed: {:?}", cmd);
}

#[tokio::test]
async fn https_upstream_custom_ca_e2e() {
    tunneld_core::tls::install_crypto();
    // Generate a CA and a server cert signed by it.
    let dir = std::env::temp_dir().join(format!("tunneld-ca-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("server.key");
    let srv_csr = dir.join("server.csr");
    let srv_crt = dir.join("server.crt");
    let ext = dir.join("san.cnf");
    std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();

    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&ca_key)
        .arg("2048"));
    run(Command::new("openssl")
        .args(["req", "-x509", "-new", "-nodes", "-key"])
        .arg(&ca_key)
        .args(["-sha256", "-days", "2", "-out"])
        .arg(&ca_crt)
        .args(["-subj", "/CN=Test CA"]));
    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&srv_key)
        .arg("2048"));
    run(Command::new("openssl")
        .args(["req", "-new", "-key"])
        .arg(&srv_key)
        .args(["-out"])
        .arg(&srv_csr)
        .args(["-subj", "/CN=localhost"]));
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&srv_csr)
        .args(["-CA"])
        .arg(&ca_crt)
        .args(["-CAkey"])
        .arg(&ca_key)
        .args(["-CAcreateserial", "-out"])
        .arg(&srv_crt)
        .args(["-days", "2", "-sha256", "-extfile"])
        .arg(&ext));

    // Build rustls server config from generated PEMs.
    let cert_pem = std::fs::read(&srv_crt).unwrap();
    let key_pem = std::fs::read(&srv_key).unwrap();
    let mut cert_reader = std::io::BufReader::new(cert_pem.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut key_reader = std::io::BufReader::new(key_pem.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .unwrap()
        .unwrap();
    let server_cfg = std::sync::Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );

    // local HTTPS service
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        loop {
            let (tcp, _) = match local_listener.accept().await {
                Ok(x) => x,
                Err(_) => continue,
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(t) => t,
                    Err(_) => return,
                };
                use hyper::service::service_fn;
                use hyper::{Request, Response};
                use hyper_util::rt::TokioIo;
                use hyper_util::server::conn::auto::Builder as AutoBuilder;
                let io = TokioIo::new(tls);
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, hyper::Error>(Response::new(http_body_util::Full::new(
                        bytes::Bytes::from("hello from custom ca tls"),
                    )))
                });
                let _ = AutoBuilder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // edge
    let quic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    drop(quic_listener);
    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    drop(eyeball_listener);

    let tunnel_id = [3u8; 16];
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
        rules: vec![IngressRule {
            hostname: "*".into(),
            path: "*".into(),
            service_url: format!("https://{}", local_addr),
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
            ca_pool: Some(ca_crt.to_string_lossy().to_string()),
            origin_server_name: Some("localhost".into()),
            no_tls_verify: false,
        }],
        ..Default::default()
    };
    let shared: SharedIngress = Arc::new(ArcSwap::from_pointee(ingress_table));
    tokio::spawn(run_origin(quic_addr, tunnel_id, shared, "dev".into()));

    let connector = tokio_rustls::TlsConnector::from(tunneld_core::tls::dev_client_config());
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
                    if last.contains("200") && last.contains("hello from custom ca tls") {
                        println!("RESPONSE:\n{}", last);
                        assert!(last.contains("200"));
                        assert!(last.contains("hello from custom ca tls"));
                        return;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("LAST RESPONSE:\n{}", last);
    assert!(last.contains("200"));
    assert!(last.contains("hello from custom ca tls"));
}
