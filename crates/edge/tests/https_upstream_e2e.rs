use arc_swap::ArcSwap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tunneld_core::tls::dev_server_config;
use tunneld_edge::registry::EdgeState;
use tunneld_edge::server::{run_edge, EdgeConfig};
use tunneld_origin::ingress::{IngressRule, IngressTable};
use tunneld_origin::{run_origin, SharedIngress};

#[tokio::test]
async fn https_upstream_end_to_end() {
    // local HTTPS service (self-signed dev cert)
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let tls_cfg = dev_server_config();
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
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
                        bytes::Bytes::from("hello from tls origin"),
                    )))
                });
                let _ = AutoBuilder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // edge ports
    let quic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    drop(quic_listener);
    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    drop(eyeball_listener);

    let tunnel_id = [2u8; 16];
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
            ca_pool: None,
            origin_server_name: None,
            no_tls_verify: true,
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
                    if last.contains("200") && last.contains("hello from tls origin") {
                        println!("RESPONSE:\n{}", last);
                        assert!(last.contains("200"));
                        assert!(last.contains("hello from tls origin"));
                        return;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("LAST RESPONSE:\n{}", last);
    assert!(last.contains("200"));
    assert!(last.contains("hello from tls origin"));
}
