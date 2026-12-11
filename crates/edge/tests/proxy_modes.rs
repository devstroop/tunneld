use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tunneld_core::config::{shared_config, OriginConfig};
use tunneld_edge::spawn_edge;
use tunneld_origin::supervisor::OriginSupervisor;

#[tokio::test]
async fn socks_connect() {
    // local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        }
    });

    let edge = spawn_edge(false, false, true, None).await.unwrap();
    let cfg = OriginConfig {
        edge_url: edge.origin_addr.to_string(),
        account_tag: "dev".into(),
        tunnel_secret: String::from_utf8(vec![1, 2, 3]).unwrap(),
        ha_connections: 1,
        dev_mode: true,
        ..Default::default()
    };
    let store = shared_config(cfg);
    let token = CancellationToken::new();
    let supervisor = OriginSupervisor::new(store, edge.origin_addr.to_string(), token.clone());
    tokio::spawn(async move {
        let _ = supervisor.run().await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = tokio::net::TcpStream::connect(edge.socks_proxy_addr.unwrap())
        .await
        .unwrap();
    // greeting
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    // connect request
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(
        &echo_addr
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00);
    // data
    client.write_all(b"hello socks").await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello socks");
    token.cancel();
}

#[tokio::test]
async fn http_connect() {
    // local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        }
    });

    let edge = spawn_edge(false, true, false, None).await.unwrap();
    let cfg = OriginConfig {
        edge_url: edge.origin_addr.to_string(),
        account_tag: "dev".into(),
        tunnel_secret: String::from_utf8(vec![1, 2, 3]).unwrap(),
        ha_connections: 1,
        dev_mode: true,
        ..Default::default()
    };
    let store = shared_config(cfg);
    let token = CancellationToken::new();
    let supervisor = OriginSupervisor::new(store, edge.origin_addr.to_string(), token.clone());
    tokio::spawn(async move {
        let _ = supervisor.run().await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = tokio::net::TcpStream::connect(edge.http_proxy_addr.unwrap())
        .await
        .unwrap();
    let connect_req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
        echo_addr.ip(),
        echo_addr.port(),
        echo_addr.ip(),
        echo_addr.port()
    );
    client.write_all(connect_req.as_bytes()).await.unwrap();
    // read response headers until blank line
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    loop {
        client.read_exact(&mut tmp).await.unwrap();
        buf.push(tmp[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.contains("200"));
    client.write_all(b"hello http connect").await.unwrap();
    let mut rbuf = [0u8; 1024];
    let n = timeout(Duration::from_secs(5), client.read(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], b"hello http connect");
    token.cancel();
}

#[tokio::test]
async fn bastion_echo() {
    // local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        }
    });

    let edge = spawn_edge(
        true,
        false,
        false,
        Some(("127.0.0.1".into(), echo_addr.port())),
    )
    .await
    .unwrap();
    let cfg = OriginConfig {
        edge_url: edge.origin_addr.to_string(),
        account_tag: "dev".into(),
        tunnel_secret: String::from_utf8(vec![1, 2, 3]).unwrap(),
        ha_connections: 1,
        dev_mode: true,
        ..Default::default()
    };
    let store = shared_config(cfg);
    let token = CancellationToken::new();
    let supervisor = OriginSupervisor::new(store, edge.origin_addr.to_string(), token.clone());
    tokio::spawn(async move {
        let _ = supervisor.run().await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = tokio::net::TcpStream::connect(edge.tcp_proxy_addr.unwrap())
        .await
        .unwrap();
    client.write_all(b"hello bastion").await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello bastion");
    token.cancel();
}
