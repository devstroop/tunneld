use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tunneld_core::config::{shared_config, OriginConfig};
use tunneld_edge::spawn_edge;
use tunneld_origin::supervisor::OriginSupervisor;

#[tokio::test]
async fn tcp_echo() {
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
    // wait for registration
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = tokio::net::TcpStream::connect(edge.tcp_proxy_addr.unwrap())
        .await
        .unwrap();
    client.write_all(b"hello tcp").await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello tcp");
    token.cancel();
}

#[tokio::test]
async fn ws_echo() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::accept_async;

    // local WS echo server
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = ws_listener.accept().await {
                tokio::spawn(async move {
                    let mut ws = accept_async(stream).await.unwrap();
                    while let Some(Ok(msg)) = ws.next().await {
                        if ws.send(msg).await.is_err() {
                            break;
                        }
                    }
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
    let mut supervisor = OriginSupervisor::new(store, edge.origin_addr.to_string(), token.clone());
    supervisor.http_upstream = Some(ws_addr);
    tokio::spawn(async move {
        let _ = supervisor.run().await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let url = format!("ws://127.0.0.1:{}/", edge.http_proxy_addr.unwrap().port());
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        "hello ws".into(),
    ))
    .await
    .unwrap();
    let msg = timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match msg {
        tokio_tungstenite::tungstenite::Message::Text(t) => assert_eq!(t, "hello ws"),
        other => panic!("unexpected msg: {:?}", other),
    }
    token.cancel();
}
