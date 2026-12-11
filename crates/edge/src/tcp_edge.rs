//! TCP/WebSocket edge helpers (spawn_edge) preserving the v1 API.

use quinn::crypto::rustls::QuicServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing;
#[cfg(feature = "dev-tls")]
use tunneld_core::tls::dev_server_config;
use tunneld_proto::{
    decode, encode, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
    TcpAck, TcpOpen,
};

pub type EdgeState = crate::registry::EdgeState;

pub struct EdgeHandle {
    pub origin_addr: SocketAddr,
    pub tcp_proxy_addr: Option<SocketAddr>,
    pub http_proxy_addr: Option<SocketAddr>,
    pub socks_proxy_addr: Option<SocketAddr>,
    pub shutdown: tokio_util::sync::CancellationToken,
    pub state: Arc<EdgeState>,
}

#[cfg(feature = "dev-tls")]
pub async fn spawn_edge_with_config(
    tcp_proxy: bool,
    http_proxy: bool,
    socks_proxy: bool,
    tcp_target: Option<(String, u16)>,
    config: &tunneld_core::config::EdgeConfig,
) -> anyhow::Result<EdgeHandle> {
    // QUIC origin listener
    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())
        .map_err(|e| anyhow::anyhow!(e))?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
    let origin_addr = endpoint.local_addr()?;

    let mut state = EdgeState::from_config(config);
    state.tcp_target = tcp_target;
    state.expected_account_tag = Some("dev".into());
    state.expected_tunnel_secret = Some(vec![1, 2, 3]);
    let state = Arc::new(state);

    let shutdown = tokio_util::sync::CancellationToken::new();

    // accept origins
    let state2 = state.clone();
    let shutdown2 = shutdown.clone();
    let endpoint2 = endpoint.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown2.cancelled() => break,
                inc = endpoint2.accept() => {
                    match inc {
                        Some(incoming) => {
                            let conn = match incoming.await {
                                Ok(c) => c,
                                Err(_) => continue,
                            };
                            let st = state2.clone();
                            tokio::spawn(async move { let _ = handle_origin_conn(conn, st).await; });
                        }
                        None => break,
                    }
                }
            }
        }
    });

    // TCP proxy listener
    let mut tcp_proxy_addr = None;
    if tcp_proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        tcp_proxy_addr = Some(listener.local_addr()?);
        let st = state.clone();
        let sh = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.cancelled() => break,
                    acc = listener.accept() => {
                        match acc {
                            Ok((stream, _)) => {
                                let st = st.clone();
                                tokio::spawn(async move { let _ = handle_tcp_proxy(stream, st).await; });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }

    // HTTP/WS proxy listener
    let mut http_proxy_addr = None;
    if http_proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        http_proxy_addr = Some(listener.local_addr()?);
        let st = state.clone();
        let sh = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.cancelled() => break,
                    acc = listener.accept() => {
                        match acc {
                            Ok((stream, _)) => {
                                let st = st.clone();
                                tokio::spawn(async move { let _ = handle_http_proxy(stream, st).await; });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }

    // SOCKS5 proxy listener
    let mut socks_proxy_addr = None;
    if socks_proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        socks_proxy_addr = Some(listener.local_addr()?);
        let st = state.clone();
        let sh = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.cancelled() => break,
                    acc = listener.accept() => {
                        match acc {
                            Ok((stream, _)) => {
                                let st = st.clone();
                                tokio::spawn(async move { let _ = handle_socks_proxy(stream, st).await; });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }

    Ok(EdgeHandle {
        origin_addr,
        tcp_proxy_addr,
        http_proxy_addr,
        socks_proxy_addr,
        shutdown,
        state,
    })
}

#[cfg(feature = "dev-tls")]
pub async fn spawn_edge(
    tcp_proxy: bool,
    http_proxy: bool,
    socks_proxy: bool,
    tcp_target: Option<(String, u16)>,
) -> anyhow::Result<EdgeHandle> {
    let config = tunneld_core::config::EdgeConfig::default();
    spawn_edge_with_config(tcp_proxy, http_proxy, socks_proxy, tcp_target, &config).await
}

#[cfg(not(feature = "dev-tls"))]
pub async fn spawn_edge(
    tcp_proxy: bool,
    http_proxy: bool,
    socks_proxy: bool,
    tcp_target: Option<(String, u16)>,
) -> anyhow::Result<EdgeHandle> {
    let _ = (tcp_proxy, http_proxy, socks_proxy, tcp_target);
    Err(anyhow::anyhow!(
        "dev-tls feature is required for spawn_edge without configured certificates"
    ))
}

#[cfg(not(feature = "dev-tls"))]
pub async fn spawn_edge_with_config(
    tcp_proxy: bool,
    http_proxy: bool,
    socks_proxy: bool,
    tcp_target: Option<(String, u16)>,
    _config: &tunneld_core::config::EdgeConfig,
) -> anyhow::Result<EdgeHandle> {
    let _ = (tcp_proxy, http_proxy, socks_proxy, tcp_target);
    Err(anyhow::anyhow!(
        "dev-tls feature is required for spawn_edge without configured certificates"
    ))
}

#[allow(clippy::never_loop)]
async fn handle_origin_conn(conn: quinn::Connection, state: Arc<EdgeState>) -> anyhow::Result<()> {
    loop {
        match conn.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let env = match read_frame(&mut recv).await {
                    Ok(e) => e,
                    Err(_) => break,
                };
                if env.kind != MessageKind::RegisterConnection {
                    break;
                }
                use tunneld_proto::RegisterConnection;
                let reg: RegisterConnection = match decode(&env.payload) {
                    Ok(r) => r,
                    Err(_) => break,
                };
                if env.version < tunneld_proto::PROTOCOL_VERSION {
                    tracing::warn!(
                        version = env.version,
                        "origin protocol version below edge minimum"
                    );
                    break;
                }
                if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
                    tracing::warn!(
                        min = reg.min_protocol_version,
                        "origin requires newer protocol than edge supports"
                    );
                    break;
                }
                if tunneld_proto::validation::Validate::validate(&reg).is_err() {
                    tracing::warn!("origin registration rejected: invalid registration");
                    break;
                }
                if let Some(expected) = &state.expected_account_tag {
                    if reg.auth.account_tag != *expected {
                        break;
                    }
                }
                if let Some(expected) = &state.expected_tunnel_secret {
                    if reg.auth.tunnel_secret != *expected {
                        break;
                    }
                }
                let negotiated_caps = tunneld_proto::negotiate_capabilities(
                    reg.capabilities,
                    tunneld_proto::EDGE_CAPABILITIES,
                );
                let transport = crate::registry::transport_from_conn(conn.clone());
                state.conns.insert(reg.tunnel_id, conn.clone());
                state
                    .conn_capabilities
                    .insert(reg.tunnel_id, negotiated_caps);
                // Unified origin connection registry (ActiveConn).
                state.registry.register(
                    crate::registry::ActiveConn::new_with_tenant(
                        reg.tunnel_id,
                        reg.conn_index,
                        reg.auth.account_tag.clone(),
                    )
                    .with_connection(conn.clone())
                    .with_capabilities(negotiated_caps),
                );
                // Share the unified transport map so eyeball/router see this origin.
                state.connections.insert(reg.tunnel_id, transport.clone());
                if !state.register_connection_tenant(reg.tunnel_id, reg.auth.account_tag.clone()) {
                    state.registry.remove(reg.tunnel_id);
                    state
                        .connections
                        .remove_if(&reg.tunnel_id, |_, t| std::sync::Arc::ptr_eq(t, &transport));
                    let sid = conn.stable_id();
                    let removed_conn = state
                        .conns
                        .remove_if(&reg.tunnel_id, |_, c| c.stable_id() == sid);
                    // Only drop capabilities if this connection actually owned
                    // the conns entry, so a newer connection's caps survive.
                    if removed_conn.is_some() {
                        state.conn_capabilities.remove(&reg.tunnel_id);
                    }
                    tracing::warn!(tenant = %reg.auth.account_tag, "origin registration rejected: tenant connection limit");
                    return Ok(());
                }
                let tunnel_id = reg.tunnel_id;
                let sid = conn.stable_id();
                use tunneld_proto::RegisterConnectionResponse;
                let resp = RegisterConnectionResponse {
                    conn_uuid: [0u8; 16],
                    location: "local".into(),
                    remotely_managed: false,
                    sync_config: true,
                    capabilities: negotiated_caps,
                    min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
                };
                let resp_env = Envelope::new(
                    MessageKind::RegisterConnectionResponse,
                    encode(&resp).map_err(|e| anyhow::anyhow!(e))?,
                );
                let _ = write_frame(&mut send, &resp_env).await;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                    let _ = (send, recv);
                });
                conn.closed().await;
                let removed_conn = state
                    .conns
                    .remove_if(&tunnel_id, |_, c| c.stable_id() == sid);
                state
                    .connections
                    .remove_if(&tunnel_id, |_, t| std::sync::Arc::ptr_eq(t, &transport));
                state.registry.remove(tunnel_id);
                // Only drop capabilities if this connection owned the conns
                // entry, so a newer connection's caps survive.
                if removed_conn.is_some() {
                    state.conn_capabilities.remove(&tunnel_id);
                }
                state.unregister_connection_tenant(tunnel_id);
                return Ok(());
            }
            Err(_) => break,
        }
    }
    Ok(())
}

async fn open_origin_tunnel(
    state: &Arc<EdgeState>,
) -> Option<(quinn::Connection, quinn::SendStream, quinn::RecvStream)> {
    let keys: Vec<[u8; 16]> = state.conns.iter().map(|e| *e.key()).collect();
    for key in keys {
        let conn = match state.conns.get(&key) {
            Some(e) => e.value().clone(),
            None => continue,
        };
        if conn.close_reason().is_some() {
            continue;
        }
        match conn.open_bi().await {
            Ok((send, recv)) => {
                return Some((conn, send, recv));
            }
            Err(_) => {
                let sid = conn.stable_id();
                state.conns.remove_if(&key, |_, c| c.stable_id() == sid);
            }
        }
    }
    None
}

async fn handle_tcp_proxy(
    mut client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let _bp_guard =
        tunneld_core::backpressure::BackpressureGuard::new(state.stream_limiter.clone());
    if !_bp_guard.acquired() {
        tracing::warn!("tcp proxy rejected: stream limit exceeded");
        // Explicitly close the client connection so the rejection is observable
        // (rather than relying on a silent drop when the handler returns).
        let _ = client.shutdown().await;
        return Ok(());
    }
    let target = state.tcp_target.clone().unwrap_or(("127.0.0.1".into(), 80));
    bridge_origin(client, state, target.0, target.1).await
}

async fn bridge_origin(
    mut client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
    host: String,
    port: u16,
) -> anyhow::Result<()> {
    let (_conn, mut send, mut recv) = match open_origin_tunnel(&state).await {
        Some(x) => x,
        None => return Ok(()),
    };
    let open = TcpOpen {
        target_host: host,
        target_port: port,
    };
    if write_frame(
        &mut send,
        &Envelope::new(
            MessageKind::TcpOpen,
            encode(&open).map_err(|e| anyhow::anyhow!(e))?,
        ),
    )
    .await
    .is_err()
    {
        return Ok(());
    }
    let ack_env = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    if ack_env.kind != MessageKind::TcpAck {
        return Ok(());
    }
    let ack: TcpAck = match decode(&ack_env.payload) {
        Ok(a) => a,
        Err(_) => return Ok(()),
    };
    if !ack.ok {
        return Ok(());
    }
    let (mut cr, mut cw) = client.split();
    let c1 = tokio::io::copy(&mut recv, &mut cw);
    let c2 = tokio::io::copy(&mut cr, &mut send);
    let _ = tokio::join!(c1, c2);
    let _ = send.finish();
    Ok(())
}

async fn handle_socks_proxy(
    mut client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let _bp_guard =
        tunneld_core::backpressure::BackpressureGuard::new(state.stream_limiter.clone());
    if !_bp_guard.acquired() {
        tracing::warn!("socks proxy rejected: stream limit exceeded");
        // Best-effort SOCKS5 general-failure reply.
        let _ = client
            .write_all(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            .await;
        return Ok(());
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // greeting
    let mut buf = [0u8; 2];
    if client.read_exact(&mut buf).await.is_err() {
        return Ok(());
    }
    if buf[0] != 0x05 {
        return Ok(());
    }
    let nmethods = buf[1] as usize;
    if nmethods == 0 || nmethods > 255 {
        let _ = client.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return Ok(());
    }
    // select no-auth only if offered
    if methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0x00]).await;
    } else {
        let _ = client.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }

    // request
    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() {
        return Ok(());
    }
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    let atyp = req[3];
    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            if client.read_exact(&mut ip).await.is_err() {
                return Ok(());
            }
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if client.read_exact(&mut ip).await.is_err() {
                return Ok(());
            }
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return Ok(());
            }
            if len[0] == 0 {
                let _ = client
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            let mut domain = vec![0u8; len[0] as usize];
            if client.read_exact(&mut domain).await.is_err() {
                return Ok(());
            }
            String::from_utf8_lossy(&domain).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    let mut portbuf = [0u8; 2];
    if client.read_exact(&mut portbuf).await.is_err() {
        return Ok(());
    }
    let port = u16::from_be_bytes(portbuf);

    // open origin tunnel
    let chosen = open_origin_tunnel(&state).await;
    let (_conn, mut send, mut recv) = match chosen {
        Some(x) => x,
        None => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    let open = TcpOpen {
        target_host: host.clone(),
        target_port: port,
    };
    if write_frame(
        &mut send,
        &Envelope::new(
            MessageKind::TcpOpen,
            encode(&open).map_err(|e| anyhow::anyhow!(e))?,
        ),
    )
    .await
    .is_err()
    {
        let _ = client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    let ack_env = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    if ack_env.kind != MessageKind::TcpAck {
        let _ = client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    let ack: TcpAck = match decode(&ack_env.payload) {
        Ok(a) => a,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    if !ack.ok {
        let _ = client
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    // success reply
    let _ = client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;

    let (mut cr, mut cw) = client.split();
    let c1 = tokio::io::copy(&mut recv, &mut cw);
    let c2 = tokio::io::copy(&mut cr, &mut send);
    let _ = tokio::join!(c1, c2);
    let _ = send.finish();
    Ok(())
}

async fn handle_http_proxy(
    client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let start = std::time::Instant::now();
    let _guard = tunneld_core::metrics::proxy_streams_active_guard();
    let res = handle_http_proxy_inner(client, state).await;
    tunneld_core::metrics::stream_duration_seconds(start.elapsed().as_secs_f64());
    res
}

async fn handle_http_proxy_inner(
    mut client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let _bp_guard =
        tunneld_core::backpressure::BackpressureGuard::new(state.stream_limiter.clone());
    if !_bp_guard.acquired() {
        let _ = client
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    // read request headers
    let mut header_bytes = Vec::new();
    let mut tmp = [0u8; 1];
    loop {
        match client.read(&mut tmp).await {
            Ok(0) => break,
            Ok(_) => {
                header_bytes.push(tmp[0]);
                if header_bytes.ends_with(b"\r\n\r\n") {
                    break;
                }
                if header_bytes.len() > 65536 {
                    break;
                }
            }
            Err(_) => return Ok(()),
        }
    }
    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let rl_parts: Vec<&str> = request_line.split_whitespace().collect();
    if rl_parts.len() < 2 {
        return Ok(());
    }
    let method = rl_parts[0].to_string();
    let uri = rl_parts[1].to_string();
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
        }
    }
    let mut has_body = false;
    let mut content_length: usize = 0;
    let mut chunked = false;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-length") {
            let cl: usize = String::from_utf8_lossy(v).trim().parse().unwrap_or(0);
            if cl > 0 {
                has_body = true;
                content_length = cl;
            }
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            has_body = true;
            chunked = true;
        }
    }

    // HTTP CONNECT tunnel mode
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(&uri) {
            Some(x) => x,
            None => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return Ok(());
            }
        };
        let chosen = open_origin_tunnel(&state).await;
        let (_conn, mut send, mut recv) = match chosen {
            Some(x) => x,
            None => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return Ok(());
            }
        };
        let open = TcpOpen {
            target_host: host,
            target_port: port,
        };
        if write_frame(
            &mut send,
            &Envelope::new(
                MessageKind::TcpOpen,
                encode(&open).map_err(|e| anyhow::anyhow!(e))?,
            ),
        )
        .await
        .is_err()
        {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let ack_env = match read_frame(&mut recv).await {
            Ok(e) => e,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return Ok(());
            }
        };
        if ack_env.kind != MessageKind::TcpAck {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let ack: TcpAck = match decode(&ack_env.payload) {
            Ok(a) => a,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return Ok(());
            }
        };
        if !ack.ok {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
        let (mut cr, mut cw) = client.split();
        let c1 = tokio::io::copy(&mut recv, &mut cw);
        let c2 = tokio::io::copy(&mut cr, &mut send);
        let _ = tokio::join!(c1, c2);
        let _ = send.finish();
        return Ok(());
    }

    let (_conn, mut send, mut recv) = match open_origin_tunnel(&state).await {
        Some(x) => x,
        None => {
            tracing::warn!("no origin connection available for http proxy");
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };

    let head = HttpRequestHead {
        method: method.clone(),
        uri: uri.clone(),
        headers: headers.clone(),
        has_body,
    };
    if write_frame(
        &mut send,
        &Envelope::new(
            MessageKind::HttpRequestHead,
            encode(&head).map_err(|e| anyhow::anyhow!(e))?,
        ),
    )
    .await
    .is_err()
    {
        return Ok(());
    }

    if has_body {
        if chunked {
            loop {
                let mut line = Vec::new();
                let mut tmp = [0u8; 1];
                loop {
                    let n = match client.read(&mut tmp).await {
                        Ok(n) => n,
                        Err(_) => return Ok(()),
                    };
                    if n == 0 {
                        return Ok(());
                    }
                    line.push(tmp[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                }
                let line_str = String::from_utf8_lossy(&line);
                let size_hex = line_str.split(';').next().unwrap_or("").trim();
                let size: usize = match usize::from_str_radix(size_hex, 16) {
                    Ok(s) => s,
                    Err(_) => return Ok(()),
                };
                let c = BodyChunk {
                    bytes: line.clone(),
                };
                if write_frame(
                    &mut send,
                    &Envelope::new(
                        MessageKind::BodyChunk,
                        encode(&c).map_err(|e| anyhow::anyhow!(e))?,
                    ),
                )
                .await
                .is_err()
                {
                    return Ok(());
                }
                if size == 0 {
                    loop {
                        let mut tline = Vec::new();
                        let mut tmp = [0u8; 1];
                        loop {
                            let n = match client.read(&mut tmp).await {
                                Ok(n) => n,
                                Err(_) => return Ok(()),
                            };
                            if n == 0 {
                                return Ok(());
                            }
                            tline.push(tmp[0]);
                            if tline.ends_with(b"\r\n") {
                                break;
                            }
                        }
                        let c = BodyChunk {
                            bytes: tline.clone(),
                        };
                        if write_frame(
                            &mut send,
                            &Envelope::new(
                                MessageKind::BodyChunk,
                                encode(&c).map_err(|e| anyhow::anyhow!(e))?,
                            ),
                        )
                        .await
                        .is_err()
                        {
                            return Ok(());
                        }
                        if tline == b"\r\n" {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                let mut buf = vec![0u8; 8192];
                while remaining > 0 {
                    let to_read = remaining.min(buf.len());
                    let n = match client.read(&mut buf[..to_read]).await {
                        Ok(n) => n,
                        Err(_) => return Ok(()),
                    };
                    if n == 0 {
                        return Ok(());
                    }
                    let c = BodyChunk {
                        bytes: buf[..n].to_vec(),
                    };
                    if write_frame(
                        &mut send,
                        &Envelope::new(
                            MessageKind::BodyChunk,
                            encode(&c).map_err(|e| anyhow::anyhow!(e))?,
                        ),
                    )
                    .await
                    .is_err()
                    {
                        return Ok(());
                    }
                    remaining -= n;
                }
                let mut crlf = [0u8; 2];
                if client.read_exact(&mut crlf).await.is_err() {
                    return Ok(());
                }
                let c = BodyChunk {
                    bytes: crlf.to_vec(),
                };
                if write_frame(
                    &mut send,
                    &Envelope::new(
                        MessageKind::BodyChunk,
                        encode(&c).map_err(|e| anyhow::anyhow!(e))?,
                    ),
                )
                .await
                .is_err()
                {
                    return Ok(());
                }
            }
        } else if content_length > 0 {
            let mut remaining = content_length;
            let mut buf = vec![0u8; 8192];
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                let n = match client.read(&mut buf[..to_read]).await {
                    Ok(n) => n,
                    Err(_) => return Ok(()),
                };
                if n == 0 {
                    return Ok(());
                }
                let c = BodyChunk {
                    bytes: buf[..n].to_vec(),
                };
                if write_frame(
                    &mut send,
                    &Envelope::new(
                        MessageKind::BodyChunk,
                        encode(&c).map_err(|e| anyhow::anyhow!(e))?,
                    ),
                )
                .await
                .is_err()
                {
                    return Ok(());
                }
                remaining -= n;
            }
        }
        let end = BodyEnd { trailers: vec![] };
        let _ = write_frame(
            &mut send,
            &Envelope::new(
                MessageKind::BodyEnd,
                encode(&end).map_err(|e| anyhow::anyhow!(e))?,
            ),
        )
        .await;
    }

    let resp_env = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    if resp_env.kind != MessageKind::HttpResponseHead {
        return Ok(());
    }
    let resp: HttpResponseHead = match decode(&resp_env.payload) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };

    let status_text = http::StatusCode::from_u16(resp.status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("");
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, status_text);
    for (k, v) in &resp.headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(&String::from_utf8_lossy(v));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    if client.write_all(out.as_bytes()).await.is_err() {
        return Ok(());
    }

    if resp.status == 101 {
        let (mut cr, mut cw) = client.split();
        let c1 = tokio::io::copy(&mut recv, &mut cw);
        let c2 = tokio::io::copy(&mut cr, &mut send);
        let _ = tokio::join!(c1, c2);
        let _ = send.finish();
    } else {
        loop {
            let env = match read_frame(&mut recv).await {
                Ok(e) => e,
                Err(_) => break,
            };
            match env.kind {
                MessageKind::BodyChunk => {
                    let c: BodyChunk = match decode(&env.payload) {
                        Ok(x) => x,
                        Err(_) => break,
                    };
                    if client.write_all(&c.bytes).await.is_err() {
                        break;
                    }
                }
                MessageKind::BodyEnd => break,
                _ => break,
            }
        }
        let _ = send.finish();
    }
    Ok(())
}

fn parse_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if s.starts_with('[') {
        // bracketed IPv6 literal, optionally with port
        let close = s.find(']')?;
        let host = s[1..close].to_string();
        let rest = &s[close + 1..];
        if rest.is_empty() {
            return None;
        }
        if let Some(port_str) = rest.strip_prefix(':') {
            let port: u16 = port_str.parse().ok()?;
            return Some((host, port));
        }
        None
    } else if let Some((h, p)) = s.rsplit_once(':') {
        // avoid splitting an unbracketed IPv6 literal lacking a port
        if h.contains(':') {
            return None;
        }
        let port: u16 = p.parse().ok()?;
        Some((h.to_string(), port))
    } else {
        None
    }
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<Envelope> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        return Err(anyhow::anyhow!(tunneld_proto::ProtoError::FrameTooLarge(
            len,
            tunneld_proto::MAX_FRAME_SIZE
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    let env: Envelope = decode(&buf).map_err(|e| anyhow::anyhow!(e))?;
    Ok(env)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, env: &Envelope) -> anyhow::Result<()> {
    let bytes = encode(env).map_err(|e| anyhow::anyhow!(e))?;
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// SNI TLS passthrough: peek the ClientHello, resolve the tunnel by SNI, and
/// relay the raw TLS stream to the origin without terminating TLS.
pub async fn handle_sni_passthrough(
    mut client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; 4096];
    let n = client.peek(&mut buf).await.unwrap_or(0);
    if n == 0 {
        return Ok(());
    }
    let sni = tunneld_core::tls::parse_sni_from_client_hello(&buf[..n]);
    // Gate on passthrough eligibility: global passthrough mode must be on, or the
    // resolved SNI host must itself be a passthrough host. Otherwise terminate.
    let eligible = sni
        .as_ref()
        .map(|h| {
            crate::router::is_passthrough_mode(&state)
                || crate::router::is_sni_passthrough_host(&state, h)
        })
        .unwrap_or(false);
    if !eligible {
        let _ = client.shutdown().await;
        return Ok(());
    }
    let tunnel_id = sni
        .as_ref()
        .and_then(|h| crate::router::resolve_tunnel_for_host(&state, h));
    let transport = tunnel_id.and_then(|id| state.connections.get(&id).map(|v| v.clone()));
    if let Some(transport) = transport {
        if let Ok((mut origin, _)) = transport.open_bi().await {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
            return Ok(());
        }
    }
    let _ = client.shutdown().await;
    Ok(())
}

pub async fn handle_tls_passthrough(
    client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    handle_sni_passthrough(client, state).await
}

pub async fn handle_passthrough(
    client: tokio::net::TcpStream,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    handle_sni_passthrough(client, state).await
}
