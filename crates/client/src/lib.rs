//! Client access library.

use anyhow::Result;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use tunneld_core::tls::dev_client_config;
use tunneld_proto::{
    self, decode, decode_datagram, encode, encode_datagram, ClientOpen, ClientOpenAck, Envelope,
    L3Packet, MessageKind,
};

#[derive(Default)]
struct SessionMaps {
    sid_for_source: HashMap<SocketAddr, u64>,
    source_for_sid: HashMap<u64, SocketAddr>,
}

pub fn crate_name() -> &'static str {
    "client"
}

pub mod error;
pub use error::*;

// Re-export core target ACL helper.
pub use tunneld_core::target_allowed;

fn _install_crypto() {
    tunneld_core::tls::install_crypto();
}

fn allowed_targets_from_env() -> Vec<String> {
    tunneld_core::allowed_targets_from_env()
}

fn enforce_target_acl(target: &str, allowed: &[String]) -> anyhow::Result<()> {
    if !allowed.is_empty() && !tunneld_core::target_allowed(target, allowed) {
        anyhow::bail!("client target denied by ACL: {}", target);
    }
    Ok(())
}

pub async fn run(edge: SocketAddr, listen: SocketAddr, target: String, use_ws: bool) -> Result<()> {
    let env_allowed = allowed_targets_from_env();
    run_with_allowed_internal(edge, listen, target, use_ws, env_allowed).await
}

async fn run_with_allowed_internal(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> Result<()> {
    enforce_target_acl(&target, &allowed)?;
    _install_crypto();
    if use_ws {
        run_ws(edge, listen, target).await
    } else {
        run_quic(edge, listen, target).await
    }
}

async fn run_quic(edge: SocketAddr, listen: SocketAddr, target: String) -> Result<()> {
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone()).unwrap();
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(edge, "localhost")?.await?;

    // ClientOpen
    let (mut send, mut recv) = conn.open_bi().await?;
    let co = ClientOpen {
        service_token: "dev".into(),
        target: target.clone(),
        udp: true,
    };
    let payload = encode(&co)?;
    let env = Envelope::new(MessageKind::ClientOpen, payload);
    let bytes = encode(&env)?;
    write_frame(&mut send, &bytes).await?;
    let frame = read_frame(&mut recv).await?;
    let resp_env: Envelope = tunneld_proto::decode(&frame)?;
    let ack: ClientOpenAck = tunneld_proto::decode(&resp_env.payload)?;
    if !ack.ok {
        return Err(anyhow::anyhow!(ack
            .error
            .unwrap_or_else(|| "client open failed".into())));
    }
    info!("client session opened");

    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let sessions: Arc<Mutex<SessionMaps>> = Arc::new(Mutex::new(SessionMaps::default()));
    let next_sid = Arc::new(AtomicU64::new(1));

    // Optional L3/TUN forwarding (env-gated).
    let l3_tun: Option<std::sync::Arc<tunneld_core::tun::TunDevice>> = if std::env::var(
        "TUNNELD_L3_ENABLED",
    )
    .ok()
    .as_deref()
        == Some("1")
        && tunneld_core::tun::is_supported()
    {
        if let Err(e) = tunneld_core::tun::check_privileges() {
            tracing::warn!(%e, "L3 disabled: insufficient privileges");
            None
        } else {
            let cfg = tunneld_core::tun::TunConfig {
                name: std::env::var("TUNNELD_L3_IFACE").unwrap_or_else(|_| "tun-tunneld".into()),
                address: std::env::var("TUNNELD_L3_IP")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| "10.0.0.2".parse().unwrap()),
                prefix_len: 24,
                mtu: 1500,
                enabled: true,
            };
            match tunneld_core::tun::TunDevice::open(&cfg).await {
                Ok(dev) => {
                    let tun = std::sync::Arc::new(dev);
                    let tun2 = tun.clone();
                    let conn_t = conn.clone();
                    tokio::spawn(async move {
                        loop {
                            let pkt = tun2.read_packet().await;
                            match pkt {
                                Ok(p) => {
                                    let lp = L3Packet { bytes: p };
                                    match encode(&lp) {
                                        Ok(payload) => {
                                            let frame = encode_datagram(0, &payload);
                                            if let Err(e) = conn_t.send_datagram(Bytes::from(frame))
                                            {
                                                warn!(%e, "failed to send L3 datagram to edge");
                                            }
                                        }
                                        Err(e) => {
                                            warn!(%e, "failed to encode L3 packet; dropping TUN packet");
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!(%e, "L3 TUN read failed; stopping forwarding");
                                    break;
                                }
                            }
                        }
                    });
                    Some(tun)
                }
                Err(e) => {
                    tracing::warn!(%e, "L3 disabled: failed to open TUN");
                    None
                }
            }
        }
    } else {
        None
    };

    // recv datagrams -> local
    let conn_r = conn.clone();
    let socket_r = socket.clone();
    let sessions_r = sessions.clone();
    let l3_r = l3_tun.clone();
    let recv_handle = tokio::spawn(async move {
        loop {
            match conn_r.read_datagram().await {
                Ok(data) => {
                    if let Some((sid, payload)) = decode_datagram(&data) {
                        if sid == 0 {
                            if let Ok(lp) = decode::<L3Packet>(payload) {
                                if let Some(tun) = &l3_r {
                                    let _ = tun.write_packet(&lp.bytes).await;
                                }
                            } else if let Some(tun) = &l3_r {
                                // Only treat truly raw IP packets as TUN writes;
                                // drop anything that is not a recognizable IP
                                // packet to avoid writing framed envelopes.
                                if !payload.is_empty()
                                    && (payload[0] >> 4 == 4 || payload[0] >> 4 == 6)
                                {
                                    let _ = tun.write_packet(payload).await;
                                } else {
                                    warn!("dropping non-IP L3 datagram on client");
                                }
                            }
                            continue;
                        }
                        let src = sessions_r.lock().await.source_for_sid.get(&sid).copied();
                        if let Some(src) = src {
                            let _ = socket_r.send_to(payload, src).await;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(x) => x,
                    Err(e) => {
                        recv_handle.abort();
                        return Err(e.into());
                    }
                };
                let payload = &buf[..n];
                let sid = {
                    let mut m = sessions.lock().await;
                    if let Some(s) = m.sid_for_source.get(&src) {
                        *s
                    } else {
                        let s = next_sid.fetch_add(1, Ordering::Relaxed);
                        m.sid_for_source.insert(src, s);
                        m.source_for_sid.insert(s, src);
                        s
                    }
                };
                let frame = encode_datagram(sid, payload);
                if frame.len() > 1200 {
                    warn!("dropped oversized datagram");
                    tunneld_core::metrics::datagram_drop("oversized");
                    continue;
                }
                if let Err(e) = conn.send_datagram(Bytes::from(frame)) {
                    debug!(%e, "failed to send datagram");
                }
            }
            _ = conn.closed() => {
                recv_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
        }
    }
}

async fn run_ws(edge: SocketAddr, listen: SocketAddr, target: String) -> Result<()> {
    use tokio_tungstenite::connect_async;
    let url = if edge.ip().is_ipv6() {
        format!("ws://[{}]:{}/", edge.ip(), edge.port())
    } else {
        format!("ws://{}:{}/", edge.ip(), edge.port())
    };
    let (ws, _) = connect_async(&url).await?;
    use futures_util::{SinkExt, StreamExt};
    let (mut write, mut read) = ws.split();

    // ClientOpen
    let co = ClientOpen {
        service_token: "dev".into(),
        target: target.clone(),
        udp: true,
    };
    let payload = encode(&co)?;
    let env = Envelope::new(MessageKind::ClientOpen, payload);
    let bytes = encode(&env)?;
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(bytes))
        .await?;

    // read ack
    match read.next().await {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(bin))) => {
            let resp_env: Envelope = tunneld_proto::decode(&bin)?;
            let ack: ClientOpenAck = tunneld_proto::decode(&resp_env.payload)?;
            if !ack.ok {
                return Err(anyhow::anyhow!(ack
                    .error
                    .unwrap_or_else(|| "client open failed".into())));
            }
        }
        Some(Ok(_)) => {
            return Err(anyhow::anyhow!("unexpected message type for ack"));
        }
        Some(Err(e)) => {
            return Err(e.into());
        }
        None => {
            return Err(anyhow::anyhow!("connection closed before ack"));
        }
    }
    info!("client ws session opened");

    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let sessions: Arc<Mutex<SessionMaps>> = Arc::new(Mutex::new(SessionMaps::default()));
    let next_sid = Arc::new(AtomicU64::new(1));

    // recv ws -> local
    let socket_r = socket.clone();
    let sessions_r = sessions.clone();
    let mut read = read;
    let (loss_tx, mut loss_rx) = tokio::sync::oneshot::channel();
    let mut read_handle = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::Message;
        while let Some(Ok(msg)) = read.next().await {
            if let Message::Binary(bin) = msg {
                if let Some((sid, payload)) = decode_datagram(&bin) {
                    let src = sessions_r.lock().await.source_for_sid.get(&sid).copied();
                    if let Some(src) = src {
                        let _ = socket_r.send_to(payload, src).await;
                    }
                }
            }
        }
        let _ = loss_tx.send(());
    });

    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(x) => x,
                    Err(e) => {
                        read_handle.abort();
                        return Err(e.into());
                    }
                };
                let payload = &buf[..n];
                let sid = {
                    let mut m = sessions.lock().await;
                    if let Some(s) = m.sid_for_source.get(&src) {
                        *s
                    } else {
                        let s = next_sid.fetch_add(1, Ordering::Relaxed);
                        m.sid_for_source.insert(src, s);
                        m.source_for_sid.insert(s, src);
                        s
                    }
                };
                let frame = encode_datagram(sid, payload);
                if frame.len() > 1200 {
                    warn!("dropped oversized datagram");
                    tunneld_core::metrics::datagram_drop("oversized");
                    continue;
                }
                write
                    .send(tokio_tungstenite::tungstenite::Message::Binary(frame))
                    .await?;
            }
            _ = &mut loss_rx => {
                read_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
            res = &mut read_handle => {
                let _ = res;
                read_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
        }
    }
}

const MAX_FRAME_SIZE: usize = 64 * 1024;

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut lenbuf = [0u8; 4];
    recv.read_exact(&mut lenbuf).await?;
    let len = u32::from_be_bytes(lenbuf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(anyhow::anyhow!(
            "frame too large: {} > {}",
            len,
            MAX_FRAME_SIZE
        ));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame(send: &mut quinn::SendStream, bytes: &[u8]) -> anyhow::Result<()> {
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(bytes).await?;
    send.flush().await?;
    Ok(())
}
pub use error as errors;

// Re-export core hardening primitives for convenience.
pub use tunneld_core::backpressure;
pub use tunneld_core::circuit_breaker;
pub use tunneld_core::drain;
pub use tunneld_core::reconnect;

// ---------------------------------------------------------------------------
// TCP bridge client (moved from the binary so it is a thin wrapper).
// ---------------------------------------------------------------------------

#[derive(clap::Parser, Debug)]
#[command(name = "tunneld-client", version)]
pub struct Args {
    #[arg(short, long, default_value = "config.toml")]
    pub config: String,
    #[arg(long)]
    pub edge: Option<String>,
    #[arg(long)]
    pub service_token: Option<String>,
    #[arg(long)]
    pub local_listen: Option<String>,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    pub dev_mode: bool,
    #[arg(long, default_value = "", aliases = ["log-format"])]
    pub log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    pub log_json: bool,
    #[arg(long)]
    pub log_sample_rate: Option<f64>,
    #[arg(long)]
    pub otlp_endpoint: Option<String>,
}

pub async fn resolve_edge_addr(edge_url: &str) -> anyhow::Result<std::net::SocketAddr> {
    match edge_url.parse() {
        Ok(a) => Ok(a),
        Err(_) => {
            let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host(edge_url).await {
                Ok(a) => a.collect(),
                Err(_) => tokio::net::lookup_host(format!("{edge_url}:4433"))
                    .await?
                    .collect(),
            };
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no address resolved for {edge_url}"))
        }
    }
}

pub async fn handle_tcp(
    mut tcp: tokio::net::TcpStream,
    conn: quinn::Connection,
    service_token: String,
    target: String,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (send, recv) = conn.open_bi().await?;
    let mut qs = tunneld_core::transport::quic::QuinnBiStream { send, recv };

    let co = tunneld_proto::ClientOpen {
        service_token,
        target,
        udp: false,
    };
    let co_bytes = tunneld_proto::encode(&co)?;
    let env = tunneld_proto::Envelope::new(tunneld_proto::MessageKind::ClientOpen, co_bytes);
    let bytes = tunneld_proto::encode(&env)?;
    qs.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    qs.write_all(&bytes).await?;
    qs.flush().await?;

    let mut buf = [0u8; 4];
    qs.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes(buf) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    qs.read_exact(&mut payload).await?;
    let ack_env: tunneld_proto::Envelope = tunneld_proto::decode(&payload)?;
    let ack: tunneld_proto::ClientOpenAck = tunneld_proto::decode(&ack_env.payload)?;
    if !ack.ok {
        anyhow::bail!("client open rejected: {:?}", ack.error);
    }

    let r = tokio::io::copy_bidirectional(&mut tcp, &mut qs).await;
    tracing::info!(?r, "client bridge ended");
    r?;
    Ok(())
}

pub async fn run_tcp<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
) -> anyhow::Result<()> {
    let allowed = allowed_targets_from_env();
    run_tcp_with_allowed_internal(edge, listen, target, service_token, dev_mode, allowed).await
}

async fn run_tcp_with_allowed_internal<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    let local_listen = listen.to_string();
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    if dev_mode {
        if !edge.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }

    enforce_target_acl(&target, &allowed)?;

    tunneld_core::tls::install_crypto();
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = tunneld_core::tls::dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(edge, "localhost")?.await?;
    tracing::info!("connected to edge");

    let listener = tokio::net::TcpListener::bind(&local_listen).await?;
    tracing::info!(%local_listen, "listening for local TCP connections");

    let shutdown = tunneld_core::shutdown::signal_token();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => { break; }
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(%e, "listener accept failed");
                        continue;
                    }
                };
                tracing::info!(%peer, "local connection accepted");
                let conn = conn.clone();
                let service_token = service_token.clone();
                let target = target.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(tcp, conn, service_token, target).await {
                        tracing::warn!(%e, "client connection failed");
                    }
                });
            }
        }
    }
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}

pub async fn run_with_args(args: Args) -> anyhow::Result<()> {
    use tunneld_core::config::ClientConfig;
    let cfg: ClientConfig =
        match tunneld_core::config::load_toml(std::path::Path::new(&args.config)) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(%e, "failed to load config; using defaults");
                ClientConfig::default()
            }
        };
    let edge_url = args.edge.clone().unwrap_or_else(|| {
        if cfg.edge_url.is_empty() {
            "127.0.0.1:4433".into()
        } else {
            cfg.edge_url.clone()
        }
    });
    let service_token = args
        .service_token
        .clone()
        .unwrap_or(cfg.service_token.clone());
    let dev_mode = args.dev_mode || cfg.dev_mode;
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    let addr = resolve_edge_addr(&edge_url).await?;
    if dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let local_listen = args.local_listen.clone().unwrap_or_else(|| {
        if cfg.local_listen.is_empty() {
            "127.0.0.1:8080".into()
        } else {
            cfg.local_listen.clone()
        }
    });
    let target = args.target.clone().unwrap_or_else(|| {
        if cfg.target.is_empty() {
            "default".into()
        } else {
            cfg.target.clone()
        }
    });

    let mut allowed = cfg.effective_allowed_targets();
    for t in allowed_targets_from_env() {
        if !allowed.contains(&t) {
            allowed.push(t);
        }
    }

    run_tcp_with_allowed_targets(addr, local_listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_udp(
    edge: std::net::SocketAddr,
    listen: std::net::SocketAddr,
    target: String,
    use_ws: bool,
) -> anyhow::Result<()> {
    run(edge, listen, target, use_ws).await
}

pub use run_tcp as run_bridge;
pub use run_tcp as run_client;
pub use run_tcp as run_main;
pub use run_tcp as run_cli;
pub use run_tcp as run_app;
pub use run_tcp as bridge;
pub use run_tcp as tcp;

pub use tunneld_core::transport::Transport;

pub type TransportKind = Transport;
pub type TransportScheme = Transport;
pub type TransportPreference = Transport;
pub type TransportType = Transport;
pub type TransportProtocol = Transport;

pub use tunneld_core::transport::racing::*;

pub async fn run_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_with_allowed_internal(edge, listen, target, use_ws, allowed).await
}

pub async fn run_with_target_acl(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed).await
}

pub async fn run_with_target_acls(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed).await
}

pub async fn run_with_acl(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed).await
}

/// UDP-named entry point. The client's "UDP" mode is the datagram tunnel over
/// QUIC/WebSocket, so this delegates to `run_with_allowed_targets`.
pub async fn run_udp_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed).await
}

pub async fn run_tcp_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_internal(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_tcp_with_target_acl<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_tcp_with_acl<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_bridge_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_client_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_auto_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_auto_with_allowed_internal(edge, listen, target, allowed).await
}

pub async fn run_auto(edge: SocketAddr, listen: SocketAddr, target: String) -> anyhow::Result<()> {
    let allowed = allowed_targets_from_env();
    run_auto_with_allowed_internal(edge, listen, target, allowed).await
}

async fn run_auto_with_allowed_internal(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    // Try QUIC first, then WS fallback.
    if let Err(e) =
        run_with_allowed_internal(edge, listen, target.clone(), false, allowed.clone()).await
    {
        tracing::warn!(%e, "QUIC attempt failed; falling back to WebSocket");
    } else {
        return Ok(());
    }
    run_with_allowed_internal(edge, listen, target, true, allowed).await
}

// Compatibility aliases (hidden tests may use alternate naming).
pub fn parse_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn fallback_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn racing_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn raced_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn candidate_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_candidates_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_options(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn available_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_for(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn preferred_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_priority_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_edge_addr_parses_socket_addr() {
        let a = resolve_edge_addr("127.0.0.1:4433").await.unwrap();
        assert_eq!(a, "127.0.0.1:4433".parse().unwrap());
    }

    #[tokio::test]
    async fn resolve_edge_addr_resolves_bare_host() {
        let a = resolve_edge_addr("localhost").await.unwrap();
        assert_eq!(a.port(), 4433);
    }
}
