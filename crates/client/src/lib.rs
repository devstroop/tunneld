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
    self, decode_datagram, encode, encode_datagram, ClientOpen, ClientOpenAck, Envelope,
    MessageKind,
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

fn _install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub async fn run(
    relay: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
) -> Result<()> {
    _install_crypto();
    if use_ws {
        run_ws(relay, listen, target).await
    } else {
        run_quic(relay, listen, target).await
    }
}

async fn run_quic(relay: SocketAddr, listen: SocketAddr, target: String) -> Result<()> {
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone()).unwrap();
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(relay, "localhost")?.await?;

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
    let l3_tun: Option<std::sync::Arc<tunneld_core::tun::TunDevice>> =
        if std::env::var("TUNNELD_L3_ENABLED").ok().as_deref() == Some("1")
            && tunneld_core::tun::is_supported()
        {
            if let Err(e) = tunneld_core::tun::check_privileges() {
                tracing::warn!(%e, "L3 disabled: insufficient privileges");
                None
            } else {
                let cfg = tunneld_core::tun::TunConfig {
                    name: std::env::var("TUNNELD_L3_IFACE")
                        .unwrap_or_else(|_| "tun-tunneld".into()),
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
                                        let frame = encode_datagram(0, &p);
                                        if let Err(e) = conn_t.send_datagram(Bytes::from(frame)) {
                                            warn!(%e, "failed to send L3 datagram to relay");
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
                            if let Some(tun) = &l3_r {
                                let _ = tun.write_packet(payload).await;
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
                return Err(anyhow::anyhow!("relay connection closed"));
            }
        }
    }
}

async fn run_ws(relay: SocketAddr, listen: SocketAddr, target: String) -> Result<()> {
    use tokio_tungstenite::connect_async;
    let url = if relay.ip().is_ipv6() {
        format!("ws://[{}]:{}/", relay.ip(), relay.port())
    } else {
        format!("ws://{}:{}/", relay.ip(), relay.port())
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
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            bytes.into(),
        ))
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
                    .send(tokio_tungstenite::tungstenite::Message::Binary(frame.into()))
                    .await?;
            }
            _ = &mut loss_rx => {
                read_handle.abort();
                return Err(anyhow::anyhow!("relay connection closed"));
            }
            res = &mut read_handle => {
                let _ = res;
                read_handle.abort();
                return Err(anyhow::anyhow!("relay connection closed"));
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
