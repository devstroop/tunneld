pub mod connection;
pub mod error;
pub mod ingress;
pub mod proxy;
mod runtime;
pub mod supervisor;

pub use connection::OriginConnection;
pub use error::*;
pub use ingress::{
    replace_ingress_table, run_health_checks, spawn_health_checks, CorsConfig, HeaderRewriteConfig,
    IngressRule, IngressTable, IntoWeakIngress, JwtConfig, Middleware, RateLimitConfig,
    SharedIngress, WeakIngress,
};
pub use proxy::{handle_data_stream, run_origin};
pub use supervisor::*;

pub fn crate_name() -> &'static str {
    "origin"
}

use anyhow::Result;
use bytes::Bytes;
use quinn::Connection;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use tunneld_core::tls::dev_client_config;
use tunneld_proto::{
    self, decode, decode_datagram, encode, encode_datagram, ConnectionOptions, Envelope, L3Packet,
    MessageKind, RegisterConnection, RegisterConnectionResponse, RegisterDatagramSession,
    RegisterDatagramSessionResponse, SendLocalConfiguration, TunnelAuth, UnregisterDatagramSession,
    UnregisterDatagramSessionResponse,
};

fn _install_crypto() {
    tunneld_core::tls::install_crypto();
}

pub async fn run(edge: SocketAddr) -> Result<()> {
    _install_crypto();
    loop {
        // Attempt connection with backoff.
        let conn = match connect(edge).await {
            Ok(c) => c,
            Err(e) => {
                warn!(%e, "origin connect failed");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
                }
                continue;
            }
        };
        let _sync_config = match register_connection(&conn).await {
            Ok(v) => v,
            Err(e) => {
                warn!(%e, "origin registration failed");
                conn.close(0u32.into(), b"reg failed");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
                }
                continue;
            }
        };
        info!("origin registered with edge");

        // Legacy standalone path no longer publishes a placeholder local
        // configuration; real propagation is handled by OriginConnection.

        let sessions: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let tasks: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let control_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(Vec::new()));
        // Optional L3/TUN forwarding (env-gated).
        let l3_enabled = std::env::var("TUNNELD_L3_ENABLED").ok().as_deref() == Some("1");
        let mut l3_cfg: Option<tunneld_core::tun::TunConfig> = None;
        let l3_tun: Option<std::sync::Arc<tunneld_core::tun::TunDevice>> = if l3_enabled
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
                        .unwrap_or_else(|| "10.0.0.1".parse().unwrap()),
                    prefix_len: 24,
                    mtu: 1500,
                    enabled: true,
                };
                l3_cfg = Some(cfg.clone());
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
                                                if let Err(e) =
                                                    conn_t.send_datagram(Bytes::from(frame))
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

        // Announce L3 CIDR to edge when L3 is enabled.
        if l3_enabled {
            if let Some(cfg) = l3_cfg.clone() {
                let announce_conn = conn.clone();
                let ip = cfg.address;
                let prefix_len = cfg.prefix_len;
                let mtu = cfg.mtu;
                tokio::spawn(async move {
                    if let Ok((mut send, mut recv)) = announce_conn.open_bi().await {
                        let client_ip = match ip {
                            std::net::IpAddr::V4(v) => v.octets().to_vec(),
                            std::net::IpAddr::V6(v) => v.octets().to_vec(),
                        };
                        let reg = tunneld_proto::L3Register {
                            client_ip,
                            prefix_len,
                            mtu,
                        };
                        if let Ok(payload) = tunneld_proto::encode(&reg) {
                            let env = tunneld_proto::Envelope::new(
                                tunneld_proto::MessageKind::L3Register,
                                payload,
                            );
                            if let Ok(bytes) = tunneld_proto::encode(&env) {
                                let _ = write_frame(&mut send, &bytes).await;
                                let _ = read_frame(&mut recv).await;
                            }
                        }
                        let _ = send.finish();
                    }
                });
            }
        }

        let conn_for_dg = conn.clone();
        let sessions_for_dg = sessions.clone();
        let l3_for_dg = l3_tun.clone();
        let dg_handle = tokio::spawn(async move {
            loop {
                match conn_for_dg.read_datagram().await {
                    Ok(data) => {
                        if let Some((sid, payload)) = decode_datagram(&data) {
                            if sid == 0 {
                                if let Ok(lp) = decode::<L3Packet>(payload) {
                                    if let Some(tun) = &l3_for_dg {
                                        let _ = tun.write_packet(&lp.bytes).await;
                                    }
                                } else if let Some(tun) = &l3_for_dg {
                                    if !payload.is_empty()
                                        && (payload[0] >> 4 == 4 || payload[0] >> 4 == 6)
                                    {
                                        let _ = tun.write_packet(payload).await;
                                    } else {
                                        warn!("dropping non-IP L3 datagram on origin");
                                    }
                                }
                                continue;
                            }
                            let sock = sessions_for_dg.lock().await.get(&sid).cloned();
                            if let Some(sock) = sock {
                                let _ = sock.send(payload).await;
                            } else {
                                warn!(session_id = sid, "unknown session");
                            }
                        }
                    }
                    Err(e) => {
                        warn!(%e, "origin datagram recv ended");
                        break;
                    }
                }
            }
        });

        let conn_for_ctl = conn.clone();
        let sessions_for_ctl = sessions.clone();
        let tasks_for_ctl = tasks.clone();
        let control_handles_for_ctl = control_handles.clone();
        let ctl_handle = tokio::spawn(async move {
            loop {
                match conn_for_ctl.accept_bi().await {
                    Ok((mut send, mut recv)) => {
                        let sessions = sessions_for_ctl.clone();
                        let tasks = tasks_for_ctl.clone();
                        let conn = conn_for_ctl.clone();
                        let control_handles = control_handles_for_ctl.clone();
                        let h = tokio::spawn(async move {
                            handle_control_stream(&mut send, &mut recv, &sessions, &tasks, &conn)
                                .await;
                        });
                        control_handles.lock().await.push(h);
                    }
                    Err(e) => {
                        warn!(%e, "origin accept_bi ended");
                        break;
                    }
                }
            }
        });

        // Wait for connection to drop or ctrl_c.
        tokio::select! {
            res = conn.closed() => {
                warn!(?res, "origin connection closed");
            }
            _ = tokio::signal::ctrl_c() => {
                conn.close(0u32.into(), b"done");
                return Ok(());
            }
        }

        dg_handle.abort();
        ctl_handle.abort();
        for (_, h) in tasks.lock().await.drain() {
            h.abort();
        }
        for h in control_handles.lock().await.drain(..) {
            h.abort();
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

async fn connect(edge: SocketAddr) -> Result<Connection> {
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone()).unwrap();
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(edge, "localhost")?.await?;
    Ok(conn)
}

async fn register_connection(conn: &Connection) -> Result<bool> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: "dev".into(),
            tunnel_secret: vec![1, 2, 3],
        },
        tunnel_id: [0u8; 16],
        conn_index: 0,
        config_hash: 0,
        options: ConnectionOptions {
            client_version: "0.1.0".into(),
            os_arch: "x86_64".into(),
            replace_existing: false,
            compression_quality: 0,
            num_previous_attempts: 0,
        },
        capabilities: 0,
        min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
    };
    let payload = encode(&reg)?;
    let env = Envelope::new(MessageKind::RegisterConnection, payload);
    let bytes = encode(&env)?;
    write_frame(&mut send, &bytes).await?;
    let frame = read_frame(&mut recv).await?;
    let resp_env: Envelope = tunneld_proto::decode(&frame)?;
    if resp_env.kind == MessageKind::Error {
        let msg = match tunneld_proto::decode::<tunneld_proto::ProtoErrorPayload>(&resp_env.payload)
        {
            Ok(p) => p.message,
            Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
        };
        anyhow::bail!("edge registration failed: {}", msg);
    }
    if resp_env.kind != MessageKind::RegisterConnectionResponse {
        anyhow::bail!("unexpected response kind: {:?}", resp_env.kind);
    }
    if resp_env.version < tunneld_proto::PROTOCOL_VERSION {
        anyhow::bail!("edge protocol version below origin minimum");
    }
    let resp: RegisterConnectionResponse = tunneld_proto::decode(&resp_env.payload)?;
    if tunneld_proto::PROTOCOL_VERSION < resp.min_protocol_version {
        anyhow::bail!("edge requires newer protocol than origin supports");
    }
    if tunneld_proto::validation::Validate::validate(&resp).is_err() {
        anyhow::bail!("invalid registration response");
    }
    Ok(resp.sync_config)
}

async fn handle_control_stream(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    sessions: &Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: &Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn: &Connection,
) {
    loop {
        let frame = match read_frame(recv).await {
            Ok(f) => f,
            Err(_) => break,
        };
        let env: Envelope = match tunneld_proto::decode(&frame) {
            Ok(e) => e,
            Err(_) => break,
        };
        match env.kind {
            MessageKind::RegisterDatagramSession => {
                let req: RegisterDatagramSession = match tunneld_proto::decode(&env.payload) {
                    Ok(r) => r,
                    Err(_) => break,
                };
                let ok = register_session(req, sessions, tasks, conn).await;
                let resp = RegisterDatagramSessionResponse {
                    ok,
                    error: if ok { None } else { Some("failed".into()) },
                };
                let Ok(payload) = encode(&resp) else {
                    break;
                };
                let resp_env = Envelope::new(MessageKind::RegisterDatagramSessionResponse, payload);
                let Ok(bytes) = encode(&resp_env) else {
                    break;
                };
                if write_frame(send, &bytes).await.is_err() {
                    break;
                }
            }
            MessageKind::Heartbeat => {
                let ack_env = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                let Ok(bytes) = encode(&ack_env) else {
                    break;
                };
                if write_frame(send, &bytes).await.is_err() {
                    break;
                }
            }
            MessageKind::HeartbeatAck => {}
            MessageKind::SendLocalConfiguration => {
                let _ = tunneld_proto::decode::<SendLocalConfiguration>(&env.payload);
            }
            MessageKind::UnregisterDatagramSession => {
                let req: UnregisterDatagramSession = match tunneld_proto::decode(&env.payload) {
                    Ok(r) => r,
                    Err(_) => break,
                };
                sessions.lock().await.remove(&req.session_id);
                if let Some(h) = tasks.lock().await.remove(&req.session_id) {
                    h.abort();
                }
                let resp = UnregisterDatagramSessionResponse {
                    ok: true,
                    error: None,
                };
                let Ok(payload) = encode(&resp) else {
                    break;
                };
                let resp_env =
                    Envelope::new(MessageKind::UnregisterDatagramSessionResponse, payload);
                let Ok(bytes) = encode(&resp_env) else {
                    break;
                };
                if write_frame(send, &bytes).await.is_err() {
                    break;
                }
            }
            _ => {}
        }
    }
}

async fn register_session(
    req: RegisterDatagramSession,
    sessions: &Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: &Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn: &Connection,
) -> bool {
    let ip = if req.dst_ip.len() == 4 {
        IpAddr::V4(std::net::Ipv4Addr::new(
            req.dst_ip[0],
            req.dst_ip[1],
            req.dst_ip[2],
            req.dst_ip[3],
        ))
    } else if req.dst_ip.len() == 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&req.dst_ip);
        IpAddr::V6(std::net::Ipv6Addr::from(arr))
    } else {
        return false;
    };
    let dst = SocketAddr::new(ip, req.dst_port);
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return false,
    };
    if sock.connect(dst).await.is_err() {
        return false;
    }
    let sock = Arc::new(sock);
    // insert session before spawning reader task so early responses find it
    sessions.lock().await.insert(req.session_id, sock.clone());
    // response reader task: local target -> edge
    let conn = conn.clone();
    let sid = req.session_id;
    let sock_clone = sock.clone();
    let sessions_task = sessions.clone();
    let tasks_clone = tasks.clone();
    // Hold the tasks lock across spawn so a fast-failing task cannot remove a
    // not-yet-inserted handle.
    let mut tasks_guard = tasks.lock().await;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock_clone.recv(&mut buf).await {
                Ok(n) => {
                    let frame = encode_datagram(sid, &buf[..n]);
                    if let Err(e) = conn.send_datagram(Bytes::from(frame)) {
                        debug!(%e, "failed to send datagram");
                    }
                }
                Err(_) => break,
            }
        }
        // remove stale entry on socket failure
        let removed = {
            let mut map = sessions_task.lock().await;
            if map
                .get(&sid)
                .map(|s| Arc::ptr_eq(s, &sock_clone))
                .unwrap_or(false)
            {
                map.remove(&sid);
                true
            } else {
                false
            }
        };
        if removed {
            tasks_clone.lock().await.remove(&sid);
        } else {
            debug!(session_id = sid, "retaining newer session socket/task");
        }
    });
    tasks_guard.insert(req.session_id, handle);
    drop(tasks_guard);
    true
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

// expose helpers for bin
pub use quinn::Connection as QuinnConnection;

pub mod management;
pub use error as errors;
pub use management as mgmt;
pub use management as management_server;
pub use management::*;

/// Compute a non-zero-ish hash for local configuration bytes.
pub fn local_config_hash(bytes: &[u8]) -> u64 {
    // FNV-1a 64-bit; offset basis is non-zero even for empty input.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Single consolidated helper for sending a local configuration to the edge.
pub async fn send_local_configuration(
    conn: &quinn::Connection,
    config_hash: u64,
    routes: Vec<u8>,
) -> anyhow::Result<()> {
    if let Ok((mut s, _r)) = conn.open_bi().await {
        let slc = SendLocalConfiguration {
            config_hash,
            routes,
        };
        if let Ok(payload) = encode(&slc) {
            let env = Envelope::new(MessageKind::SendLocalConfiguration, payload);
            if let Ok(bytes) = encode(&env) {
                let _ = write_frame(&mut s, &bytes).await;
            }
        }
        let _ = s.finish();
    }
    Ok(())
}

// Re-export core hardening primitives for convenience.
pub use tunneld_core::backpressure;
pub use tunneld_core::circuit_breaker;
pub use tunneld_core::drain;
pub use tunneld_core::reconnect;

// Quick tunnel helpers.
pub use tunneld_core::quick_tunnel::*;

pub use runtime::run_binary as run_origin_binary;
pub use runtime::Args as OriginArgs;
