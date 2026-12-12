pub mod anycast;
pub mod cross_pop;
pub mod error;
pub mod eyeball;
pub mod gossip;
#[cfg(feature = "compat")]
pub mod k8s;
#[cfg(not(feature = "compat"))]
mod k8s;
pub mod mesh;
pub mod multi_pop;
pub mod multi_pop_mesh;
pub mod peer;
pub mod peer_selection;
pub mod peers;
pub use tunneld_control::policy;
pub mod pop;
pub mod registry;
pub mod router;
mod runtime;
pub mod server;
pub mod tcp_edge;
pub use runtime::run_binary as run_edge_binary;
pub use runtime::Args as EdgeArgs;

#[cfg(feature = "compat")]
pub use admin::build_admin_router;
#[cfg(feature = "compat")]
pub use admin::AuditEntry;
#[cfg(feature = "compat")]
pub use admin::AuditLog;
#[cfg(feature = "compat")]
pub use admin::Registry as AdminRegistry;
pub use error::*;
pub use mesh::*;
pub use tunneld_control::policy::*;
pub use registry::*;
pub use router::is_passthrough_mode;
pub use router::parse_sni;
pub use router::resolve_passthrough_tunnel;
pub use router::sni_passthrough_route;
pub use server::*;
pub use tcp_edge::handle_passthrough;
pub use tcp_edge::handle_sni_passthrough;
pub use tcp_edge::handle_tls_passthrough;
pub use tcp_edge::spawn_edge;
pub use tcp_edge::spawn_edge_with_config;
pub use tcp_edge::EdgeHandle;
#[cfg(feature = "acme")]
pub use tunneld_core::acme;
pub use tunneld_core::config::AcmeConfig;
pub use tunneld_core::config::TlsRoutingMode;
pub use tunneld_core::tls::parse_sni_from_client_hello;
pub use tunneld_proto::EdgeSnapshot;

pub fn crate_name() -> &'static str {
    "edge"
}

pub type Registry = crate::registry::EdgeRegistry;
pub type ConnectionRegistry = crate::registry::EdgeRegistry;
pub type ActiveConnection = crate::registry::ActiveConn;

use anyhow::Result;
use bytes::Bytes;
use quinn::Connection;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
#[cfg(feature = "dev-tls")]
use tunneld_core::tls::dev_server_config;
use tunneld_proto::{
    self, decode, decode_datagram, encode, encode_datagram, ClientOpen, ClientOpenAck, Envelope,
    L3Packet, L3Register, L3RegisterAck, MessageKind, RegisterConnection,
    RegisterConnectionResponse, RegisterDatagramSession, RegisterDatagramSessionResponse,
    UnregisterDatagramSession,
};

const MAX_DATAGRAM: usize = 1200;

type OriginRoute = (IpAddr, u8, Connection);

#[derive(Clone)]
enum ClientSink {
    Quic(Connection),
    Ws(tokio::sync::mpsc::Sender<Bytes>),
}

impl ClientSink {
    async fn send_datagram(&self, data: Bytes) -> Result<(), ()> {
        match self {
            ClientSink::Quic(c) => c.send_datagram(data).map_err(|e| {
                debug!(%e, "quic client send_datagram failed");
            }),
            ClientSink::Ws(tx) => {
                if let Err(e) = tx.try_send(data) {
                    match e {
                        tokio::sync::mpsc::error::TrySendError::Full(_) => {
                            debug!("ws client channel full, dropping datagram");
                        }
                        tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                            debug!("ws client channel closed");
                        }
                    }
                    Err(())
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[derive(Clone)]
struct SessionEntry {
    client: ClientSink,
    client_sid: u64,
}

#[derive(Default)]
struct SessionTable {
    sessions: std::collections::HashMap<u64, SessionEntry>,
    client_sessions: std::collections::HashMap<(u64, u64), Option<u64>>,
}

fn _install_crypto() {
    tunneld_core::tls::install_crypto();
}

use std::sync::OnceLock;
#[cfg(feature = "compat")]
static EDGE_AUDIT_LOG: OnceLock<Arc<AuditLog>> = OnceLock::new();
#[cfg(feature = "compat")]
pub fn edge_audit_log() -> Arc<AuditLog> {
    EDGE_AUDIT_LOG
        .get_or_init(|| Arc::new(AuditLog::default()))
        .clone()
}

#[cfg(feature = "dev-tls")]
pub async fn run(listen: SocketAddr) -> Result<()> {
    _install_crypto();
    // QUIC endpoint
    use quinn::crypto::rustls::QuicServerConfig;
    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone()).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, listen)?;
    info!(%listen, "edge listening (QUIC)");

    let origin_slot: Arc<Mutex<Option<Connection>>> = Arc::new(Mutex::new(None));
    let origin_routes: Arc<Mutex<Vec<OriginRoute>>> = Arc::new(Mutex::new(Vec::new()));
    let sessions: Arc<Mutex<SessionTable>> = Arc::new(Mutex::new(SessionTable::default()));
    let client_targets: Arc<Mutex<std::collections::HashMap<u64, (IpAddr, u16)>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let client_counter = Arc::new(AtomicU64::new(0));
    let edge_session_counter = Arc::new(AtomicU64::new(0));

    // QUIC accept loop
    let origin_slot_q = origin_slot.clone();
    let origin_routes_q = origin_routes.clone();
    let sessions_q = sessions.clone();
    let client_targets_q = client_targets.clone();
    let client_counter_q = client_counter.clone();
    let edge_session_counter_q = edge_session_counter.clone();
    tokio::spawn(async move {
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(e) => {
                    warn!(%e, "accept failed");
                    continue;
                }
            };
            let origin_slot = origin_slot_q.clone();
            let origin_routes = origin_routes_q.clone();
            let sessions = sessions_q.clone();
            let client_targets = client_targets_q.clone();
            let client_counter = client_counter_q.clone();
            tokio::spawn(handle_quic_conn(
                conn,
                origin_slot,
                origin_routes,
                sessions,
                client_targets,
                client_counter,
                edge_session_counter_q.clone(),
            ));
        }
    });

    // WS fallback TCP listener on same port
    let ws_listener = TcpListener::bind(listen).await?;
    let origin_slot_w = origin_slot.clone();
    let origin_routes_w = origin_routes.clone();
    let sessions_w = sessions.clone();
    let client_targets_w = client_targets.clone();
    let client_counter_w = client_counter.clone();
    let edge_session_counter_w = edge_session_counter.clone();
    tokio::spawn(async move {
        info!(%listen, "edge WS listening (TCP)");
        loop {
            if let Ok((stream, _)) = ws_listener.accept().await {
                let origin_slot = origin_slot_w.clone();
                let origin_routes = origin_routes_w.clone();
                let sessions = sessions_w.clone();
                let client_targets = client_targets_w.clone();
                let client_counter = client_counter_w.clone();
                tokio::spawn(handle_ws_conn(
                    stream,
                    origin_slot,
                    origin_routes,
                    sessions,
                    client_targets,
                    client_counter,
                    edge_session_counter_w.clone(),
                ));
            }
        }
    });

    tokio::signal::ctrl_c().await.ok();
    Ok(())
}

#[cfg(not(feature = "dev-tls"))]
pub async fn run(listen: SocketAddr) -> Result<()> {
    let _ = listen;
    Err(anyhow::anyhow!(
        "dev-tls feature is required for tunneld_edge::run without configured certificates"
    ))
}

async fn handle_quic_conn(
    conn: Connection,
    origin_slot: Arc<Mutex<Option<Connection>>>,
    origin_routes: Arc<Mutex<Vec<OriginRoute>>>,
    sessions: Arc<Mutex<SessionTable>>,
    client_targets: Arc<Mutex<std::collections::HashMap<u64, (IpAddr, u16)>>>,
    client_counter: Arc<AtomicU64>,
    edge_session_counter: Arc<AtomicU64>,
) {
    let mut client_ids: Vec<u64> = Vec::new();
    let mut client_task_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    loop {
        match conn.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let frame = match read_frame(&mut recv).await {
                    Ok(f) => f,
                    Err(_) => continue,
                };
                let env: Envelope = match tunneld_proto::decode(&frame) {
                    Ok(e) => e,
                    Err(_) => continue,
                };
                match env.kind {
                    MessageKind::RegisterConnection => {
                        // origin registration
                        let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        if env.version < tunneld_proto::PROTOCOL_VERSION {
                            warn!(
                                version = env.version,
                                "origin protocol version below edge minimum"
                            );
                            continue;
                        }
                        if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
                            warn!(
                                min = reg.min_protocol_version,
                                "origin requires newer protocol than edge supports"
                            );
                            continue;
                        }
                        if tunneld_proto::validation::Validate::validate(&reg).is_err() {
                            warn!("origin registration rejected: invalid registration");
                            continue;
                        }
                        let resp = RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "local".into(),
                            remotely_managed: false,
                            sync_config: true,
                            capabilities: tunneld_proto::negotiate_capabilities(
                                reg.capabilities,
                                tunneld_proto::EDGE_CAPABILITIES,
                            ),
                            min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
                        };
                        let Ok(payload) = encode(&resp) else {
                            continue;
                        };
                        let resp_env =
                            Envelope::new(MessageKind::RegisterConnectionResponse, payload);
                        let Ok(bytes) = encode(&resp_env) else {
                            continue;
                        };
                        if write_frame(&mut send, &bytes).await.is_err() {
                            continue;
                        }
                        // store origin, closing any previous one
                        {
                            let mut slot = origin_slot.lock().await;
                            if let Some(prev) = slot.take() {
                                prev.close(0u32.into(), b"replaced");
                            }
                            *slot = Some(conn.clone());
                        }
                        // Clear stale mappings from any previous origin.
                        {
                            let mut t = sessions.lock().await;
                            t.sessions.clear();
                            t.client_sessions.clear();
                        }
                        // Clear stale L3 CIDR routes for this connection.
                        {
                            let cid = conn.stable_id();
                            let mut routes = origin_routes.lock().await;
                            routes.retain(|(_, _, c)| c.stable_id() != cid);
                        }
                        // spawn origin datagram recv loop
                        let origin_slot2 = origin_slot.clone();
                        let origin_routes2 = origin_routes.clone();
                        let sessions2 = sessions.clone();
                        let conn2 = conn.clone();
                        let conn_id = conn.stable_id();
                        tokio::spawn(async move {
                            origin_recv_loop(conn2.clone(), sessions2.clone()).await;
                            let mut slot = origin_slot2.lock().await;
                            if slot.as_ref().map(|c| c.stable_id()) == Some(conn_id) {
                                *slot = None;
                                // Clear stale session state on origin disconnect.
                                let mut table = sessions2.lock().await;
                                table.sessions.clear();
                                table.client_sessions.clear();
                            }
                            // Remove L3 routes for this connection.
                            let mut routes = origin_routes2.lock().await;
                            routes.retain(|(_, _, c)| c.stable_id() != conn_id);
                        });
                        info!("origin registered");
                    }
                    MessageKind::Heartbeat => {
                        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                        if let Ok(bytes) = encode(&ack) {
                            let _ = write_frame(&mut send, &bytes).await;
                        }
                        let _ = send.finish();
                        continue;
                    }
                    MessageKind::SendLocalConfiguration => {
                        if let Ok(slc) = tunneld_proto::decode::<
                            tunneld_proto::SendLocalConfiguration,
                        >(&env.payload)
                        {
                            // no admin registry in this path; log only
                            tracing::debug!(
                                config_hash = slc.config_hash,
                                "received local configuration"
                            );
                        }
                        let _ = send.finish();
                        continue;
                    }
                    MessageKind::L3Register => {
                        let reg: L3Register = match tunneld_proto::decode(&env.payload) {
                            Ok(r) => r,
                            Err(_) => {
                                let _ = send.finish();
                                continue;
                            }
                        };
                        let ip = if reg.client_ip.len() == 4 {
                            IpAddr::V4(std::net::Ipv4Addr::new(
                                reg.client_ip[0],
                                reg.client_ip[1],
                                reg.client_ip[2],
                                reg.client_ip[3],
                            ))
                        } else if reg.client_ip.len() == 16 {
                            let mut arr = [0u8; 16];
                            arr.copy_from_slice(&reg.client_ip);
                            IpAddr::V6(std::net::Ipv6Addr::from(arr))
                        } else {
                            let _ = send.finish();
                            continue;
                        };
                        let max_prefix: u8 = if ip.is_ipv4() { 32 } else { 128 };
                        if reg.prefix_len > max_prefix {
                            let ack = L3RegisterAck {
                                ok: false,
                                assigned_ip: reg.client_ip.clone(),
                                gateway_ip: reg.client_ip.clone(),
                                prefix_len: reg.prefix_len,
                                error: Some("invalid prefix length".into()),
                            };
                            if let Ok(payload) = encode(&ack) {
                                let env = Envelope::new(MessageKind::L3RegisterAck, payload);
                                if let Ok(bytes) = encode(&env) {
                                    let _ = write_frame(&mut send, &bytes).await;
                                }
                            }
                            let _ = send.finish();
                            continue;
                        }
                        // Remove any previous routes for this connection.
                        {
                            let cid = conn.stable_id();
                            let mut routes = origin_routes.lock().await;
                            routes.retain(|(_, _, c)| c.stable_id() != cid);
                            let net = tunneld_core::route::mask_address(ip, reg.prefix_len);
                            routes.push((net, reg.prefix_len, conn.clone()));
                        }
                        let ack = L3RegisterAck {
                            ok: true,
                            assigned_ip: reg.client_ip.clone(),
                            gateway_ip: reg.client_ip.clone(),
                            prefix_len: reg.prefix_len,
                            error: None,
                        };
                        if let Ok(payload) = encode(&ack) {
                            let env = Envelope::new(MessageKind::L3RegisterAck, payload);
                            if let Ok(bytes) = encode(&env) {
                                let _ = write_frame(&mut send, &bytes).await;
                            }
                        }
                        let _ = send.finish();
                        continue;
                    }
                    MessageKind::ClientOpen => {
                        let co: ClientOpen = match tunneld_proto::decode(&env.payload) {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        let cid = client_counter.fetch_add(1, Ordering::Relaxed);
                        client_ids.push(cid);
                        let target = co.target.clone();
                        let resolved = match tokio::task::spawn_blocking(move || {
                            resolve_target(&target)
                        })
                        .await
                        {
                            Ok(r) => r,
                            Err(e) => {
                                warn!(%e, "resolve_target task failed");
                                (IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80)
                            }
                        };
                        client_targets.lock().await.insert(cid, resolved);
                        let ack = ClientOpenAck {
                            ok: true,
                            error: None,
                        };
                        let Ok(payload) = encode(&ack) else {
                            continue;
                        };
                        let ack_env = Envelope::new(MessageKind::ClientOpenAck, payload);
                        let Ok(bytes) = encode(&ack_env) else {
                            continue;
                        };
                        if write_frame(&mut send, &bytes).await.is_err() {
                            continue;
                        }
                        // spawn client->origin forwarder
                        let origin_slot = origin_slot.clone();
                        let origin_routes = origin_routes.clone();
                        let sessions = sessions.clone();
                        let client_targets = client_targets.clone();
                        let conn_c = conn.clone();
                        let edge_session_counter = edge_session_counter.clone();
                        let handle = tokio::spawn(async move {
                            client_recv_loop_quic(
                                conn_c,
                                cid,
                                origin_slot,
                                origin_routes,
                                sessions,
                                client_targets,
                                edge_session_counter,
                            )
                            .await;
                        });
                        client_task_handles.push(handle);
                    }
                    _ => {}
                }
            }
            Err(e) => {
                warn!(%e, "accept_bi ended");
                break;
            }
        }
    }
    for h in client_task_handles {
        h.abort();
    }
    // cleanup client sessions for all clients on this connection
    for cid in &client_ids {
        cleanup_client(*cid, origin_slot.clone(), sessions.clone()).await;
    }
}

async fn origin_recv_loop(conn: Connection, sessions: Arc<Mutex<SessionTable>>) {
    loop {
        match conn.read_datagram().await {
            Ok(data) => {
                if data.len() > MAX_DATAGRAM {
                    drop_oversized();
                    continue;
                }
                if let Some((edge_sid, payload)) = decode_datagram(&data) {
                    if edge_sid == 0 {
                        // L3 raw IP forwarding to all connected clients.
                        let clients: Vec<ClientSink> = {
                            let mut out = Vec::new();
                            for entry in sessions.lock().await.sessions.values() {
                                out.push(entry.client.clone());
                            }
                            out
                        };
                        let frame = encode_datagram(0, payload);
                        for c in clients {
                            if let Err(()) = c.send_datagram(Bytes::from(frame.clone())).await {
                                warn!("failed to forward L3 datagram to client");
                            }
                        }
                        continue;
                    }
                    let entry = sessions.lock().await.sessions.get(&edge_sid).cloned();
                    if let Some(entry) = entry {
                        let frame = encode_datagram(entry.client_sid, payload);
                        if frame.len() <= MAX_DATAGRAM {
                            if let Err(()) = entry.client.send_datagram(Bytes::from(frame)).await {
                                warn!(
                                    client_sid = entry.client_sid,
                                    "failed to forward datagram to client"
                                );
                            }
                        } else {
                            drop_oversized();
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
}

async fn client_recv_loop_quic(
    conn: Connection,
    cid: u64,
    origin_slot: Arc<Mutex<Option<Connection>>>,
    origin_routes: Arc<Mutex<Vec<OriginRoute>>>,
    sessions: Arc<Mutex<SessionTable>>,
    client_targets: Arc<Mutex<std::collections::HashMap<u64, (IpAddr, u16)>>>,
    edge_session_counter: Arc<AtomicU64>,
) {
    loop {
        match conn.read_datagram().await {
            Ok(data) => {
                if data.len() > MAX_DATAGRAM {
                    drop_oversized();
                    continue;
                }
                let Some((client_sid, payload)) = decode_datagram(&data) else {
                    continue;
                };
                if client_sid == 0 {
                    // L3 forwarding to the origin whose announced CIDR contains
                    // the destination of the inner IP packet.
                    let dst = parse_l3_destination(payload);
                    let origin_conn =
                        select_origin_connection(&origin_slot, &origin_routes, dst).await;
                    if let Some(oc) = origin_conn {
                        let frame = encode_datagram(0, payload);
                        if let Err(e) = oc.send_datagram(Bytes::from(frame)) {
                            warn!(%e, "failed to forward L3 datagram to origin");
                        }
                    }
                    continue;
                }
                // already mapped?
                // Atomic lookup + reservation.
                let (existing, reserved) = {
                    let mut table = sessions.lock().await;
                    let e = table.client_sessions.get(&(cid, client_sid)).copied();
                    let mut r = false;
                    if e.is_none() {
                        table.client_sessions.insert((cid, client_sid), None);
                        r = true;
                    }
                    (e, r)
                };
                let mut edge_sid: Option<u64> = None;
                if let Some(Some(rsid)) = existing {
                    edge_sid = Some(rsid);
                } else if existing == Some(None) {
                    // registration in progress; drop this datagram
                } else if reserved {
                    let (ip, port) = client_targets
                        .lock()
                        .await
                        .get(&cid)
                        .copied()
                        .unwrap_or((IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80));
                    let origin_conn = origin_slot.lock().await.clone();
                    let mut registered = false;
                    let mut new_rsid = 0u64;
                    if let Some(oc) = origin_conn {
                        if let Ok((mut s, mut r)) = oc.open_bi().await {
                            new_rsid = edge_session_counter.fetch_add(1, Ordering::Relaxed) + 1;
                            let reg = RegisterDatagramSession {
                                session_id: new_rsid,
                                dst_ip: ip_bytes(ip),
                                dst_port: port,
                                close_after_idle_ms: 30000,
                            };
                            let env_bytes = encode(&reg).ok().and_then(|p| {
                                let env = Envelope::new(MessageKind::RegisterDatagramSession, p);
                                encode(&env).ok()
                            });
                            if let Some(bytes) = env_bytes {
                                if write_frame(&mut s, &bytes).await.is_ok() {
                                    if let Ok(frame) = read_frame(&mut r).await {
                                        if let Ok(resp_env) =
                                            tunneld_proto::decode::<Envelope>(&frame)
                                        {
                                            if let Ok(resp) = tunneld_proto::decode::<
                                                RegisterDatagramSessionResponse,
                                            >(
                                                &resp_env.payload
                                            ) {
                                                registered = resp.ok;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if registered {
                        let mut table = sessions.lock().await;
                        match table.client_sessions.get(&(cid, client_sid)).copied() {
                            Some(None) => {
                                table
                                    .client_sessions
                                    .insert((cid, client_sid), Some(new_rsid));
                                table.sessions.insert(
                                    new_rsid,
                                    SessionEntry {
                                        client: ClientSink::Quic(conn.clone()),
                                        client_sid,
                                    },
                                );
                                edge_sid = Some(new_rsid);
                            }
                            Some(Some(rsid)) => {
                                if new_rsid != 0 && new_rsid != rsid {
                                    let origin_conn = origin_slot.lock().await.clone();
                                    if let Some(oc) = origin_conn {
                                        let oc = oc.clone();
                                        let sid = new_rsid;
                                        tokio::spawn(async move {
                                            if let Ok((mut s, mut r)) = oc.open_bi().await {
                                                let req = UnregisterDatagramSession {
                                                    session_id: sid,
                                                    message: "registration race".into(),
                                                };
                                                if let Ok(payload) = encode(&req) {
                                                    let env = Envelope::new(
                                                        MessageKind::UnregisterDatagramSession,
                                                        payload,
                                                    );
                                                    if let Ok(bytes) = encode(&env) {
                                                        let _ = write_frame(&mut s, &bytes).await;
                                                        let _ = read_frame(&mut r).await;
                                                    }
                                                }
                                            }
                                        });
                                    }
                                }
                                edge_sid = Some(rsid);
                            }
                            None => {
                                table
                                    .client_sessions
                                    .insert((cid, client_sid), Some(new_rsid));
                                table.sessions.insert(
                                    new_rsid,
                                    SessionEntry {
                                        client: ClientSink::Quic(conn.clone()),
                                        client_sid,
                                    },
                                );
                                edge_sid = Some(new_rsid);
                            }
                        }
                    } else {
                        sessions
                            .lock()
                            .await
                            .client_sessions
                            .remove(&(cid, client_sid));
                        warn!(
                            session_id = client_sid,
                            "datagram session registration failed"
                        );
                    }
                }
                if let Some(rsid) = edge_sid {
                    let frame = encode_datagram(rsid, payload);
                    if frame.len() <= MAX_DATAGRAM {
                        let origin_conn = origin_slot.lock().await.clone();
                        if let Some(oc) = origin_conn {
                            if let Err(e) = oc.send_datagram(Bytes::from(frame)) {
                                debug!(%e, "failed to send datagram");
                            }
                        }
                    } else {
                        drop_oversized();
                    }
                }
            }
            Err(_) => break,
        }
    }
}

async fn handle_ws_conn(
    stream: tokio::net::TcpStream,
    origin_slot: Arc<Mutex<Option<Connection>>>,
    origin_routes: Arc<Mutex<Vec<OriginRoute>>>,
    sessions: Arc<Mutex<SessionTable>>,
    client_targets: Arc<Mutex<std::collections::HashMap<u64, (IpAddr, u16)>>>,
    client_counter: Arc<AtomicU64>,
    edge_session_counter: Arc<AtomicU64>,
) {
    use tokio_tungstenite::accept_async;
    let ws = match accept_async(stream).await {
        Ok(w) => w,
        Err(_) => return,
    };
    use futures_util::{SinkExt, StreamExt};
    let (mut write, mut read) = ws.split();
    // first message ClientOpen
    let mut handshake_ok = false;
    let cid = client_counter.fetch_add(1, Ordering::Relaxed);
    if let Some(Ok(Message::Binary(bin))) = read.next().await {
        if let Ok(env) = tunneld_proto::decode::<Envelope>(&bin) {
            if env.kind == MessageKind::ClientOpen {
                if let Ok(co) = tunneld_proto::decode::<ClientOpen>(&env.payload) {
                    let t = co.target.clone();
                    let resolved =
                        match tokio::task::spawn_blocking(move || resolve_target(&t)).await {
                            Ok(r) => r,
                            Err(e) => {
                                warn!(%e, "resolve_target task failed");
                                (IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80)
                            }
                        };
                    client_targets.lock().await.insert(cid, resolved);
                    let ack = ClientOpenAck {
                        ok: true,
                        error: None,
                    };
                    if let Ok(payload) = encode(&ack) {
                        let ack_env = Envelope::new(MessageKind::ClientOpenAck, payload);
                        if let Ok(bytes) = encode(&ack_env) {
                            let _ = write.send(Message::Binary(bytes)).await;
                        }
                    }
                    handshake_ok = true;
                }
            }
        }
    }
    if !handshake_ok {
        return;
    }
    // channel for origin->client
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(256);
    let sink = ClientSink::Ws(tx);
    // writer task
    let mut write = write;
    let writer_handle = tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            let _ = write.send(Message::Binary(data.to_vec())).await;
        }
    });

    // read loop
    while let Some(Ok(msg)) = read.next().await {
        if let Message::Binary(bin) = msg {
            // if it's a datagram frame
            if let Some((client_sid, payload)) = decode_datagram(&bin) {
                if client_sid == 0 {
                    let dst = parse_l3_destination(payload);
                    let origin_conn =
                        select_origin_connection(&origin_slot, &origin_routes, dst).await;
                    if let Some(oc) = origin_conn {
                        let frame = encode_datagram(0, payload);
                        if let Err(e) = oc.send_datagram(Bytes::from(frame)) {
                            warn!(%e, "failed to forward L3 datagram to origin");
                        }
                    }
                    continue;
                }
                let (existing, reserved) = {
                    let mut table = sessions.lock().await;
                    let e = table.client_sessions.get(&(cid, client_sid)).copied();
                    let mut r = false;
                    if e.is_none() {
                        table.client_sessions.insert((cid, client_sid), None);
                        r = true;
                    }
                    (e, r)
                };
                let mut edge_sid: Option<u64> = None;
                if let Some(Some(rsid)) = existing {
                    edge_sid = Some(rsid);
                } else if existing == Some(None) {
                    // registration in progress; drop this datagram
                } else if reserved {
                    let (ip, port) = client_targets
                        .lock()
                        .await
                        .get(&cid)
                        .copied()
                        .unwrap_or((IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80));
                    let origin_conn = origin_slot.lock().await.clone();
                    let mut registered = false;
                    let mut new_rsid = 0u64;
                    if let Some(oc) = origin_conn {
                        if let Ok((mut s, mut r)) = oc.open_bi().await {
                            new_rsid = edge_session_counter.fetch_add(1, Ordering::Relaxed) + 1;
                            let reg = RegisterDatagramSession {
                                session_id: new_rsid,
                                dst_ip: ip_bytes(ip),
                                dst_port: port,
                                close_after_idle_ms: 30000,
                            };
                            let env_bytes = encode(&reg).ok().and_then(|p| {
                                let env = Envelope::new(MessageKind::RegisterDatagramSession, p);
                                encode(&env).ok()
                            });
                            if let Some(bytes) = env_bytes {
                                if write_frame(&mut s, &bytes).await.is_ok() {
                                    if let Ok(frame) = read_frame(&mut r).await {
                                        if let Ok(resp_env) =
                                            tunneld_proto::decode::<Envelope>(&frame)
                                        {
                                            if let Ok(resp) = tunneld_proto::decode::<
                                                RegisterDatagramSessionResponse,
                                            >(
                                                &resp_env.payload
                                            ) {
                                                registered = resp.ok;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if registered {
                        let mut table = sessions.lock().await;
                        match table.client_sessions.get(&(cid, client_sid)).copied() {
                            Some(None) => {
                                table
                                    .client_sessions
                                    .insert((cid, client_sid), Some(new_rsid));
                                table.sessions.insert(
                                    new_rsid,
                                    SessionEntry {
                                        client: sink.clone(),
                                        client_sid,
                                    },
                                );
                                edge_sid = Some(new_rsid);
                            }
                            Some(Some(rsid)) => {
                                if new_rsid != 0 && new_rsid != rsid {
                                    let origin_conn = origin_slot.lock().await.clone();
                                    if let Some(oc) = origin_conn {
                                        let oc = oc.clone();
                                        let sid = new_rsid;
                                        tokio::spawn(async move {
                                            if let Ok((mut s, mut r)) = oc.open_bi().await {
                                                let req = UnregisterDatagramSession {
                                                    session_id: sid,
                                                    message: "registration race".into(),
                                                };
                                                if let Ok(payload) = encode(&req) {
                                                    let env = Envelope::new(
                                                        MessageKind::UnregisterDatagramSession,
                                                        payload,
                                                    );
                                                    if let Ok(bytes) = encode(&env) {
                                                        let _ = write_frame(&mut s, &bytes).await;
                                                        let _ = read_frame(&mut r).await;
                                                    }
                                                }
                                            }
                                        });
                                    }
                                }
                                edge_sid = Some(rsid);
                            }
                            None => {
                                table
                                    .client_sessions
                                    .insert((cid, client_sid), Some(new_rsid));
                                table.sessions.insert(
                                    new_rsid,
                                    SessionEntry {
                                        client: sink.clone(),
                                        client_sid,
                                    },
                                );
                                edge_sid = Some(new_rsid);
                            }
                        }
                    } else {
                        sessions
                            .lock()
                            .await
                            .client_sessions
                            .remove(&(cid, client_sid));
                        warn!(
                            session_id = client_sid,
                            "datagram session registration failed"
                        );
                    }
                }
                if let Some(rsid) = edge_sid {
                    let frame = encode_datagram(rsid, payload);
                    if frame.len() <= MAX_DATAGRAM {
                        let origin_conn = origin_slot.lock().await.clone();
                        if let Some(oc) = origin_conn {
                            if let Err(e) = oc.send_datagram(Bytes::from(frame)) {
                                debug!(%e, "failed to send datagram");
                            }
                        }
                    } else {
                        drop_oversized();
                    }
                }
            }
        }
    }
    writer_handle.abort();
    cleanup_client(cid, origin_slot.clone(), sessions.clone()).await;
}

async fn cleanup_client(
    cid: u64,
    origin_slot: Arc<Mutex<Option<Connection>>>,
    sessions: Arc<Mutex<SessionTable>>,
) {
    let edge_sids: Vec<u64> = {
        let mut table = sessions.lock().await;
        let keys: Vec<(u64, u64)> = table
            .client_sessions
            .keys()
            .filter(|(c, _)| *c == cid)
            .cloned()
            .collect();
        let mut sids = Vec::new();
        for k in keys {
            if let Some(Some(rsid)) = table.client_sessions.remove(&k) {
                table.sessions.remove(&rsid);
                sids.push(rsid);
            } else {
                table.client_sessions.remove(&k);
            }
        }
        sids
    };
    let origin_conn = origin_slot.lock().await.clone();
    if let Some(oc) = origin_conn {
        let mut handles = Vec::new();
        for rsid in edge_sids {
            let oc = oc.clone();
            let handle = tokio::spawn(async move {
                if let Ok((mut s, mut r)) = oc.open_bi().await {
                    let req = UnregisterDatagramSession {
                        session_id: rsid,
                        message: "client disconnect".into(),
                    };
                    if let Ok(payload) = encode(&req) {
                        let env = Envelope::new(MessageKind::UnregisterDatagramSession, payload);
                        if let Ok(bytes) = encode(&env) {
                            let _ = write_frame(&mut s, &bytes).await;
                            let _ = read_frame(&mut r).await;
                        }
                    }
                }
            });
            handles.push(handle);
        }
        for h in handles {
            let _ = h.await;
        }
    } else {
        debug!("no origin connection; skipping unregistration");
    }
}

fn drop_oversized() {
    warn!("dropped oversized datagram");
    tunneld_core::metrics::datagram_drop("oversized");
}

fn resolve_target(target: &str) -> (IpAddr, u16) {
    // Try direct SocketAddr parse first (handles bracketed IPv6).
    if let Ok(sa) = target.parse::<SocketAddr>() {
        return (sa.ip(), sa.port());
    }

    // Bracketed IPv6 literal: [::1]:port or [::1]
    if let Some(rest) = target.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let host = &rest[..idx];
            let port_part = rest[idx + 1..].trim_start_matches(':');
            let port: u16 = if port_part.is_empty() {
                80
            } else {
                port_part.parse().unwrap_or(80)
            };
            if let Ok(ip) = host.parse::<IpAddr>() {
                return (ip, port);
            }
            let ip = host.parse::<IpAddr>().unwrap_or_else(|_| {
                (host, port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut it| it.next())
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            });
            return (ip, port);
        }
    }

    // host:port (IPv4 or hostname), split at the last colon only if host has no colon.
    if let Some((host, port_str)) = target.rsplit_once(':') {
        if !host.contains(':') {
            let port: u16 = port_str.parse().unwrap_or(80);
            let ip = host.parse::<IpAddr>().unwrap_or_else(|_| {
                (host, port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut it| it.next())
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            });
            return (ip, port);
        }
    }

    // Bare host without port.
    let host = target;
    let port = 80u16;
    let ip = host.parse::<IpAddr>().unwrap_or_else(|_| {
        (host, port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    });
    (ip, port)
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

const MAX_FRAME_SIZE_EDGE: usize = 64 * 1024;

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut lenbuf = [0u8; 4];
    recv.read_exact(&mut lenbuf).await?;
    let len = u32::from_be_bytes(lenbuf) as usize;
    if len > MAX_FRAME_SIZE_EDGE {
        return Err(anyhow::anyhow!(
            "frame too large: {} > {}",
            len,
            MAX_FRAME_SIZE_EDGE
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

// expose read/write? no

#[cfg(feature = "compat")]
pub mod admin;
#[cfg(not(feature = "compat"))]
mod admin;
#[cfg(feature = "compat")]
pub use admin as management;
#[cfg(feature = "compat")]
pub use admin as admin_api;
#[cfg(feature = "compat")]
pub use admin::*;
pub use error as errors;

// Re-export core hardening primitives for convenience.
pub use tunneld_core::backpressure;
pub use tunneld_core::circuit_breaker;
pub use tunneld_core::drain;
pub use tunneld_core::reconnect;

// Re-export k8s controller types at crate root for convenience.
#[cfg(feature = "compat")]
pub use k8s::*;

fn parse_l3_destination(payload: &[u8]) -> Option<IpAddr> {
    // payload may be an encoded L3Packet or a raw IP packet.
    if let Ok(lp) = decode::<L3Packet>(payload) {
        if let Ok(pkt) = tunneld_proto::packet::IpPacket::parse(&lp.bytes) {
            return Some(pkt.dst());
        }
    }
    if let Ok(pkt) = tunneld_proto::packet::IpPacket::parse(payload) {
        return Some(pkt.dst());
    }
    None
}

async fn select_origin_connection(
    origin_slot: &Arc<Mutex<Option<Connection>>>,
    origin_routes: &Arc<Mutex<Vec<OriginRoute>>>,
    dst: Option<IpAddr>,
) -> Option<Connection> {
    if let Some(dst) = dst {
        let routes = origin_routes.lock().await;
        // longest prefix match
        let mut best: Option<(u8, Connection)> = None;
        for (net, prefix, conn) in routes.iter() {
            if tunneld_core::route::contains(*net, *prefix, dst) {
                match best {
                    Some((best_p, _)) if *prefix > best_p => {
                        best = Some((*prefix, conn.clone()));
                    }
                    None => best = Some((*prefix, conn.clone())),
                    _ => {}
                }
            }
        }
        if let Some((_, c)) = best {
            return Some(c);
        }
    }
    origin_slot.lock().await.clone()
}
