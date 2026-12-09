use crate::registry::{RelayState, transport_from_conn};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use quinn::crypto::rustls::QuicServerConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse};
use futures::{SinkExt, StreamExt};
use tokio_util::codec::Framed;
use tunneld_proto::framing::FrameCodec;

#[derive(Clone)]
pub struct RelayConfig {
    pub quic_listen: SocketAddr,
    pub eyeball_listen: SocketAddr,
}

pub async fn run_relay(config: RelayConfig, state: Arc<RelayState>) -> anyhow::Result<()> {
    if let Ok(secret) = std::env::var("TUNNELD_TUNNEL_SECRET") {
        if let Ok(mut guard) = state.tunnel_secret_hash.lock() {
            *guard = Some(tunneld_core::auth::hash_secret(secret.as_bytes()));
        }
    }
    tracing::info!(allowlist_size = state.hostname_to_tunnel.len(), "relay starting");
    let state_quic = state.clone();
    let quic_handle = tokio::spawn(run_quic_listener(config.quic_listen, state_quic));
    let state_eye = state.clone();
    let eyeball_handle = tokio::spawn(crate::eyeball::run_eyeball_listener(config.eyeball_listen, state_eye));
    let (qr, er) = tokio::join!(quic_handle, eyeball_handle);
    if let Err(e) = qr {
        tracing::error!(%e, "quic listener task panicked");
        return Err(anyhow::anyhow!("quic listener task panicked: {e}"));
    }
    if let Ok(Err(e)) = qr {
        tracing::error!(%e, "quic listener failed");
        return Err(e);
    }
    if let Err(e) = er {
        tracing::error!(%e, "eyeball listener task panicked");
        return Err(anyhow::anyhow!("eyeball listener task panicked: {e}"));
    }
    if let Ok(Err(e)) = er {
        tracing::error!(%e, "eyeball listener failed");
        return Err(e);
    }
    Ok(())
}

async fn run_quic_listener(listen: SocketAddr, state: Arc<RelayState>) -> anyhow::Result<()> {
    let server_config = tunneld_core::tls::dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())
        .map_err(|e| anyhow::anyhow!("build quic server config: {e}"))?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, listen)
        .map_err(|e| anyhow::anyhow!("bind quic endpoint: {e}"))?;
    loop {
        match endpoint.accept().await {
            Some(incoming) => match incoming.await {
                Ok(conn) => {
                    let state = state.clone();
                    tokio::spawn(handle_origin_conn(conn, state));
                }
                Err(e) => {
                    tracing::warn!(%e, "incoming connection failed");
                }
            },
            None => break,
        }
    }
    Ok(())
}

async fn handle_origin_conn(conn: quinn::Connection, state: Arc<RelayState>) {
    let transport = transport_from_conn(conn.clone());
    // accept registration stream
    let (stream, _) = match transport.accept_bi().await {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut framed = Framed::new(stream, FrameCodec::new());
    // read one envelope
    let env: Envelope = match framed.next().await {
        Some(Ok(b)) => match tunneld_proto::decode(&b) { Ok(e) => e, Err(_) => return },
        _ => return,
    };
    if env.kind != MessageKind::RegisterConnection { return; }
    let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(_) => return,
    };
    // ownership: tunnel must be present in the configured allowlist.
    // An empty allowlist admits nothing (no implicit allow-all).
    let allowed = !state.hostname_to_tunnel.is_empty()
        && state.hostname_to_tunnel.iter().any(|e| *e.value() == reg.tunnel_id);
    if !allowed {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: not in allowlist");
        return;
    }

    // Validate the tunnel secret when one is configured.
    let expected_hash = state.tunnel_secret_hash.lock().ok().and_then(|g| *g);
    if let Some(expected) = expected_hash {
        if !tunneld_core::auth::verify_secret(&reg.auth.tunnel_secret, &expected) {
            tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: bad secret");
            return;
        }
    }
    state.connections.insert(reg.tunnel_id, transport.clone());
    let resp = RegisterConnectionResponse {
        conn_uuid: [0u8; 16],
        location: "local".into(),
        remotely_managed: false,
        sync_config: true,
    };
    let resp_payload = match tunneld_proto::encode(&resp) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(%e, "encode register response");
            return;
        }
    };
    let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
    let bytes = match tunneld_proto::encode(&resp_env) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(%e, "encode register response envelope");
            return;
        }
    };
    if let Err(e) = framed.send(bytes::Bytes::from(bytes)).await {
        tracing::error!(%e, "send register response");
    }
    let _ = framed.flush().await;
    // keep connection alive
    conn.closed().await;
    // Only evict if this connection is still the registered one, so a
    // re-registered tunnel is not dropped by stale cleanup.
    state.connections.remove_if(&reg.tunnel_id, |_, v| {
        std::sync::Arc::ptr_eq(v, &transport)
    });
}
