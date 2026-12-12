use crate::registry::{ActiveConn, EdgeRegistry};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tunneld_proto::{
    self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    SendLocalConfiguration, UnregisterConnection, UpdateConfiguration, UpdateConfigurationResponse,
};

pub struct EdgeServer {
    pub listen: SocketAddr,
    pub registry: Arc<EdgeRegistry>,
}

impl EdgeServer {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            registry: Arc::new(EdgeRegistry::new()),
        }
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        #[cfg(not(feature = "dev-tls"))]
        {
            return Err(anyhow::anyhow!(
                "dev-tls feature is required for EdgeServer::run without configured certificates"
            ));
        }
        #[cfg(feature = "dev-tls")]
        {
            let server_config = tunneld_core::tls::dev_server_config();
            let quic_server_config =
                quinn::crypto::rustls::QuicServerConfig::try_from(server_config.as_ref().clone())?;
            let server_config =
                quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
            let endpoint = quinn::Endpoint::server(server_config, self.listen)?;
            tracing::info!(%self.listen, "edge listening (QUIC)");
            while let Some(conn) = endpoint.accept().await {
                let conn = match conn.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(%e);
                        continue;
                    }
                };
                let registry = self.registry.clone();
                tokio::spawn(async move {
                    handle_origin_conn(conn, registry).await;
                });
            }
            Ok(())
        }
    }
}

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let env: Envelope = tunneld_proto::decode(&payload)?;
    Ok(env)
}

async fn write_frame(send: &mut quinn::SendStream, env: &Envelope) -> anyhow::Result<()> {
    let bytes = tunneld_proto::encode(env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

async fn handle_origin_conn(conn: quinn::Connection, registry: Arc<EdgeRegistry>) {
    let (mut send, mut recv) = match conn.accept_bi().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%e, "accept_bi");
            return;
        }
    };
    let env: Envelope = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(%e, "read reg");
            return;
        }
    };
    if env.kind != MessageKind::RegisterConnection {
        tracing::warn!("unexpected first message");
        return;
    }
    let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%e, "decode reg");
            return;
        }
    };
    if registry.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return;
    }
    let uuid = reg.tunnel_id;
    if registry.is_tunnel_draining(uuid) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return;
    }
    if env.version < tunneld_proto::PROTOCOL_VERSION {
        tracing::warn!(
            version = env.version,
            "origin protocol version below edge minimum"
        );
        return;
    }
    if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
        tracing::warn!(
            min = reg.min_protocol_version,
            "origin requires newer protocol than edge supports"
        );
        return;
    }
    if tunneld_proto::validation::Validate::validate(&reg).is_err() {
        tracing::warn!("origin registration rejected: invalid registration");
        return;
    }
    // preserve the full derived tunnel id; do not overwrite bytes with conn_index
    let active = ActiveConn::new(uuid, reg.conn_index).with_connection(conn.clone());
    registry.register(active);
    tracing::info!(conn_index = reg.conn_index, "registered origin");

    // All origins registered with this edge are remotely managed by it.
    let resp = RegisterConnectionResponse {
        conn_uuid: uuid,
        location: "local".into(),
        remotely_managed: true,
        sync_config: true,
        capabilities: tunneld_proto::negotiate_capabilities(
            reg.capabilities,
            tunneld_proto::EDGE_CAPABILITIES,
        ),
        min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
    };
    if let Ok(bytes) = tunneld_proto::encode(&resp) {
        let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, bytes);
        let _ = write_frame(&mut send, &resp_env).await;
    }

    // keep handling streams until connection closes
    loop {
        match conn.accept_bi().await {
            Ok((mut s, mut r)) => {
                let env = match read_frame(&mut r).await {
                    Ok(e) => e,
                    Err(_) => {
                        let _ = s.finish();
                        continue;
                    }
                };
                match env.kind {
                    MessageKind::UnregisterConnection => {
                        let uuid = if let Ok(u) =
                            tunneld_proto::decode::<UnregisterConnection>(&env.payload)
                        {
                            u.conn_uuid
                        } else {
                            uuid
                        };
                        registry.unregister_connection(uuid, "remote");
                        registry.remove_drained();
                        let _ = s.finish();
                    }
                    MessageKind::Heartbeat => {
                        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                        let _ = write_frame(&mut s, &ack).await;
                    }
                    MessageKind::HeartbeatAck => {
                        let _ = s.finish();
                    }
                    MessageKind::SendLocalConfiguration => {
                        // EdgeRegistry no longer retains local configuration; the
                        // keyed admin registry is the source of truth. This simple
                        // server path has no tunnel id in scope, so it does not
                        // store config.
                        let _ = tunneld_proto::decode::<SendLocalConfiguration>(&env.payload);
                        let _ = s.finish();
                    }
                    _ => {
                        let _ = s.finish();
                    }
                }
            }
            Err(_) => break,
        }
    }

    registry.mark_draining(uuid);
    registry.remove_drained();
}

// push config helper
pub async fn push_config(
    conn: &quinn::Connection,
    cfg: &UpdateConfiguration,
) -> anyhow::Result<UpdateConfigurationResponse> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let env = Envelope::new(
        MessageKind::UpdateConfiguration,
        tunneld_proto::encode(cfg)?,
    );
    write_frame(&mut send, &env).await?;
    // read response
    let resp_env = read_frame_quinn_recv(&mut recv).await?;
    if resp_env.kind == MessageKind::UpdateConfigurationResponse {
        let r: UpdateConfigurationResponse = tunneld_proto::decode(&resp_env.payload)?;
        Ok(r)
    } else {
        Ok(UpdateConfigurationResponse {
            latest_applied_version: 0,
            err: Some("unexpected".into()),
        })
    }
}

async fn read_frame_quinn_recv(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    read_frame(recv).await
}

// --- http-proxy edge (EdgeConfig / run_edge / eyeball) ---

use crate::registry::{transport_from_conn, EdgeState};
use futures::{SinkExt, StreamExt};
use quinn::crypto::rustls::QuicServerConfig;
use tokio_util::codec::Framed;
use tunneld_proto::framing::FrameCodec;

#[derive(Clone)]
pub struct EdgeConfig {
    pub quic_listen: SocketAddr,
    pub eyeball_listen: SocketAddr,
    /// Explicit Zero Trust access token (will be hashed). Takes precedence over
    /// `access_token_hash` when both are set.
    pub access_token: Option<String>,
    /// Pre-hashed Zero Trust access token (Argon2id PHC or legacy hex).
    pub access_token_hash: Option<String>,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            quic_listen: "127.0.0.1:0".parse().unwrap(),
            eyeball_listen: "127.0.0.1:0".parse().unwrap(),
            access_token: None,
            access_token_hash: None,
        }
    }
}

pub async fn run_edge(config: EdgeConfig, state: Arc<EdgeState>) -> anyhow::Result<()> {
    if let Ok(secret) = std::env::var("TUNNELD_TUNNEL_SECRET") {
        if let Ok(mut guard) = state.tunnel_secret_hash_str.lock() {
            match tunneld_core::auth::hash_secret_argon2(secret.as_bytes()) {
                Ok(h) => *guard = Some(h),
                Err(e) => tracing::error!(%e, "failed to hash tunnel secret"),
            }
        }
    }
    // Zero Trust access token: prefer an explicit token (hash it), otherwise
    // use a provided hash. Check config first, then env.
    //
    // When an explicit config token is provided but hashing fails, do not
    // silently fall back to environment values; surface the misconfiguration.
    let explicit_config = config.access_token.is_some() || config.access_token_hash.is_some();
    let mut access_hash: Option<String> = None;
    if let Some(token) = &config.access_token {
        match tunneld_core::auth::hash_secret_argon2(token.as_bytes()) {
            Ok(h) => access_hash = Some(h),
            Err(e) => {
                tracing::error!(%e, "failed to hash access token");
                return Err(anyhow::anyhow!(
                    "failed to hash configured access token: {e}"
                ));
            }
        }
    } else if let Some(hash) = &config.access_token_hash {
        access_hash = Some(hash.clone());
    }
    if access_hash.is_none() && !explicit_config {
        // Prefer a pre-hashed value (e.g. resolved by the CLI) over a plain
        // token so a stale TUNNELD_ACCESS_TOKEN cannot shadow it.
        if let Ok(hash) = std::env::var("TUNNELD_ACCESS_TOKEN_HASH") {
            access_hash = Some(hash);
        } else if let Ok(secret) = std::env::var("TUNNELD_ACCESS_TOKEN") {
            match tunneld_core::auth::hash_secret_argon2(secret.as_bytes()) {
                Ok(h) => access_hash = Some(h),
                Err(e) => {
                    tracing::error!(%e, "failed to hash access token");
                    return Err(anyhow::anyhow!("failed to hash TUNNELD_ACCESS_TOKEN: {e}"));
                }
            }
        }
    }
    if let Some(h) = access_hash {
        match state.access_token_hash_str.lock() {
            Ok(mut guard) => *guard = Some(h),
            Err(_) => {
                // Fail closed: keep enforcement active by returning an error
                // rather than leaving the hash unset (which would disable it).
                tracing::error!("access_token state mutex poisoned; refusing to start");
                return Err(anyhow::anyhow!(
                    "access_token state mutex poisoned; cannot install access token"
                ));
            }
        }
    }
    tracing::info!(
        allowlist_size = state.hostname_to_tunnel.len(),
        "edge starting"
    );
    let state_quic = state.clone();
    let quic_handle = tokio::spawn(run_quic_listener(config.quic_listen, state_quic));
    let state_eye = state.clone();
    let eyeball_handle = tokio::spawn(crate::eyeball::run_eyeball_listener(
        config.eyeball_listen,
        state_eye,
    ));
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

/// Run the http-proxy edge with an in-process Kubernetes ingress controller
/// sharing the same `EdgeState`, so reconciled hostname mappings affect routing.
///
/// Deprecated: the Kubernetes controller now lives in `tunneld-control`. Prefer
/// constructing a `tunneld_control::k8s::K8sController` and running it
/// alongside `run_edge`.
pub async fn run_edge_with_k8s(
    config: EdgeConfig,
    state: Arc<EdgeState>,
    k8s_config: tunneld_control::k8s::K8sConfig,
) -> anyhow::Result<()> {
    let control_state = state.to_control_state();
    let controller = tunneld_control::k8s::K8sController::new(k8s_config, control_state);
    let ctrl_handle = tokio::spawn(async move {
        if let Err(e) = controller.run().await {
            tracing::warn!(%e, "k8s ingress controller stopped");
        }
    });
    let res = run_edge(config, state).await;
    ctrl_handle.abort();
    let _ = ctrl_handle.await;
    res
}

async fn run_quic_listener(listen: SocketAddr, state: Arc<EdgeState>) -> anyhow::Result<()> {
    #[cfg(not(feature = "dev-tls"))]
    {
        let _ = (listen, state);
        return Err(anyhow::anyhow!(
            "dev-tls feature is required for run_quic_listener without configured certificates"
        ));
    }
    #[cfg(feature = "dev-tls")]
    {
        let server_config = tunneld_core::tls::dev_server_config();
        let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())
            .map_err(|e| anyhow::anyhow!("build quic server config: {e}"))?;
        let server_config =
            quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
        let endpoint = quinn::Endpoint::server(server_config, listen)
            .map_err(|e| anyhow::anyhow!("bind quic endpoint: {e}"))?;
        loop {
            match endpoint.accept().await {
                Some(incoming) => match incoming.await {
                    Ok(conn) => {
                        let state = state.clone();
                        tokio::spawn(handle_origin_connection(conn, state));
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
}

struct OriginCleanupGuard {
    state: Arc<EdgeState>,
    tunnel_id: [u8; 16],
    transport: Arc<dyn tunneld_core::TunnelTransport + Send + Sync>,
    conn_stable_id: usize,
}

impl Drop for OriginCleanupGuard {
    fn drop(&mut self) {
        // Only clean up if this guard still owns the registration, so a
        // re-registered tunnel (new transport) is not clobbered by a stale
        // guard.
        let is_current = self
            .state
            .connections
            .get(&self.tunnel_id)
            .map(|v| std::sync::Arc::ptr_eq(v.value(), &self.transport))
            .unwrap_or(false);
        if !is_current {
            return;
        }
        self.state.unregister_connection_tenant(self.tunnel_id);
        self.state.unclaim_hostnames_for_tunnel(self.tunnel_id);
        self.state
            .admin_registry
            .remove_local_configuration(self.tunnel_id);
        self.state.connections.remove_if(&self.tunnel_id, |_, v| {
            std::sync::Arc::ptr_eq(v, &self.transport)
        });
        // `conns` is keyed by tunnel id and holds a single active
        // quinn::Connection per tunnel; remove by stable id so a stale entry
        // from a replaced connection is not dropped.
        // Only remove negotiated capabilities when this guard still owns the
        // conns entry (matched by stable_id), so a stale/dropped guard cannot
        // wipe a newer connection's capabilities for the same tunnel id.
        let removed_conn = self
            .state
            .conns
            .remove_if(&self.tunnel_id, |_, c| c.stable_id() == self.conn_stable_id);
        if removed_conn.is_some() {
            self.state.conn_capabilities.remove(&self.tunnel_id);
        }
        self.state.registry.remove(self.tunnel_id);
    }
}

async fn handle_origin_connection(conn: quinn::Connection, state: Arc<EdgeState>) {
    let transport = transport_from_conn(conn.clone());
    // accept registration stream
    let (stream, _) = match transport.accept_bi().await {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut framed = Framed::new(stream, FrameCodec::new());
    // read one envelope
    let env: Envelope = match framed.next().await {
        Some(Ok(b)) => match tunneld_proto::decode(&b) {
            Ok(e) => e,
            Err(_) => return,
        },
        _ => return,
    };
    if env.kind != MessageKind::RegisterConnection {
        return;
    }
    let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(_) => return,
    };
    if state.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return;
    }
    if state.is_tunnel_draining(reg.tunnel_id) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return;
    }
    if env.version < tunneld_proto::PROTOCOL_VERSION {
        tracing::warn!(
            version = env.version,
            "origin protocol version below edge minimum"
        );
        return;
    }
    if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
        tracing::warn!(
            min = reg.min_protocol_version,
            "origin requires newer protocol than edge supports"
        );
        return;
    }
    if tunneld_proto::validation::Validate::validate(&reg).is_err() {
        tracing::warn!("origin registration rejected: invalid registration");
        return;
    }
    // ownership: tunnel must be present in the configured allowlist.
    // An empty allowlist admits nothing (no implicit allow-all).
    let allowed = crate::router::is_tunnel_allowed(&state, reg.tunnel_id);
    if !allowed {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: not in allowlist");
        return;
    }

    let tenant = reg.auth.account_tag.clone();
    if tenant.is_empty() {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: missing tenant identity");
        return;
    }

    // Multi-tenant: hostname ownership must be scoped to this tenant when configured.
    // A hostname tracked for this tunnel without a resolvable tenant owner is
    // treated as a rejection (no silent bypass).
    let owns_host = state
        .hostname_to_tunnel
        .iter()
        .any(|e| *e.value() == reg.tunnel_id);
    if owns_host {
        match state.hostname_owner_by_tunnel(reg.tunnel_id) {
            Some(owner) if owner == tenant => {}
            Some(owner) => {
                tracing::warn!(tenant = %tenant, owner = %owner, "origin registration rejected: hostname owned by another tenant");
                return;
            }
            None => {
                tracing::warn!(tenant = %tenant, "origin registration rejected: hostname has no resolvable tenant owner");
                return;
            }
        }
    }

    // Validate the tunnel secret when one is configured.
    let expected_str = state
        .tunnel_secret_hash_str
        .lock()
        .ok()
        .and_then(|g| g.clone());
    if let Some(expected) = expected_str {
        if !tunneld_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, &expected) {
            tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: bad secret");
            return;
        }
    }

    // Multi-tenant: enforce per-tenant connection limits (after validation).
    if !state.can_register_connection(&tenant) {
        tracing::warn!(tenant = %tenant, "origin registration rejected: tenant connection limit");
        return;
    }

    // Register the connection in the transport map first, then record tenant
    // ownership atomically (re-checking the cap) so concurrent registrations
    // cannot exceed the configured limit.
    // Unified origin connection registry (ActiveConn).
    let negotiated_caps =
        tunneld_proto::negotiate_capabilities(reg.capabilities, tunneld_proto::EDGE_CAPABILITIES);
    let active = ActiveConn::new_with_tenant(reg.tunnel_id, reg.conn_index, tenant.clone())
        .with_connection(conn.clone())
        .with_capabilities(negotiated_caps);
    state.registry.register(active);
    state.connections.insert(reg.tunnel_id, transport.clone());
    state.conns.insert(reg.tunnel_id, conn.clone());
    state
        .conn_capabilities
        .insert(reg.tunnel_id, negotiated_caps);
    if !state.register_connection_tenant(reg.tunnel_id, tenant.clone()) {
        // Tenant registration was rejected, so the tenant maps were never
        // updated; only roll back the connection/transport/registry entries
        // inserted above.
        state.registry.remove(reg.tunnel_id);
        state
            .connections
            .remove_if(&reg.tunnel_id, |_, v| std::sync::Arc::ptr_eq(v, &transport));
        let removed_conn = state
            .conns
            .remove_if(&reg.tunnel_id, |_, c| c.stable_id() == conn.stable_id());
        if removed_conn.is_some() {
            state.conn_capabilities.remove(&reg.tunnel_id);
        }
        tracing::warn!(tenant = %tenant, "origin registration rejected: tenant connection limit");
        // Close the registration stream so the origin does not hang.
        drop(framed);
        return;
    }

    // Cleanup runs via the guard on scope exit (and promptly when dropped).
    let cleanup_guard = OriginCleanupGuard {
        state: state.clone(),
        tunnel_id: reg.tunnel_id,
        transport: transport.clone(),
        conn_stable_id: conn.stable_id(),
    };

    let resp = RegisterConnectionResponse {
        conn_uuid: [0u8; 16],
        location: "local".into(),
        remotely_managed: false,
        sync_config: true,
        capabilities: negotiated_caps,
        min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
    };
    let resp_payload = match tunneld_proto::encode(&resp) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(%e, "encode register response");
            drop(cleanup_guard);
            return;
        }
    };
    let env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
    let bytes = match tunneld_proto::encode(&env) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(%e, "encode register response envelope");
            drop(cleanup_guard);
            return;
        }
    };
    if let Err(e) = framed.send(bytes::Bytes::from(bytes)).await {
        tracing::error!(%e, "send register response");
    }
    let _ = framed.flush().await;

    // Keep the connection alive; handle follow-up control messages on the
    // registration stream until it closes.
    while let Some(Ok(bytes)) = framed.next().await {
        if let Ok(env) = tunneld_proto::decode::<Envelope>(&bytes) {
            match env.kind {
                MessageKind::SendLocalConfiguration => {
                    if let Ok(slc) = tunneld_proto::decode::<SendLocalConfiguration>(&env.payload) {
                        // Key by tunnel id via the admin registry so per-tunnel data
                        // is retained; the single-slot EdgeRegistry is not used to
                        // avoid clobbering across origins/tunnels.
                        state
                            .admin_registry
                            .store_local_configuration(reg.tunnel_id, slc);
                    }
                }
                MessageKind::Heartbeat => {
                    let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                    if let Ok(b) = tunneld_proto::encode(&ack) {
                        let _ = framed.send(bytes::Bytes::from(b)).await;
                        let _ = framed.flush().await;
                    }
                }
                MessageKind::UnregisterConnection => {
                    if let Ok(u) = tunneld_proto::decode::<UnregisterConnection>(&env.payload) {
                        state.unregister_connection_tenant(u.conn_uuid);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    drop(cleanup_guard);
}
