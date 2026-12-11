use crate::ingress::SharedIngress;
use crate::supervisor::ReloadStatus;
use bytes::Bytes;
use quinn::Connection as QuinnConnection;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tunneld_core::config::{OriginConfig, SharedConfig};
use tunneld_proto::{
    self, decode_datagram, encode_datagram, BodyChunk, BodyEnd, ConnectionOptions, Envelope,
    HttpRequestHead, HttpResponseHead, MessageKind, RegisterConnection, RegisterConnectionResponse,
    RegisterDatagramSession, RegisterDatagramSessionResponse, SendLocalConfiguration, TcpAck,
    TcpOpen, TunnelAuth, UnregisterConnection, UnregisterDatagramSession,
    UnregisterDatagramSessionResponse, UpdateConfiguration, UpdateConfigurationResponse,
};

// (endpoint lifetime is managed by keeping a live handle until connect_once returns)

pub struct OriginConnection {
    pub edge_addr: String,
    pub server_name: String,
    pub conn_index: u8,
    pub config: SharedConfig<OriginConfig>,
    pub token: CancellationToken,
    pub http_upstream: Option<std::net::SocketAddr>,
    pub ingress: Option<SharedIngress>,
    pub reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
    pub config_notify: Option<Arc<tokio::sync::Notify>>,
}

impl OriginConnection {
    pub async fn run(&self) {
        self.run_with_tracker(None).await;
    }

    pub async fn run_with_tracker(&self, tracker: Option<crate::supervisor::ConnTracker>) {
        let mut backoff = tunneld_core::reconnect::Backoff::new(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(30),
        )
        .with_jitter(0.3);
        let circuit = tunneld_core::circuit_breaker::CircuitBreaker::new(
            5,
            std::time::Duration::from_secs(30),
        );
        loop {
            if self.token.is_cancelled() {
                return;
            }
            if !circuit.allow_request() {
                if let Some(ref t) = tracker {
                    t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                }
                tracing::warn!(
                    conn_index = self.conn_index,
                    "circuit breaker open; waiting"
                );
                tokio::select! {
                    _ = self.token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                continue;
            }
            if let Some(ref t) = tracker {
                t.set_state(self.conn_index, crate::supervisor::ConnState::Connecting);
            }
            match self.connect_once(tracker.as_ref()).await {
                Ok(()) => {
                    circuit.record_success();
                    backoff.reset();
                    if let Some(ref t) = tracker {
                        t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                    }
                }
                Err(e) => {
                    circuit.record_failure();
                    if let Some(ref t) = tracker {
                        t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                    }
                    tracing::warn!(error = %e, conn_index = self.conn_index, "connection failed");
                    let sleep = backoff.next_backoff();
                    tokio::select! {
                        _ = self.token.cancelled() => return,
                        _ = tokio::time::sleep(sleep) => {}
                    }
                }
            }
            if self.token.is_cancelled() {
                return;
            }
        }
    }

    /// Send this connection's local configuration to the edge.
    pub async fn send_local_configuration(&self, conn: &QuinnConnection) -> anyhow::Result<()> {
        let cfg = self.config.load();
        #[derive(serde::Serialize)]
        struct Rule {
            hostname: String,
            path: String,
            service_url: String,
        }
        #[derive(serde::Serialize)]
        struct LocalConfig {
            rules: Vec<Rule>,
            route: Option<String>,
        }
        let mut rules: Vec<Rule> = Vec::new();
        if let Some(ing) = &self.ingress {
            let table = ing.load();
            rules = table
                .rules
                .iter()
                .map(|r| Rule {
                    hostname: r.hostname.clone(),
                    path: r.path.clone(),
                    service_url: r.service_url.clone(),
                })
                .collect();
        }
        let lc = LocalConfig {
            rules,
            route: cfg.route.clone(),
        };
        let routes = serde_json::to_vec(&lc).unwrap_or_default();
        let config_hash = crate::local_config_hash(&routes);
        crate::send_local_configuration(conn, config_hash, routes).await
    }

    /// Alias for [`Self::send_local_configuration`].
    pub async fn send_local_config(&self, conn: &QuinnConnection) -> anyhow::Result<()> {
        self.send_local_configuration(conn).await
    }

    async fn connect_once(
        &self,
        tracker: Option<&crate::supervisor::ConnTracker>,
    ) -> anyhow::Result<()> {
        let cfg = self.config.load();
        let client_config = if cfg.dev_mode {
            #[cfg(feature = "dev-tls")]
            {
                tunneld_core::tls::dev_client_config()
            }
            #[cfg(not(feature = "dev-tls"))]
            {
                tunneld_core::tls::client_config_with_ca(
                    cfg.ca_path.as_deref().map(std::path::Path::new),
                    cfg.tls_min_version.as_deref(),
                )?
            }
        } else {
            tunneld_core::tls::client_config_with_ca_or_pinned(
                cfg.ca_path.as_deref().map(std::path::Path::new),
                cfg.pinned_cert.as_deref().map(std::path::Path::new),
                cfg.tls_min_version.as_deref(),
            )?
        };
        let quic_client_config =
            quinn::crypto::rustls::QuicClientConfig::try_from(client_config.as_ref().clone())?;
        let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(client_config);

        // Resolve the edge address from the shared config (edge_url), falling
        // back to the CLI-provided address, so hot-reloaded config takes effect.
        // Note: config changes are applied on the next reconnect attempt.
        let cfg = self.config.load();
        let edge_url = if cfg.edge_url.is_empty() {
            self.edge_addr.clone()
        } else {
            cfg.edge_url.clone()
        };
        let addr = resolve_edge_addr(&edge_url).await?;
        let conn = endpoint.connect(addr, &self.server_name)?.await?;

        let (mut send, mut recv) = conn.open_bi().await?;
        // reload cfg in case it changed; reuse for registration
        let cfg = self.config.load();
        let reg = RegisterConnection {
            auth: TunnelAuth {
                account_tag: cfg.account_tag.clone(),
                tunnel_secret: cfg.tunnel_secret.as_bytes().to_vec(),
            },
            tunnel_id: parse_tunnel_id(&format!("{}:{}", cfg.tunnel_id, self.conn_index)),
            conn_index: self.conn_index,
            config_hash: 0,
            options: ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: std::env::consts::ARCH.into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: tunneld_proto::ORIGIN_CAPABILITIES,
            min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
        };
        let conn_uuid = reg.tunnel_id;
        let env = Envelope::new(
            MessageKind::RegisterConnection,
            tunneld_proto::encode(&reg)?,
        );
        write_frame(&mut send, &env).await?;
        // read response
        let resp_env = read_frame(&mut recv).await?;
        if resp_env.kind == MessageKind::Error {
            let msg = match tunneld_proto::decode::<tunneld_proto::ProtoErrorPayload>(
                &resp_env.payload,
            ) {
                Ok(p) => p.message,
                Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
            };
            anyhow::bail!("edge registration failed: {}", msg);
        }
        if resp_env.kind != MessageKind::RegisterConnectionResponse {
            anyhow::bail!("unexpected response kind");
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
        let zero_copy = resp.capabilities & tunneld_proto::ZERO_COPY != 0;

        // Honor the edge's remote-management intent from registration.
        if resp.remotely_managed {
            self.config.rcu(|cur| {
                let mut cfg = (**cur).clone();
                cfg.remotely_managed = true;
                Arc::new(cfg)
            });
            // Notify event-driven consumers (e.g. supervisor) that config changed.
            if let Some(n) = &self.config_notify {
                n.notify_waiters();
            }
        }
        tracing::info!(conn_index = self.conn_index, "registered with edge");
        if let Some(t) = tracker {
            t.set_state(self.conn_index, crate::supervisor::ConnState::Connected);
        }
        if let Some(ing) = &self.ingress {
            crate::ingress::spawn_health_checks(ing.clone());
        }

        // Send local configuration if the edge requested it.
        if resp.sync_config {
            let _ = self.send_local_configuration(&conn).await;
        }

        // Datagram session state.
        let sessions: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let tasks: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Datagram recv loop: edge -> local sockets.
        let conn_for_dg = conn.clone();
        let sessions_for_dg = sessions.clone();
        let dg_handle = tokio::spawn(async move {
            loop {
                match conn_for_dg.read_datagram().await {
                    Ok(data) => {
                        if let Some((sid, payload)) = decode_datagram(&data) {
                            if sid == 0 {
                                continue;
                            }
                            let sock = sessions_for_dg.lock().await.get(&sid).cloned();
                            if let Some(sock) = sock {
                                let _ = sock.send(payload).await;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // control loop: handle incoming streams from edge + shutdown
        let conn_clone = conn.clone();
        let endpoint_clone = endpoint.clone();
        let token = self.token.clone();
        let config = self.config.clone();
        let http_upstream = self.http_upstream;
        let ingress = self.ingress.clone();
        let reload_status = self.reload_status.clone();
        let config_notify = self.config_notify.clone();
        let sessions_for_ctl = sessions.clone();
        let tasks_for_ctl = tasks.clone();
        let conn_for_ctl = conn.clone();
        let handle = tokio::spawn(async move {
            control_loop(
                conn_clone,
                endpoint_clone,
                config,
                token,
                http_upstream,
                ingress,
                reload_status,
                config_notify,
                sessions_for_ctl,
                tasks_for_ctl,
                conn_for_ctl,
                zero_copy,
            )
            .await;
        });
        let mut handle = Some(handle);
        let mut dg_handle = Some(dg_handle);

        // wait for shutdown or connection close
        let clean_shutdown = tokio::select! {
            _ = self.token.cancelled() => {
                // unregister
                if let Ok((mut s, _r)) = conn.open_bi().await {
                    let unreg = UnregisterConnection { conn_uuid, reason: "shutdown".into() };
                    if let Ok(bytes) = tunneld_proto::encode(&unreg) {
                        let env = Envelope::new(MessageKind::UnregisterConnection, bytes);
                        let _ = write_frame(&mut s, &env).await;
                    }
                }
                conn.close(0u32.into(), b"shutdown");
                if let Some(h) = handle.take() { let _ = h.await; }
                if let Some(h) = dg_handle.take() { h.abort(); }
                for (_, h) in tasks.lock().await.drain() { h.abort(); }
                true
            }
            _ = async {
                if let Some(h) = handle.as_mut() { let _ = h.await; }
            } => false
        };
        if clean_shutdown || self.token.is_cancelled() {
            Ok(())
        } else {
            if let Some(h) = dg_handle.take() {
                h.abort();
            }
            for (_, h) in tasks.lock().await.drain() {
                h.abort();
            }
            conn.close(0u32.into(), b"closed");
            endpoint.close(0u32.into(), b"closed");
            anyhow::bail!("connection closed unexpectedly")
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn control_loop(
    conn: QuinnConnection,
    endpoint: quinn::Endpoint,
    config: SharedConfig<OriginConfig>,
    token: CancellationToken,
    http_upstream: Option<std::net::SocketAddr>,
    ingress: Option<SharedIngress>,
    reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
    config_notify: Option<Arc<tokio::sync::Notify>>,
    sessions: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn_for_sessions: QuinnConnection,
    zero_copy: bool,
) {
    // Keep the QUIC endpoint alive for the lifetime of this connection/control loop.
    let _endpoint = endpoint;
    loop {
        tokio::select! {
            _ = token.cancelled() => { for (_, h) in tasks.lock().await.drain() { h.abort(); } return; }
            bi = conn.accept_bi() => {
                match bi {
                    Ok((mut send, mut recv)) => {
                        let env = match read_frame(&mut recv).await {
                            Ok(e) => e,
                            Err(_) => { let _ = send.finish(); continue; }
                        };
                        match env.kind {
                            MessageKind::UpdateConfiguration => {
                                match tunneld_proto::decode::<UpdateConfiguration>(&env.payload) {
                                    Ok(uc) => {
                                        let res = apply_remote_config(&config, &uc, ingress.as_ref(), reload_status.as_ref(), config_notify.as_ref());
                                        let resp = UpdateConfigurationResponse {
                                            latest_applied_version: config.load().applied_version,
                                            err: res.err().map(|e| e.to_string()),
                                        };
                                        if let Ok(bytes) = tunneld_proto::encode(&resp) {
                                            let renv = Envelope::new(MessageKind::UpdateConfigurationResponse, bytes);
                                            let _ = write_frame(&mut send, &renv).await;
                                        }
                                        let _ = send.finish();
                                    }
                                    Err(e) => {
                                        let resp = UpdateConfigurationResponse {
                                            latest_applied_version: config.load().applied_version,
                                            err: Some(e.to_string()),
                                        };
                                        if let Ok(bytes) = tunneld_proto::encode(&resp) {
                                            let renv = Envelope::new(MessageKind::UpdateConfigurationResponse, bytes);
                                            let _ = write_frame(&mut send, &renv).await;
                                        }
                                        let _ = send.finish();
                                    }
                                }
                            }
                            MessageKind::TcpOpen => {
                                let open: TcpOpen = match tunneld_proto::decode(&env.payload) {
                                    Ok(o) => o,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                let ip = open.target_host.clone();
                                let connect_result = tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    tokio::net::TcpStream::connect((ip.as_str(), open.target_port)),
                                )
                                .await;
                                match connect_result {
                                    Ok(Ok(mut tcp)) => {
                                        let ack = TcpAck { ok: true, error: None };
                                        let _ = write_frame(&mut send, &Envelope::new(MessageKind::TcpAck, tunneld_proto::encode(&ack).unwrap())).await;
                                        let (mut tr, mut tw) = tcp.split();
                                        let c1 = tokio::io::copy(&mut recv, &mut tw);
                                        let c2 = tokio::io::copy(&mut tr, &mut send);
                                        let _ = tokio::join!(c1, c2);
                                        let _ = send.finish();
                                    }
                                    Ok(Err(e)) => {
                                        let ack = TcpAck { ok: false, error: Some(e.to_string()) };
                                        let _ = write_frame(&mut send, &Envelope::new(MessageKind::TcpAck, tunneld_proto::encode(&ack).unwrap())).await;
                                        let _ = send.finish();
                                    }
                                    Err(_) => {
                                        let ack = TcpAck {
                                            ok: false,
                                            error: Some("connect timeout".into()),
                                        };
                                        let _ = write_frame(&mut send, &Envelope::new(MessageKind::TcpAck, tunneld_proto::encode(&ack).unwrap())).await;
                                        let _ = send.finish();
                                    }
                                }
                            }
                            MessageKind::HttpRequestHead => {
                                let head: HttpRequestHead = match tunneld_proto::decode(&env.payload) {
                                    Ok(h) => h,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                handle_http_proxy(send, recv, head, http_upstream, &config, zero_copy).await;
                            }
                            MessageKind::Heartbeat => {
                                let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                                let _ = write_frame(&mut send, &ack).await;
                                let _ = send.finish();
                            }
                            MessageKind::HeartbeatAck => {
                                let _ = send.finish();
                            }
                            MessageKind::SendLocalConfiguration => {
                                // Accept and acknowledge by finishing stream.
                                let _ = tunneld_proto::decode::<SendLocalConfiguration>(&env.payload);
                                let _ = send.finish();
                            }
                            MessageKind::RegisterDatagramSession => {
                                let req: RegisterDatagramSession = match tunneld_proto::decode(&env.payload) {
                                    Ok(r) => r,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                let ok = register_session_origin(
                                    req,
                                    &sessions,
                                    &tasks,
                                    &conn_for_sessions,
                                )
                                .await;
                                let resp = RegisterDatagramSessionResponse {
                                    ok,
                                    error: if ok { None } else { Some("failed".into()) },
                                };
                                if let Ok(payload) = tunneld_proto::encode(&resp) {
                                    let resp_env = Envelope::new(MessageKind::RegisterDatagramSessionResponse, payload);
                                    if let Ok(bytes) = tunneld_proto::encode(&resp_env) {
                                        let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                        let _ = send.write_all(&bytes).await;
                                        let _ = send.flush().await;
                                    }
                                }
                                let _ = send.finish();
                            }
                            MessageKind::UnregisterDatagramSession => {
                                let req: UnregisterDatagramSession = match tunneld_proto::decode(&env.payload) {
                                    Ok(r) => r,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                sessions.lock().await.remove(&req.session_id);
                                if let Some(h) = tasks.lock().await.remove(&req.session_id) {
                                    h.abort();
                                }
                                let resp = UnregisterDatagramSessionResponse {
                                    ok: true,
                                    error: None,
                                };
                                if let Ok(payload) = tunneld_proto::encode(&resp) {
                                    let resp_env = Envelope::new(MessageKind::UnregisterDatagramSessionResponse, payload);
                                    if let Ok(bytes) = tunneld_proto::encode(&resp_env) {
                                        let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                        let _ = send.write_all(&bytes).await;
                                        let _ = send.flush().await;
                                    }
                                }
                                let _ = send.finish();
                            }
                            _ => {
                                let _ = send.finish();
                            }
                        }
                    }
                    Err(_) => { for (_, h) in tasks.lock().await.drain() { h.abort(); } return; }
                }
            }
        }
    }
}

fn apply_remote_config(
    config: &SharedConfig<OriginConfig>,
    uc: &UpdateConfiguration,
    ingress: Option<&SharedIngress>,
    reload_status: Option<&Arc<std::sync::Mutex<ReloadStatus>>>,
    config_notify: Option<&Arc<tokio::sync::Notify>>,
) -> anyhow::Result<()> {
    // Attempt to parse config bytes as TOML OriginConfig; if fails keep current.
    let parsed: OriginConfig = if let Ok(s) = std::str::from_utf8(&uc.config) {
        match toml::from_str::<OriginConfig>(s) {
            Ok(c) => c,
            Err(_) => {
                tracing::warn!(
                    version = uc.version,
                    "remote config parse failed; keeping current"
                );
                if let Some(rs) = reload_status {
                    if let Ok(mut g) = rs.lock() {
                        g.last_error = Some("remote config parse failed".into());
                    }
                }
                return Err(anyhow::anyhow!("remote config parse failed"));
            }
        }
    } else {
        tracing::warn!(
            version = uc.version,
            "remote config not utf8; keeping current"
        );
        if let Some(rs) = reload_status {
            if let Ok(mut g) = rs.lock() {
                g.last_error = Some("remote config parse failed".into());
            }
        }
        return Err(anyhow::anyhow!("remote config parse failed"));
    };

    // Atomically apply with version check and field preservation, retrying on
    // concurrent updates so we never clobber a newer snapshot.
    let mut cur = config.load();
    loop {
        if uc.version <= cur.applied_version {
            tracing::warn!(
                version = uc.version,
                last = cur.applied_version,
                "stale remote config push ignored"
            );
            if let Some(rs) = reload_status {
                if let Ok(mut g) = rs.lock() {
                    g.last_error = Some("stale remote config version".into());
                }
            }
            return Err(anyhow::anyhow!("stale remote config version"));
        }
        // Build the new config from the parsed payload, preserving local-only
        // fields from the latest snapshot.
        let mut new_cfg = parsed.clone();
        new_cfg.config_path = cur.config_path.clone();
        if new_cfg.edge_url.is_empty() {
            new_cfg.edge_url = cur.edge_url.clone();
        }
        if new_cfg.ha_connections == 0 {
            new_cfg.ha_connections = cur.ha_connections;
        }
        if !cur.remotely_managed {
            new_cfg.account_tag = cur.account_tag.clone();
            new_cfg.tunnel_secret = cur.tunnel_secret.clone();
            new_cfg.tunnel_id = cur.tunnel_id.clone();
        }
        new_cfg.remotely_managed = cur.remotely_managed;
        new_cfg.applied_version = uc.version;
        let new_remotely_managed = new_cfg.remotely_managed;

        let new_arc = Arc::new(new_cfg);
        let prev = config.compare_and_swap(&*cur, new_arc);
        if std::sync::Arc::ptr_eq(&*cur, &*prev) {
            // swap succeeded
            tracing::info!(version = uc.version, "remote config applied");
            if let Some(rs) = reload_status {
                if let Ok(mut g) = rs.lock() {
                    g.applied_version = uc.version;
                    g.remotely_managed = new_remotely_managed;
                    g.last_error = None;
                    g.reload_count += 1;
                }
            }
            if let Some(ing) = ingress {
                let cfg = config.load();
                crate::ingress::replace_ingress_table(
                    ing,
                    crate::ingress::IngressTable::from_config(cfg.as_ref()),
                );
            }
            break;
        }
        // concurrent update; retry with latest snapshot
        cur = prev;
    }
    // Notify event-driven consumers on every successful reload, regardless of
    // which branch applied the config.
    if let Some(n) = config_notify {
        n.notify_waiters();
    }
    Ok(())
}

pub async fn resolve_edge_addr(s: &str) -> anyhow::Result<std::net::SocketAddr> {
    if let Ok(addr) = s.parse() {
        return Ok(addr);
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(s).await?.collect();
    // Prefer IPv4 addresses for broader reachability.
    if let Some(a) = addrs.iter().find(|a| a.is_ipv4()).copied() {
        return Ok(a);
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addresses resolved for {}", s))
}

fn parse_tunnel_id(s: &str) -> [u8; 16] {
    let hash = tunneld_core::auth::hash_secret(s.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(tunneld_proto::decode(&payload)?)
}

async fn write_frame(send: &mut quinn::SendStream, env: &Envelope) -> anyhow::Result<()> {
    let bytes = tunneld_proto::encode(env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

async fn handle_http_proxy(
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
    head: HttpRequestHead,
    http_upstream: Option<std::net::SocketAddr>,
    config: &SharedConfig<OriginConfig>,
    zero_copy: bool,
) {
    let upstream = http_upstream.or_else(|| {
        config
            .load()
            .local_target
            .as_ref()
            .and_then(|s| s.parse().ok())
    });
    if upstream.is_none() {
        let resp = HttpResponseHead {
            status: 502,
            headers: vec![],
            has_body: false,
        };
        let _ = write_frame(
            &mut send,
            &Envelope::new(
                MessageKind::HttpResponseHead,
                tunneld_proto::encode(&resp).unwrap(),
            ),
        )
        .await;
        if !zero_copy {
            let end = BodyEnd { trailers: vec![] };
            let _ = write_frame(
                &mut send,
                &Envelope::new(MessageKind::BodyEnd, tunneld_proto::encode(&end).unwrap()),
            )
            .await;
        }
        let _ = send.finish();
        return;
    }
    let upstream = upstream.unwrap();
    let mut tcp = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect(upstream),
    )
    .await
    {
        Ok(Ok(t)) => t,
        _ => {
            let resp = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: false,
            };
            let _ = write_frame(
                &mut send,
                &Envelope::new(
                    MessageKind::HttpResponseHead,
                    tunneld_proto::encode(&resp).unwrap(),
                ),
            )
            .await;
            if !zero_copy {
                let end = BodyEnd { trailers: vec![] };
                let _ = write_frame(
                    &mut send,
                    &Envelope::new(MessageKind::BodyEnd, tunneld_proto::encode(&end).unwrap()),
                )
                .await;
            }
            let _ = send.finish();
            return;
        }
    };
    // build request
    let mut req = format!("{} {} HTTP/1.1\r\n", head.method, head.uri);
    for (k, v) in &head.headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    let _ = tcp.write_all(req.as_bytes()).await;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let (tr, mut tw) = tcp.into_split();
    let mut tr = BufReader::new(tr);
    let is_upgrade_request = head.headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("upgrade"))
            || k.eq_ignore_ascii_case("upgrade")
    });

    // Keep the receive stream available for bidirectional forwarding on upgrade.
    let mut recv = Some(recv);

    // request body forwarding
    if head.has_body {
        if zero_copy {
            if is_upgrade_request {
                // Upgrade requests keep the recv stream open for bidirectional
                // bridging, so we must NOT drain until EOF here (it would hang).
                // The body is empty for upgrades; skip draining and proceed.
                let _ = tw.flush().await;
            } else if let Some(r) = recv.take() {
                let mut r = r;
                let mut buf = [0u8; 8192];
                loop {
                    match r.read(&mut buf).await {
                        Ok(Some(0)) => break,
                        Ok(Some(n)) => {
                            let _ = tw.write_all(&buf[..n]).await;
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        } else if is_upgrade_request {
            if let Some(r) = recv.as_mut() {
                loop {
                    match read_frame(r).await {
                        Ok(env) => match env.kind {
                            MessageKind::BodyChunk => {
                                if let Ok(chunk) = tunneld_proto::decode::<BodyChunk>(&env.payload)
                                {
                                    let _ = tw.write_all(&chunk.bytes).await;
                                } else {
                                    break;
                                }
                            }
                            MessageKind::BodyEnd => break,
                            _ => break,
                        },
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        } else {
            if let Some(r) = recv.take() {
                let mut r = r;
                loop {
                    match read_frame(&mut r).await {
                        Ok(env) => match env.kind {
                            MessageKind::BodyChunk => {
                                if let Ok(chunk) = tunneld_proto::decode::<BodyChunk>(&env.payload)
                                {
                                    let _ = tw.write_all(&chunk.bytes).await;
                                } else {
                                    break;
                                }
                            }
                            MessageKind::BodyEnd => break,
                            _ => break,
                        },
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        }
    } else if !is_upgrade_request && !zero_copy {
        let _ = tw.shutdown().await;
    }

    // read response headers
    let mut header_bytes = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = tr.read_line(&mut line).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        header_bytes.extend_from_slice(line.as_bytes());
        if line == "\r\n" || line == "\n" {
            break;
        }
        if header_bytes.len() > 65536 {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
        }
    }
    // Determine response body framing from headers.
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = String::from_utf8_lossy(v).trim().parse::<usize>() {
                content_length = Some(n);
            }
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            chunked = true;
        }
    }
    let is_101 = status == 101;
    let resp = HttpResponseHead {
        status,
        headers: headers.clone(),
        has_body: !is_101,
    };
    let _ = write_frame(
        &mut send,
        &Envelope::new(
            MessageKind::HttpResponseHead,
            tunneld_proto::encode(&resp).unwrap(),
        ),
    )
    .await;
    if is_101 {
        // Bidirectional forwarding for protocol upgrades (e.g. WebSocket).
        let c1 = tokio::io::copy(&mut tr, &mut send);
        if let Some(r) = recv.as_mut() {
            let c2 = tokio::io::copy(r, &mut tw);
            let _ = tokio::join!(c1, c2);
        } else {
            let _ = c1.await;
        }
        let _ = send.finish();
        return;
    }
    // forward body respecting Content-Length or chunked transfer encoding.
    let mut buf = [0u8; 8192];
    if chunked {
        // Decode chunked transfer encoding and forward the decoded bytes.
        loop {
            // read chunk size line
            let mut size_line = String::new();
            loop {
                let mut c = [0u8; 1];
                match tr.read(&mut c).await {
                    Ok(0) => break,
                    Ok(_) => {
                        size_line.push(c[0] as char);
                        if size_line.ends_with('\n') {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            if size == 0 {
                // consume trailers until blank line
                loop {
                    let mut tline = String::new();
                    loop {
                        let mut c = [0u8; 1];
                        match tr.read(&mut c).await {
                            Ok(0) => break,
                            Ok(_) => {
                                tline.push(c[0] as char);
                                if tline.ends_with('\n') {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if tline == "\r\n" || tline == "\n" || tline.is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                let n = tr.read(&mut buf[..to_read]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                if zero_copy {
                    if send.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                } else {
                    let chunk = BodyChunk {
                        bytes: buf[..n].to_vec(),
                    };
                    if write_frame(
                        &mut send,
                        &Envelope::new(
                            MessageKind::BodyChunk,
                            tunneld_proto::encode(&chunk).unwrap(),
                        ),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                remaining -= n;
            }
            // consume trailing CRLF after chunk data
            let mut crlf = [0u8; 2];
            let _ = tr.read_exact(&mut crlf).await;
        }
    } else if let Some(cl) = content_length {
        let mut remaining = cl;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = tr.read(&mut buf[..to_read]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if zero_copy {
                if send.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            } else {
                let chunk = BodyChunk {
                    bytes: buf[..n].to_vec(),
                };
                if write_frame(
                    &mut send,
                    &Envelope::new(
                        MessageKind::BodyChunk,
                        tunneld_proto::encode(&chunk).unwrap(),
                    ),
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            remaining -= n;
        }
    } else {
        // No framing info: read until EOF (connection close).
        loop {
            let n = tr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if zero_copy {
                if send.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            } else {
                let chunk = BodyChunk {
                    bytes: buf[..n].to_vec(),
                };
                if write_frame(
                    &mut send,
                    &Envelope::new(
                        MessageKind::BodyChunk,
                        tunneld_proto::encode(&chunk).unwrap(),
                    ),
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        }
    }
    if !zero_copy {
        let end = BodyEnd { trailers: vec![] };
        let _ = write_frame(
            &mut send,
            &Envelope::new(MessageKind::BodyEnd, tunneld_proto::encode(&end).unwrap()),
        )
        .await;
    }
    let _ = send.finish();
}

async fn register_session_origin(
    req: RegisterDatagramSession,
    sessions: &Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: &Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn: &QuinnConnection,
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
    sessions.lock().await.insert(req.session_id, sock.clone());
    let conn = conn.clone();
    let sid = req.session_id;
    let sock_clone = sock.clone();
    let sessions_task = sessions.clone();
    let tasks_clone = tasks.clone();
    let mut tasks_guard = tasks.lock().await;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock_clone.recv(&mut buf).await {
                Ok(n) => {
                    let frame = encode_datagram(sid, &buf[..n]);
                    if let Err(e) = conn.send_datagram(Bytes::from(frame)) {
                        tracing::debug!(%e, "failed to send datagram");
                    }
                }
                Err(_) => break,
            }
        }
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
        }
    });
    tasks_guard.insert(req.session_id, handle);
    drop(tasks_guard);
    true
}
