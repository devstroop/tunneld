use clap::Parser;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::control_sync::ControlSyncClient;
use crate::health;
use crate::registry::EdgeState;
use quinn::crypto::rustls::QuicServerConfig;
use tunneld_control::admin::{self as admin, ConnectionInfo, Registry as AdminRegistry};
use tunneld_core::config::EdgeConfig;
#[cfg(feature = "dev-tls")]
use tunneld_core::tls::dev_server_config;
use tunneld_core::transport::http2::Http2Transport;
use tunneld_core::transport::quic::QuinnBiStream;
use tunneld_core::transport::yamux::YamuxTransport;
use tunneld_core::TunnelTransport;
use tunneld_proto::{
    self, ClientOpen, ClientOpenAck, Envelope, MessageKind, RegisterConnection,
    RegisterConnectionResponse, SendLocalConfiguration,
};
use uuid::Uuid;

#[derive(Parser, Debug)]
pub struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    listen: String,
    #[arg(short, long)]
    config: Option<String>,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long)]
    service_token_hash: Option<String>,
    #[arg(long)]
    max_connections: Option<usize>,
    #[arg(long)]
    access_token: Option<String>,
    #[arg(long)]
    access_token_hash: Option<String>,
    /// Allow running without a configured service token (development only).
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
    // admin / management / observability
    #[arg(long, default_value = "127.0.0.1:20242", aliases = ["admin-address", "admin-addr", "admin", "metrics"])]
    admin_listen: String,
    #[arg(long, default_value = "", aliases = ["admin-token", "token"])]
    admin_token: String,
    // Control-sync (outbound to tunneld-control)
    #[arg(long, aliases = ["control-sync-endpoint", "control-sync-addr", "control-endpoint", "control-url", "sync-endpoint"])]
    control_sync_endpoint: Option<String>,
    #[arg(long, aliases = ["control-sync-signing-key", "signing-key", "sync-signing-key"])]
    control_sync_signing_key: Option<String>,
    #[arg(long, aliases = ["control-sync-ca", "sync-ca", "control-ca"])]
    control_sync_ca: Option<String>,
    #[arg(long, aliases = ["control-sync-cert", "sync-cert", "control-cert"])]
    control_sync_cert: Option<String>,
    #[arg(long, aliases = ["control-sync-key", "sync-key", "control-key"])]
    control_sync_key: Option<String>,
    #[arg(long, alias = "allow-unsigned", alias = "allow-unsigned-snapshots")]
    allow_unsigned_snapshots: bool,
    // TLS (production)
    #[arg(long, aliases = ["cert", "tls_cert", "certificate"])]
    cert_path: Option<String>,
    #[arg(long, aliases = ["key", "tls_key", "private_key"])]
    key_path: Option<String>,
    #[arg(long, aliases = ["certs_dir", "cert_dir"])]
    certs_dir: Option<String>,
    #[arg(long, aliases = ["ca", "ca_cert", "ca_bundle"])]
    ca_path: Option<String>,
    #[arg(long, aliases = ["tls_min", "min_tls_version"])]
    tls_min_version: Option<String>,
    // observability / logging
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
    #[arg(long)]
    log_sample_rate: Option<f64>,
    #[arg(long)]
    otlp_endpoint: Option<String>,
}

struct Registry {
    by_key: DashMap<String, Vec<quinn::Connection>>,
    registered: Mutex<std::collections::HashSet<usize>>,
}

impl Registry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            by_key: DashMap::new(),
            registered: Mutex::new(std::collections::HashSet::new()),
        })
    }
    async fn register(self: Arc<Self>, keys: Vec<String>, conn: quinn::Connection) {
        for k in keys {
            let mut entry = self.by_key.entry(k).or_default();
            if !entry.iter().any(|c| c.stable_id() == conn.stable_id()) {
                entry.push(conn.clone());
            }
        }

        // Spawn a pruning watcher only once per connection.
        let mut registered = self.registered.lock().await;
        let is_new = registered.insert(conn.stable_id());
        drop(registered);
        if is_new {
            let reg = self.clone();
            let conn2 = conn.clone();
            tokio::spawn(async move {
                conn2.closed().await;
                reg.remove_connection(&conn2).await;
            });
        }
    }
    async fn remove_connection(&self, conn: &quinn::Connection) {
        let id = conn.stable_id();
        for mut entry in self.by_key.iter_mut() {
            entry.value_mut().retain(|c| c.stable_id() != id);
        }
        self.by_key.retain(|_, v| !v.is_empty());
        let mut registered = self.registered.lock().await;
        registered.remove(&id);
    }
    fn resolve_candidates(&self, target: &str) -> Vec<quinn::Connection> {
        // Read-only selection; pruning is deferred to the connection-closed
        // watcher and to failure paths in the candidate loop.
        self.by_key
            .get(target)
            .map(|entry| {
                entry
                    .iter()
                    .filter(|c| c.close_reason().is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let json_logs = args.log_json
        || args.log_format.eq_ignore_ascii_case("json")
        || tunneld_core::tracing_init::json_from_env();
    let sample_rate = args
        .log_sample_rate
        .or_else(tunneld_core::tracing_init::sample_rate_from_env);
    tunneld_core::tracing_init::init_with_otlp(
        json_logs,
        sample_rate,
        None,
        args.otlp_endpoint.as_deref(),
    );
    // Ensure a single, consistent rustls crypto provider is installed before any
    // TLS key parsing or handshake occurs.
    tunneld_core::tls::install_crypto();
    let mut cfg: Option<EdgeConfig> = match &args.config {
        Some(p) => Some(tunneld_core::config::load_toml(std::path::Path::new(p))?),
        None => None,
    };
    let listen = cfg
        .as_ref()
        .filter(|c| !c.listen.is_empty())
        .map(|c| c.listen.clone())
        .unwrap_or_else(|| args.listen.clone());

    let dev_mode = args.dev_mode || cfg.as_ref().map(|c| c.dev_mode).unwrap_or(false);
    if dev_mode {
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let addr: SocketAddr = listen.parse()?;
    if dev_mode && !addr.ip().is_loopback() {
        anyhow::bail!("dev mode is not allowed on a non-loopback address");
    }

    // expected hash (Argon2id PHC or legacy SHA-256 hex)
    let expected = if let Some(h) = &args.service_token_hash {
        Some(h.clone())
    } else if let Some(t) = &args.service_token {
        Some(tunneld_core::auth::hash_secret_argon2(t.as_bytes())?)
    } else if let Some(c) = &cfg {
        if let Some(h) = &c.service_token_hash {
            Some(h.clone())
        } else if let Some(t) = &c.service_token {
            Some(tunneld_core::auth::hash_secret_argon2(t.as_bytes())?)
        } else {
            None
        }
    } else {
        None
    };

    if expected.is_none() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to start without authentication. \
             Pass --service-token/--service-token-hash or run with --dev-mode for development."
        );
    }

    // Resolve Zero Trust access token (if any) using the same precedence as the
    // service token: explicit token (hashed) over a provided hash, CLI over
    // config. (Resolved for consistency; the http-proxy edge reads its own
    // config/env independently to avoid mutating process-global state.)
    let access_expected = if let Some(h) = &args.access_token_hash {
        Some(h.clone())
    } else if let Some(t) = &args.access_token {
        Some(tunneld_core::auth::hash_secret_argon2(t.as_bytes())?)
    } else if let Some(c) = &cfg {
        if let Some(h) = &c.access_token_hash {
            Some(h.clone())
        } else if let Some(t) = &c.access_token {
            Some(tunneld_core::auth::hash_secret_argon2(t.as_bytes())?)
        } else {
            None
        }
    } else {
        None
    };
    // Consume the resolved hash: when supplied via CLI, fold it into the
    // in-memory config so the override is reflected in `cfg`.
    // Propagate the resolved hash both into the in-memory config (when loaded)
    // and into the environment, so an in-process http-proxy edge (run_edge)
    // honors CLI/config overrides even when no config file is loaded.
    if let Some(h) = &access_expected {
        if let Some(c) = cfg.as_mut() {
            c.access_token = None;
            c.access_token_hash = Some(h.clone());
        }
        std::env::set_var("TUNNELD_ACCESS_TOKEN_HASH", h);
    }
    if access_expected.is_some() {
        tracing::info!("Zero Trust access token configured");
    }

    // metrics
    if tunneld_core::metrics::install_prometheus().await.is_some() {
        tunneld_core::metrics::record_build_info();
    }

    let admin_addr: SocketAddr = args.admin_listen.parse()?;
    if args.admin_token.is_empty() {
        tracing::warn!(
            "no admin token configured; admin endpoints on loopback are unauthenticated"
        );
    }
    if args.admin_token.is_empty() && !admin_addr.ip().is_loopback() {
        tracing::warn!(
            "no admin token configured for non-loopback bind; endpoints will deny requests"
        );
    }
    if admin_addr.ip().is_unspecified() {
        tracing::warn!(%admin_addr, "admin server bound to all interfaces; consider 127.0.0.1");
    }

    let shutdown = tunneld_core::shutdown::signal_token();

    let registry = Registry::new();
    let admin_registry = AdminRegistry::new();

    // Local edge state (cordon/drain/snapshot flags) used for origin gating.
    let mut state = if let Some(c) = cfg.as_ref() {
        EdgeState::from_config(c)
    } else {
        EdgeState::new()
    };
    state.admin_registry = admin_registry.clone();
    let state = std::sync::Arc::new(state);

    // Local health surface (replaces the removed admin server).
    let health_state = state.clone();
    let shutdown_health = shutdown.clone();
    let health_handle = tokio::spawn(async move {
        let app = health::router(Some(health_state));
        match tokio::net::TcpListener::bind(admin_addr).await {
            Ok(listener) => {
                if let Err(e) = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { shutdown_health.cancelled().await })
                    .await
                {
                    tracing::error!(%e, "health server terminated unexpectedly");
                }
            }
            Err(e) => {
                tracing::error!(%e, %admin_addr, "failed to bind health listener");
            }
        }
    });

    let tls_min_version = args
        .tls_min_version
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.tls_min_version.clone()));
    let cert_path = args
        .cert_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.cert_path.clone()));
    let key_path = args
        .key_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.key_path.clone()));
    let certs_dir = args
        .certs_dir
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.certs_dir.clone()));

    let resolver = std::sync::Arc::new(tunneld_core::tls::SniCertResolver::new());
    let mut loaded = false;
    if let Some(dir) = &certs_dir {
        match resolver.load_dir(std::path::Path::new(dir)) {
            Ok(n) if n > 0 => {
                loaded = true;
                let r = resolver.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        let _ = r.reload();
                    }
                });
            }
            Ok(_) => {
                tracing::warn!(dir = %dir, "no certificates loaded from certs dir");
            }
            Err(e) => {
                tracing::error!(%e, dir = %dir, "failed to load certs dir");
            }
        }
    }
    if let (Some(c), Some(k)) = (&cert_path, &key_path) {
        let names = vec!["localhost".to_string()];
        match resolver.load_cert(std::path::Path::new(c), std::path::Path::new(k), &names) {
            Ok(()) => {
                loaded = true;
            }
            Err(e) => {
                tracing::error!(%e, cert = %c, key = %k, "failed to load cert/key");
            }
        }
    }

    // Optional ACME provisioning feeding the CertResolver hot-reload.
    #[cfg(feature = "acme")]
    {
        let acme_enabled = cfg
            .as_ref()
            .map(|c| c.acme_enabled || c.acme.is_some())
            .unwrap_or(false);
        if acme_enabled {
            let acme_cfg = cfg
                .as_ref()
                .and_then(|c| c.acme.clone())
                .unwrap_or_default();
            let provisioner =
                tunneld_core::acme::AcmeProvisioner::from_core_config(&acme_cfg, resolver.clone());
            tokio::spawn(async move {
                provisioner.run().await;
            });
            tracing::info!("ACME provisioning enabled");
        }
    }

    let tls_server_config = if loaded {
        tunneld_core::tls::server_config_with_resolver(resolver.clone(), tls_min_version.as_deref())
    } else {
        #[cfg(feature = "dev-tls")]
        {
            dev_server_config()
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            anyhow::bail!("no TLS certificate configured and dev-tls feature is disabled");
        }
    };

    let server_config = tls_server_config.clone();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!(%addr, "edge listening (QUIC)");

    let tcp_listener = TcpListener::bind(addr).await.map_err(|e| {
        tracing::error!(%addr, %e, "failed to bind TCP listener");
        e
    })?;

    let max_connections = args
        .max_connections
        .or_else(|| cfg.as_ref().and_then(|c| c.max_connections));
    let conn_semaphore =
        max_connections.map(|n| std::sync::Arc::new(tokio::sync::Semaphore::new(n)));

    // Start control-sync client task (shutdown-aware; never fails the edge).
    let control_sync_endpoint = args
        .control_sync_endpoint
        .clone()
        .or_else(|| std::env::var("TUNNELD_CONTROL_SYNC_ENDPOINT").ok())
        .or_else(|| std::env::var("CONTROL_SYNC_ENDPOINT").ok());
    let mut control_sync_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(endpoint) = control_sync_endpoint {
        let mut signing_key = args
            .control_sync_signing_key
            .clone()
            .or_else(|| std::env::var("TUNNELD_CONTROL_SYNC_SIGNING_KEY").ok())
            .map(|s| s.into_bytes())
            .unwrap_or_default();
        // Also accept hex-encoded keys.
        if signing_key.is_empty() {
            if let Ok(hex) = std::env::var("TUNNELD_CONTROL_SYNC_SIGNING_KEY_HEX") {
                signing_key = (0..hex.len())
                    .step_by(2)
                    .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                    .collect();
            }
        }
        let allow_unsigned = args.allow_unsigned_snapshots
            || dev_mode
            || std::env::var("TUNNELD_DEV_MODE").ok().as_deref() == Some("1")
            || std::env::var("TUNNELD_ALLOW_UNSIGNED_SNAPSHOTS")
                .ok()
                .as_deref()
                == Some("1");
        let mut client = ControlSyncClient::new(endpoint, state.clone());
        // mTLS configuration (paths or inline PEM).
        let ca = args.control_sync_ca.clone();
        let cert = args.control_sync_cert.clone();
        let key = args.control_sync_key.clone();
        if let (Some(ca), Some(cert), Some(key)) = (ca, cert, key) {
            let read = |s: String| -> String {
                if s.contains("-----BEGIN") {
                    s
                } else {
                    std::fs::read_to_string(&s).unwrap_or(s)
                }
            };
            let ca = read(ca);
            let cert = read(cert);
            let key = read(key);
            if let Ok(c) = client.clone().with_mtls_pem(&ca, &cert, &key) {
                client = c;
            } else {
                tracing::warn!("control-sync mTLS configuration failed; continuing without mTLS");
            }
        }
        client = client.with_signing_key(signing_key);
        client = client.with_unsigned(allow_unsigned);
        client = client.with_shutdown(shutdown.clone());
        let handle = crate::control_sync::spawn(client);
        control_sync_handle = Some(handle);
        tracing::info!("control-sync client task started");
    }

    // Spawn QUIC accept loop (rich path).
    let quic_conn_semaphore = conn_semaphore.clone();
    let quic_registry = registry.clone();
    let quic_admin_registry = admin_registry.clone();
    let quic_state = state.clone();
    let quic_expected = expected.clone();
    let quic_dev_mode = dev_mode;
    let shutdown_quic = shutdown.clone();
    let quic_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_quic.cancelled() => break,
                incoming = endpoint.accept() => {
                    match incoming {
                        Some(conn) => {
                            let conn = match conn.await {
                                Ok(c) => c,
                                Err(e) => { tracing::error!(%e, "accept failed"); continue; }
                            };
                            tracing::info!(remote = %conn.remote_address(), "connection accepted");
                            let registry = quic_registry.clone();
                            let admin_registry = quic_admin_registry.clone();
                            let expected = quic_expected.clone();
                            let dev_mode = quic_dev_mode;
                            let permit = if let Some(sem) = &quic_conn_semaphore {
                                match sem.clone().try_acquire_owned() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        tracing::warn!("max connections reached; rejecting");
                                        conn.close(0u32.into(), b"too many connections");
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            let state = quic_state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_conn(conn, registry, admin_registry, state, expected, dev_mode).await
                            });
                        }
                        None => break,
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    // Spawn TCP accept loop (yamux fallback path).
    let tcp_conn_semaphore = conn_semaphore.clone();
    let tcp_tls_cfg = tls_server_config.clone();
    let tcp_admin_registry = admin_registry.clone();
    let tcp_state = state.clone();
    let tcp_expected = expected.clone();
    let tcp_dev_mode = dev_mode;
    let shutdown_tcp = shutdown.clone();
    let tcp_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_tcp.cancelled() => break,
                res = tcp_listener.accept() => {
                    match res {
                        Ok((mut stream, peer)) => {
                            let cfg = tcp_tls_cfg.clone();
                            let admin_registry = tcp_admin_registry.clone();
                            let expected = tcp_expected.clone();
                            let dev_mode = tcp_dev_mode;
                            let peer_addr = peer;
                            let permit = if let Some(sem) = &tcp_conn_semaphore {
                                match sem.clone().try_acquire_owned() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        tracing::warn!(%peer, "max connections reached; rejecting TCP fallback");
                                        let _ = stream.shutdown().await;
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            let tcp_state = tcp_state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let acceptor = tokio_rustls::TlsAcceptor::from(cfg.clone());
                                match acceptor.accept(stream).await {
                                    Ok(tls) => {
                                        let is_h2 = tls
                                            .get_ref()
                                            .1
                                            .alpn_protocol()
                                            .map(|p| p == b"h2")
                                            .unwrap_or(false);
                                        if is_h2 {
                                            let state = tcp_state.clone();
                                            match Http2Transport::server_handshake(tls).await {
                                                Ok(t) => {
                                                    handle_transport(
                                                        Box::new(t),
                                                        admin_registry,
                                                        state,
                                                        expected,
                                                        dev_mode,
                                                        peer_addr,
                                                    )
                                                    .await
                                                }
                                                Err(e) => {
                                                    tracing::warn!(%peer, %e, "http2 accept error")
                                                }
                                            }
                                        } else {
                                            let state = tcp_state.clone();
                                            let transport = YamuxTransport::new_server_io(tls);
                                            handle_transport(
                                                Box::new(transport),
                                                admin_registry,
                                                state,
                                                expected,
                                                dev_mode,
                                                peer_addr,
                                            )
                                            .await;
                                        }
                                    }
                                    Err(e) => tracing::warn!(%peer, %e, "tls accept error"),
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(%e, "tcp accept error");
                        }
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    // Observe quic + tcp without coupling.
    let mut quic_handle = Some(quic_handle);
    let mut tcp_handle = Some(tcp_handle);
    tokio::select! {
        r = quic_handle.as_mut().unwrap(), if quic_handle.is_some() => {
            tracing::error!(?r, "QUIC accept loop terminated");
            quic_handle = None;
        }
        r = tcp_handle.as_mut().unwrap(), if tcp_handle.is_some() => {
            tracing::error!(?r, "TCP accept loop terminated");
            tcp_handle = None;
        }
        _ = shutdown.cancelled() => {}
    }
    shutdown.cancel();
    if let Some(h) = quic_handle {
        let _ = h.await;
    }
    if let Some(h) = tcp_handle {
        let _ = h.await;
    }
    match health_handle.await {
        Ok(()) => {}
        Err(e) => tracing::error!(%e, "health task panicked"),
    }
    if let Some(h) = control_sync_handle {
        match h.await {
            Ok(()) => {}
            Err(e) => tracing::error!(%e, "control-sync task panicked"),
        }
    }
    Ok(())
}

async fn handle_conn(
    conn: quinn::Connection,
    registry: Arc<Registry>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
) {
    // Track the tunnel id registered on each connection so that
    // SendLocalConfiguration messages arriving on a separate stream can be
    // keyed by the real tunnel id instead of a shared nil key.
    let tunnel_ids: Arc<DashMap<usize, [u8; 16]>> = Arc::new(DashMap::new());
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let conn = conn.clone();
                let registry = registry.clone();
                let admin_registry = admin_registry.clone();
                let state = state.clone();
                let tunnel_ids = tunnel_ids.clone();
                tokio::spawn(handle_stream(
                    conn,
                    send,
                    recv,
                    registry,
                    admin_registry,
                    state,
                    expected.clone(),
                    dev_mode,
                    tunnel_ids,
                ));
            }
            Err(e) => {
                tracing::debug!(%e, "accept_bi ended");
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    registry: Arc<Registry>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
    tunnel_ids: Arc<DashMap<usize, [u8; 16]>>,
) -> anyhow::Result<()> {
    let request_id = uuid::Uuid::new_v4().to_string();
    tracing::debug!(request_id = %request_id, "handling stream");
    // read first frame
    let mut buf4 = [0u8; 4];
    if let Err(e) = recv.read_exact(&mut buf4).await {
        tracing::debug!(%e, "failed to read first frame");
        return Ok(());
    }
    let len = u32::from_be_bytes(buf4) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        tracing::warn!(len, "frame too large");
        return Ok(());
    }
    let mut payload = vec![0u8; len];
    if let Err(e) = recv.read_exact(&mut payload).await {
        tracing::debug!(%e, "failed to read frame payload");
        return Ok(());
    }
    let env: Envelope = match tunneld_proto::decode(&payload) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(%e, "decode envelope");
            return Ok(());
        }
    };

    match env.kind {
        MessageKind::RegisterConnection => {
            let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(%e, "decode register");
                    return Ok(());
                }
            };
            // Enforce protocol version compatibility (no silent downgrades).
            if env.version < tunneld_proto::PROTOCOL_VERSION {
                tracing::warn!(
                    version = env.version,
                    "origin protocol version below edge minimum"
                );
                return Ok(());
            }
            if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
                tracing::warn!(
                    min = reg.min_protocol_version,
                    "origin requires newer protocol than edge supports"
                );
                return Ok(());
            }
            if tunneld_proto::validation::Validate::validate(&reg).is_err() {
                tracing::warn!("origin registration rejected: invalid registration");
                return Ok(());
            }
            // Authenticate the origin before registration.
            let origin_ok = match &expected {
                Some(exp) => tunneld_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, exp),
                None => dev_mode,
            };
            if !origin_ok {
                tracing::warn!(account = %reg.auth.account_tag, "invalid origin credentials");
                tunneld_core::metrics::errors_inc("auth");
                let _ = send.finish();
                return Ok(());
            }
            if state.is_cordoned() {
                tracing::warn!("origin registration rejected: edge cordoned");
                let _ = send.finish();
                return Ok(());
            }
            if state.is_tunnel_draining(reg.tunnel_id) {
                tracing::warn!("origin registration rejected: tunnel draining");
                let _ = send.finish();
                return Ok(());
            }
            tracing::info!(conn_index = reg.conn_index, account = %reg.auth.account_tag, "registered origin");
            let mut keys = vec![reg.auth.account_tag.clone()];
            // Only register a tunnel-id key when the origin provides a unique one;
            // a zeroed id is shared by every origin and would create a catch-all bucket.
            if reg.tunnel_id != [0u8; 16] {
                keys.push(tunneld_core::auth::hex_encode(&reg.tunnel_id));
            }
            registry.register(keys, conn.clone()).await;
            tunnel_ids.insert(conn.stable_id(), reg.tunnel_id);

            // management / observability: register into admin registry
            let conn_uuid_str = Uuid::new_v4().to_string();
            admin_registry.register(
                reg.tunnel_id,
                ConnectionInfo {
                    conn_uuid: conn_uuid_str.clone(),
                    tunnel_id: admin::hex_encode(&reg.tunnel_id),
                    account_tag: reg.auth.account_tag.clone(),
                    tenant_id: reg.auth.account_tag.clone(),
                    tenant: reg.auth.account_tag.clone(),
                    account_id: reg.auth.account_tag.clone(),
                    account: reg.auth.account_tag.clone(),
                    remote: conn.remote_address().to_string(),
                },
            );
            let admin_reg = admin_registry.clone();
            let tid = reg.tunnel_id;
            let cuuid = conn_uuid_str.clone();
            let conn_for_watch = conn.clone();
            let tunnel_ids_for_watch = tunnel_ids.clone();
            tokio::spawn(async move {
                conn_for_watch.closed().await;
                admin_reg.unregister_connection(tid, &cuuid);
                admin_reg.remove_local_configuration(tid);
                tunnel_ids_for_watch.remove(&conn_for_watch.stable_id());
            });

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
            let resp_payload = tunneld_proto::encode(&resp)?;
            let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
            let bytes = tunneld_proto::encode(&resp_env)?;
            send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
            send.write_all(&bytes).await?;
            send.flush().await?;
            // Handle follow-up control messages on the registration stream.
            loop {
                let mut buf4 = [0u8; 4];
                if recv.read_exact(&mut buf4).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(buf4) as usize;
                if len > tunneld_proto::MAX_FRAME_SIZE {
                    break;
                }
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let env: Envelope = match tunneld_proto::decode(&payload) {
                    Ok(e) => e,
                    Err(_) => break,
                };
                match env.kind {
                    MessageKind::SendLocalConfiguration => {
                        match tunneld_proto::decode::<SendLocalConfiguration>(&env.payload) {
                            Ok(slc) => {
                                admin_registry.store_local_configuration(reg.tunnel_id, slc);
                            }
                            Err(e) => {
                                tracing::warn!(%e, "failed to decode SendLocalConfiguration");
                            }
                        }
                    }
                    MessageKind::Heartbeat => {
                        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                        if let Ok(bytes) = tunneld_proto::encode(&ack) {
                            let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                            let _ = send.write_all(&bytes).await;
                            let _ = send.flush().await;
                        }
                    }
                    _ => {}
                }
            }
        }
        MessageKind::Heartbeat => {
            let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
            if let Ok(bytes) = tunneld_proto::encode(&ack) {
                let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                let _ = send.write_all(&bytes).await;
                let _ = send.flush().await;
            }
            let _ = send.finish();
            return Ok(());
        }
        MessageKind::SendLocalConfiguration => {
            match tunneld_proto::decode::<SendLocalConfiguration>(&env.payload) {
                Ok(slc) => {
                    if let Some(entry) = tunnel_ids.get(&conn.stable_id()) {
                        admin_registry.store_local_configuration(*entry, slc);
                    } else {
                        tracing::warn!(
                            "SendLocalConfiguration arrived before registration; skipping storage"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, "failed to decode SendLocalConfiguration");
                }
            }
            let _ = send.finish();
            return Ok(());
        }
        MessageKind::ClientOpen => {
            tracing::info!("client open received");
            tunneld_core::metrics::streams_inc();
            let _stream_start = std::time::Instant::now();
            let co: ClientOpen = match tunneld_proto::decode(&env.payload) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(%e, "decode client open");
                    send_ack(&mut send, false, Some("bad frame")).await?;
                    return Ok(());
                }
            };

            // validate token
            let token_ok = match &expected {
                Some(exp) => {
                    tunneld_core::auth::verify_secret_auto(co.service_token.as_bytes(), exp)
                }
                None => dev_mode,
            };
            if !token_ok {
                tracing::warn!("invalid service token");
                tunneld_core::metrics::errors_inc("auth");
                send_ack(&mut send, false, Some("invalid service token")).await?;
                return Ok(());
            }

            tracing::info!(target=%co.target, "resolving origin");
            let candidates = registry.resolve_candidates(&co.target);
            if candidates.is_empty() {
                send_ack(&mut send, false, Some("no origin tunnel")).await?;
                return Ok(());
            }

            // Try each candidate until one accepts a stream, pruning failures.
            let mut selected: Option<(quinn::SendStream, quinn::RecvStream)> = None;
            let mut last_err: Option<String> = Some("no healthy origin".to_string());
            for c in candidates {
                // Re-check liveness immediately before use.
                if c.close_reason().is_some() {
                    registry.remove_connection(&c).await;
                    continue;
                }
                tracing::info!("opening bi to origin");
                match tokio::time::timeout(std::time::Duration::from_secs(5), c.open_bi()).await {
                    Ok(Ok((s, r))) => {
                        selected = Some((s, r));
                        break;
                    }
                    Ok(Err(e)) => {
                        registry.remove_connection(&c).await;
                        last_err = Some(e.to_string());
                    }
                    Err(_) => {
                        registry.remove_connection(&c).await;
                        last_err = Some("open_bi timed out".to_string());
                    }
                }
            }
            let (origin_send, origin_recv) = match selected {
                Some(v) => v,
                None => {
                    send_ack(
                        &mut send,
                        false,
                        Some(last_err.as_deref().unwrap_or("no origin tunnel")),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let mut origin_qs = QuinnBiStream {
                send: origin_send,
                recv: origin_recv,
            };

            tracing::info!("sending ack");
            send_ack(&mut send, true, None).await?;

            let mut client_qs = QuinnBiStream { send, recv };
            let _stream_guard = tunneld_core::metrics::streams_active_guard();
            let r = tokio::io::copy_bidirectional(&mut client_qs, &mut origin_qs).await;
            tunneld_core::metrics::stream_duration_seconds(_stream_start.elapsed().as_secs_f64());
            if r.is_err() {
                tunneld_core::metrics::errors_inc("proxy");
            }
            match &r {
                Ok(_) => tracing::info!(?r, "edge proxy ended"),
                Err(e) => tracing::warn!(%e, "edge proxy failed"),
            }
        }
        other => {
            tracing::warn!(?other, "unexpected first message");
        }
    }
    Ok(())
}

async fn send_ack(send: &mut quinn::SendStream, ok: bool, err: Option<&str>) -> anyhow::Result<()> {
    let ack = ClientOpenAck {
        ok,
        error: err.map(|s| s.to_string()),
    };
    let ack_payload = tunneld_proto::encode(&ack)?;
    let ack_env = Envelope::new(MessageKind::ClientOpenAck, ack_payload);
    let bytes = tunneld_proto::encode(&ack_env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

/// Handles a yamux/TLS fallback origin connection.
///
/// Note: fallback connections are registered in the admin registry for
/// observability only. They are not added to the routing `Registry` (which is
/// keyed on `quinn::Connection`), so they cannot currently serve proxied
/// eyeball traffic; full routing parity for fallback is a follow-up.
/// RAII guard ensuring fallback registrations are cleaned up even if the
/// transport task is aborted or panics.
type FallbackEntries = std::sync::Arc<std::sync::Mutex<Vec<([u8; 16], String)>>>;

struct FallbackRegGuard {
    admin_registry: AdminRegistry,
    entries: FallbackEntries,
}

impl Drop for FallbackRegGuard {
    fn drop(&mut self) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entries = std::mem::take(&mut *g);
        for (tid, cuuid) in entries {
            self.admin_registry.unregister_connection(tid, &cuuid);
        }
    }
}

async fn handle_transport(
    transport: Box<dyn TunnelTransport>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
    peer: std::net::SocketAddr,
) {
    let entries = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let _guard = FallbackRegGuard {
        admin_registry: admin_registry.clone(),
        entries: entries.clone(),
    };
    loop {
        match transport.accept_bi().await {
            Ok((stream, _)) => {
                let (mut recv, mut send) = tokio::io::split(stream);
                // read one frame
                let mut buf = vec![0u8; 4];
                if recv.read_exact(&mut buf).await.is_err() {
                    tracing::debug!("stream closed before length prefix");
                    continue;
                }
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() {
                    tracing::debug!("stream closed before full payload");
                    continue;
                }
                let env: Envelope = match tunneld_proto::decode(&payload) {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::error!(%e, "decode envelope");
                        continue;
                    }
                };
                if env.kind != MessageKind::RegisterConnection {
                    tracing::warn!(?env.kind, "unexpected first message");
                    continue;
                }
                let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::error!(%e, "decode register");
                        continue;
                    }
                };
                // Enforce protocol version compatibility (no silent downgrades).
                if env.version < tunneld_proto::PROTOCOL_VERSION {
                    tracing::warn!(
                        version = env.version,
                        "origin protocol version below edge minimum"
                    );
                    continue;
                }
                if tunneld_proto::PROTOCOL_VERSION < reg.min_protocol_version {
                    tracing::warn!(
                        min = reg.min_protocol_version,
                        "origin requires newer protocol than edge supports"
                    );
                    continue;
                }
                if tunneld_proto::validation::Validate::validate(&reg).is_err() {
                    tracing::warn!("origin registration rejected: invalid registration");
                    continue;
                }
                if state.is_cordoned() {
                    tracing::warn!("origin registration rejected: edge cordoned");
                    continue;
                }
                if state.is_tunnel_draining(reg.tunnel_id) {
                    tracing::warn!("origin registration rejected: tunnel draining");
                    continue;
                }
                // Authenticate origin (consistent with QUIC path).
                let origin_ok = match &expected {
                    Some(exp) => {
                        tunneld_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, exp)
                    }
                    None => dev_mode,
                };
                if !origin_ok {
                    tracing::warn!(account = %reg.auth.account_tag, "invalid origin credentials");
                    tunneld_core::metrics::errors_inc("auth");
                    // Send an explicit failure response so the origin doesn't block on read_exact.
                    let err_payload =
                        match tunneld_proto::encode(&tunneld_proto::ProtoErrorPayload {
                            code: 401,
                            message: "invalid origin credentials".into(),
                            retryable: false,
                        }) {
                            Ok(b) => b,
                            Err(e) => {
                                tracing::error!(%e, "encode auth error payload");
                                let _ = send.shutdown().await;
                                continue;
                            }
                        };
                    let err_env = Envelope::new(MessageKind::Error, err_payload);
                    if let Ok(bytes) = tunneld_proto::encode(&err_env) {
                        if send
                            .write_all(&(bytes.len() as u32).to_be_bytes())
                            .await
                            .is_err()
                            || send.write_all(&bytes).await.is_err()
                            || send.flush().await.is_err()
                        {
                            let _ = send.shutdown().await;
                        }
                    }
                    continue;
                }
                tracing::info!(conn_index = reg.conn_index, account = %reg.auth.account_tag, "registered origin");

                // Admin registry registration (parity with QUIC path).
                let conn_uuid_str = uuid::Uuid::new_v4().to_string();
                admin_registry.register(
                    reg.tunnel_id,
                    admin::ConnectionInfo {
                        conn_uuid: conn_uuid_str.clone(),
                        tunnel_id: admin::hex_encode(&reg.tunnel_id),
                        account_tag: reg.auth.account_tag.clone(),
                        tenant_id: reg.auth.account_tag.clone(),
                        tenant: reg.auth.account_tag.clone(),
                        account_id: reg.auth.account_tag.clone(),
                        account: reg.auth.account_tag.clone(),
                        remote: peer.to_string(),
                    },
                );
                entries
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((reg.tunnel_id, conn_uuid_str.clone()));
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
                let resp_payload = match tunneld_proto::encode(&resp) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!(%e, "encode register response");
                        return;
                    }
                };
                let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
                let bytes = match tunneld_proto::encode(&resp_env) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!(%e, "encode envelope");
                        return;
                    }
                };
                if send
                    .write_all(&(bytes.len() as u32).to_be_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if send.write_all(&bytes).await.is_err() {
                    break;
                }
                if send.flush().await.is_err() {
                    break;
                }
                // Cleanly close the response stream so peers do not observe
                // a CANCEL reset when the handle is dropped.
                let _ = send.shutdown().await;
                // Return to accept_bi immediately to service subsequent streams.
            }
            Err(e) => {
                tracing::info!(%e, "accept_bi ended");
                break;
            }
        }
    }
    // Cleanup is handled by FallbackRegGuard on drop (including early
    // returns / cancellation), so there is nothing to do here.
    drop(_guard);
}

pub async fn run_binary(args: Args) -> anyhow::Result<()> {
    run(args).await
}
