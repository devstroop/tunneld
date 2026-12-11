use arc_swap::ArcSwap;
use clap::Parser;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use quinn::crypto::rustls::QuicClientConfig;
use tunneld_core::tls::dev_client_config;
use tunneld_core::transport::http2::Http2Transport;
use tunneld_core::transport::quic::QuinnBiStream;
use tunneld_core::transport::quic::QuinnTransport;
use tunneld_core::transport::yamux::YamuxTransport;
use tunneld_core::transport::Transport;
use tunneld_core::TunnelTransport;
use tunneld_proto::{
    self, ConnectionOptions, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    TunnelAuth,
};

use tunneld_core::config::{load_toml, shared_config, OriginConfig};
use tunneld_core::shutdown::signal_token;
use tunneld_origin::ingress::IngressTable;
use tunneld_origin::management::{serve_management_with_shutdown, ManagementConfig};
use tunneld_origin::supervisor::{ConnTracker, OriginSupervisor, ReloadStatus};
use tunneld_origin::SharedIngress;
use uuid::Uuid;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    edge: String,
    #[arg(short, long)]
    config: Option<PathBuf>,
    // multi-ha / config mode
    #[arg(long, default_value = "dev")]
    account_tag: String,
    #[arg(long, default_value = "secret")]
    tunnel_secret: String,
    #[arg(long, default_value_t = 4)]
    ha_connections: u8,
    // client-access mode
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    target: String,
    #[arg(long)]
    url: Option<String>,
    #[arg(short, long, default_value = "default")]
    account: String,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
    // management / observability
    #[arg(long, default_value = "127.0.0.1:20241", aliases = ["management-address", "management-addr", "management", "metrics"])]
    management_listen: String,
    #[arg(long, default_value = "", aliases = ["label", "hostname-label"])]
    management_label: String,
    #[arg(long, default_value = "1.1.1.1:80")]
    management_service_ip: String,
    #[arg(long, default_value = "true", action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    management_diagnostics: bool,
    #[arg(long)]
    management_token: Option<String>,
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let json_logs = args.log_json
        || args.log_format.eq_ignore_ascii_case("json")
        || tunneld_core::tracing_init::json_from_env();
    let sample_rate = args
        .log_sample_rate
        .or_else(tunneld_core::tracing_init::sample_rate_from_env);
    tunneld_core::tracing_init::init_with_options_and_otlp(
        json_logs,
        sample_rate,
        None,
        args.otlp_endpoint.as_deref(),
    );
    let _tracing_guard = tunneld_core::tracing_init::ShutdownGuard::new();
    tunneld_core::tls::install_crypto();
    // metrics
    if tunneld_core::metrics::install_prometheus().await.is_some() {
        tunneld_core::metrics::record_build_info();
    }

    let client_access_mode = args.dev_mode || args.service_token.is_some() || args.url.is_some();

    let shutdown = signal_token();

    let mgmt_ingress: SharedIngress = Arc::new(ArcSwap::from_pointee(IngressTable::default()));
    let mgmt_tracker = ConnTracker::new();
    let mgmt_reload = Arc::new(Mutex::new(ReloadStatus::default()));

    // management server
    let mgmt_addr: SocketAddr = args.management_listen.parse()?;
    if mgmt_addr.ip().is_unspecified() {
        tracing::warn!(%mgmt_addr, "management server bound to all interfaces; consider 127.0.0.1");
    }
    if args.management_token.is_none() && !mgmt_addr.ip().is_loopback() {
        tracing::warn!(
            "no management token configured for non-loopback bind; endpoints will deny requests"
        );
    }
    let mgmt_cfg = ManagementConfig {
        listen: mgmt_addr,
        connector_id: Uuid::new_v4(),
        label: args.management_label.clone(),
        service_ip: args.management_service_ip.clone(),
        enable_diagnostics: args.management_diagnostics,
        admin_token: args.management_token.clone().filter(|t| !t.is_empty()),
        config: None,
        ingress: Some(mgmt_ingress.clone()),
        conn_tracker: Some(mgmt_tracker.clone()),
        reload_status: Some(mgmt_reload.clone()),
    };
    let shutdown_for_mgmt = shutdown.clone();
    let mut mgmt_task =
        tokio::spawn(
            async move { serve_management_with_shutdown(mgmt_cfg, shutdown_for_mgmt).await },
        );

    if args.edge.starts_with("ws://") || args.edge.starts_with("wss://") {
        anyhow::bail!("websocket transport is not supported");
    }

    // Fallback transport path (yamux over TCP/TLS) for non-QUIC edge URLs.
    if is_fallback_scheme(&args.edge) {
        let (_prefer_quic, addr, server_name) = parse_target(&args.edge)?;
        tracing::info!(%addr, %server_name, "origin starting (fallback)");

        let candidates = tunneld_core::transport::transport_order(&args.edge);
        type TransportFuture = std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<Box<dyn TunnelTransport>>> + Send>,
        >;
        let mut futs: Vec<TransportFuture> = Vec::new();
        for c in candidates {
            match c {
                Transport::Quic | Transport::QUIC => {
                    let client_config = dev_client_config();
                    let quic_client_config = Arc::new(
                        QuicClientConfig::try_from(client_config.as_ref().clone())
                            .map_err(|e| anyhow::anyhow!("{}", e))?,
                    );
                    let addr_q = addr;
                    let sn = server_name.clone();
                    futs.push(Box::pin(async move {
                        let conn = timeout(
                            Duration::from_secs(3),
                            connect_quic(addr_q, quic_client_config, sn),
                        )
                        .await??;
                        Ok(Box::new(QuinnTransport { conn }) as Box<dyn TunnelTransport>)
                    }));
                }
                Transport::Http2
                | Transport::H2
                | Transport::HTTP2
                | Transport::Http
                | Transport::Https => {
                    let cfg = tunneld_core::tls::dev_http2_client_config();
                    let addr_h = addr;
                    let sn = server_name.clone();
                    futs.push(Box::pin(async move {
                        let t = timeout(
                            Duration::from_secs(3),
                            Http2Transport::connect_tcp(addr_h, cfg, &sn),
                        )
                        .await??;
                        Ok(Box::new(t) as Box<dyn TunnelTransport>)
                    }));
                }
                Transport::Yamux
                | Transport::Tcp
                | Transport::TCP
                | Transport::Tls
                | Transport::TLS => {
                    let cfg = dev_client_config();
                    let addr_y = addr;
                    let sn = server_name.clone();
                    futs.push(Box::pin(async move {
                        let t = timeout(
                            Duration::from_secs(3),
                            YamuxTransport::connect_tcp(addr_y, cfg, &sn),
                        )
                        .await??;
                        Ok(Box::new(t) as Box<dyn TunnelTransport>)
                    }));
                }
                Transport::Ws
                | Transport::WS
                | Transport::Wss
                | Transport::WebSocket
                | Transport::Websocket => {
                    futs.push(Box::pin(async move {
                        anyhow::bail!("websocket transport is not supported")
                    }));
                }
                _ => {
                    tracing::warn!(?c, "skipping unsupported transport candidate");
                }
            }
        }
        if futs.is_empty() {
            anyhow::bail!("no supported transport candidates for {}", args.edge);
        }
        let (transport, _) = futures::future::select_ok(futs)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        tracing::info!("connected to edge");
        register_transport(&*transport).await?;
        tracing::info!("registered");

        // Stay connected for the lifetime of the process; do not auto-exit.
        // The origin remains registered with the edge until a shutdown signal.
        // Supervise the management server alongside the shutdown token so an
        // early management failure is surfaced instead of being swallowed.
        let mut mgmt_done = false;
        tokio::select! {
            _ = shutdown.cancelled() => {}
            res = &mut mgmt_task => {
                mgmt_done = true;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "management server failed"),
                    Err(e) => tracing::error!(%e, "management task panicked"),
                }
                shutdown.cancel();
            }
        }
        transport.close("shutdown").await;
        shutdown.cancel();
        if !mgmt_done {
            let _ = mgmt_task.await;
        }
        return Ok(());
    }

    if !client_access_mode {
        // Multi-HA / config-managed mode (preserves prior features).
        let (cfg, watch_path) = if let Some(path) = &args.config {
            match load_toml::<OriginConfig>(path) {
                Ok(c) => (c, Some(path.clone())),
                Err(e) => {
                    tracing::error!(error = %e, path = %path.display(), "failed to parse config file; falling back to CLI defaults (hot-reload disabled)");
                    (
                        OriginConfig {
                            edge_url: args.edge.clone(),
                            account_tag: args.account_tag.clone(),
                            tunnel_secret: args.tunnel_secret.clone(),
                            ha_connections: args.ha_connections,
                            ..Default::default()
                        },
                        None,
                    )
                }
            }
        } else {
            (
                OriginConfig {
                    edge_url: args.edge.clone(),
                    account_tag: args.account_tag.clone(),
                    tunnel_secret: args.tunnel_secret.clone(),
                    ha_connections: args.ha_connections,
                    ..Default::default()
                },
                None,
            )
        };
        let store = shared_config(cfg);

        let supervisor = OriginSupervisor {
            config: store,
            config_path: watch_path,
            edge_addr: args.edge,
            server_name: "localhost".into(),
            token: shutdown.clone(),
            tracker: mgmt_tracker.clone(),
            ingress: Some(mgmt_ingress.clone()),
            http_upstream: None,
            config_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            reload_status: Some(mgmt_reload.clone()),
            pop_candidates: Vec::new(),
        };
        let mut sup_handle = tokio::spawn(async move { supervisor.run().await });

        tokio::select! {
            res = &mut mgmt_task => {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "management server failed"),
                    Err(e) => tracing::error!(%e, "management task panicked"),
                }
            }
            res = &mut sup_handle => {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "supervisor failed"),
                    Err(e) => tracing::error!(%e, "supervisor task panicked"),
                }
            }
        }
        shutdown.cancel();
        let _ = mgmt_task.await;
        let _ = sup_handle.await;
        return Ok(());
    }

    // Client-access bridge mode.
    use rand::RngCore;
    let service_token = args.service_token.clone().unwrap_or_default();
    let dev_mode = args.dev_mode;
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    let addr: SocketAddr = args.edge.parse()?;
    if dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let mut tunnel_id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut tunnel_id);
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    tracing::info!("connected to edge");

    let (mut send, mut recv) = conn.open_bi().await?;
    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: args.account.clone(),
            tunnel_secret: service_token.as_bytes().to_vec(),
        },
        tunnel_id,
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
    let reg_bytes = tunneld_proto::encode(&reg)?;
    let env = Envelope::new(MessageKind::RegisterConnection, reg_bytes);
    let bytes = tunneld_proto::encode(&env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;

    let mut buf = [0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes(buf) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let resp_env: Envelope = tunneld_proto::decode(&payload)?;
    if resp_env.kind == MessageKind::Error {
        let msg = match tunneld_proto::decode::<tunneld_proto::ProtoErrorPayload>(&resp_env.payload)
        {
            Ok(p) => p.message,
            Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
        };
        anyhow::bail!("edge registration failed: {}", msg);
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
    tracing::info!(?resp, "registered");
    drop(send);
    drop(recv);

    let target = if let Some(url) = &args.url {
        origin_target_from_url(url)?
    } else {
        args.target.clone()
    };
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => { break; }
            res = conn.accept_bi() => {
                match res {
                    Ok((send, recv)) => {
                        let target = target.clone();
                        tokio::spawn(async move {
                            let mut qs = QuinnBiStream { send, recv };
                            match TcpStream::connect(&target).await {
                                Ok(mut tcp) => {
                                    let r = tokio::io::copy_bidirectional(&mut tcp, &mut qs).await;
                                    tracing::info!(?r, "origin bridge ended");
                                }
                                Err(e) => {
                                    tracing::warn!(%e, "origin failed to connect target");
                                    let _ = qs.send.finish();
                                    drop(qs);
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(%e, "accept_bi ended");
                        break;
                    }
                }
            }
        }
    }
    shutdown.cancel();
    let _ = mgmt_task.await;
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}

fn parse_target(s: &str) -> anyhow::Result<(bool, std::net::SocketAddr, String)> {
    // Derive a server name / SNI host from the edge URL.
    let host_candidate = s.split("://").nth(1).unwrap_or(s);
    let host_candidate = host_candidate.split('/').next().unwrap_or(host_candidate);
    // Properly split a host (including bracketed IPv6 literals) from an
    // optional port, instead of naively splitting on ':'.
    let server_name = if host_candidate.starts_with('[') {
        host_candidate
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("localhost")
            .to_string()
    } else if let Some(idx) = host_candidate.rfind(':') {
        let (h, p) = host_candidate.split_at(idx);
        if !h.is_empty() && p[1..].chars().all(|c| c.is_ascii_digit()) {
            h.to_string()
        } else {
            host_candidate.to_string()
        }
    } else {
        if host_candidate.is_empty() {
            "localhost".to_string()
        } else {
            host_candidate.to_string()
        }
    };
    let (quic, rest) = if let Some(r) = s.strip_prefix("quic://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("tls://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("yamux://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("http2://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("h2://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("wss://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("auto://") {
        (true, r)
    } else {
        (true, s)
    };
    let rest = rest.split('/').next().unwrap_or(rest);
    let addr = resolve_addr(rest)?;
    Ok((quic, addr, server_name))
}

fn resolve_addr(rest: &str) -> anyhow::Result<std::net::SocketAddr> {
    if let Ok(a) = rest.parse::<std::net::SocketAddr>() {
        return Ok(a);
    }
    if let Ok(it) = rest.to_socket_addrs() {
        let mut addrs: Vec<std::net::SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    let with_port = format!("{}:4433", rest);
    if let Ok(it) = with_port.to_socket_addrs() {
        let mut addrs: Vec<std::net::SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    anyhow::bail!("invalid or unresolvable address: {:?}", rest)
}

async fn connect_quic(
    addr: std::net::SocketAddr,
    quic_client_config: Arc<QuicClientConfig>,
    server_name: String,
) -> anyhow::Result<quinn::Connection> {
    let client_config = quinn::ClientConfig::new(quic_client_config);
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let sn = if server_name.is_empty() {
        "localhost".to_string()
    } else {
        server_name
    };
    let conn = endpoint.connect(addr, &sn)?.await?;
    Ok(conn)
}

async fn register_transport(transport: &dyn TunnelTransport) -> anyhow::Result<()> {
    let (stream, _) = transport
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let (mut recv, mut send) = tokio::io::split(stream);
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
    let env = Envelope::new(
        MessageKind::RegisterConnection,
        tunneld_proto::encode(&reg)?,
    );
    let bytes = tunneld_proto::encode(&env)?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        send.write_all(&bytes).await?;
        send.flush().await?;
        let _ = send.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await??;

    let mut buf = vec![0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        recv.read_exact(&mut buf),
    )
    .await??;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        recv.read_exact(&mut payload),
    )
    .await??;
    let resp_env: Envelope = tunneld_proto::decode(&payload)?;
    // Surface auth/registration errors from older edges before version gating.
    if resp_env.kind == MessageKind::Error {
        let msg = match tunneld_proto::decode::<tunneld_proto::ProtoErrorPayload>(&resp_env.payload)
        {
            Ok(p) => p.message,
            Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
        };
        anyhow::bail!("edge registration failed: {}", msg);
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
    Ok(())
}

fn origin_target_from_url(url: &str) -> anyhow::Result<String> {
    if url.contains("://") {
        let parsed =
            url::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid --url {:?}: {}", url, e))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("invalid --url {:?}: missing host", url))?;
        let host = if matches!(parsed.host(), Some(url::Host::Ipv6(_))) {
            format!("[{}]", host)
        } else {
            host.to_string()
        };
        let port = parsed
            .port()
            .or_else(|| parsed.port_or_known_default())
            .unwrap_or(80);
        Ok(format!("{}:{}", host, port))
    } else {
        let rest = url.split('/').next().unwrap_or(url);
        if rest.is_empty() {
            anyhow::bail!("invalid --url {:?}: missing host", url);
        }
        // Preserve schemeless host[:port] inputs (including bracketed IPv6).
        if rest.starts_with('[') {
            // Bracketed IPv6 literal: an explicit port appears as "]:<digits>".
            if let Some(bracket) = rest.find(']') {
                let after = &rest[bracket + 1..];
                if let Some(port_str) = after.strip_prefix(':') {
                    if port_str.is_empty() {
                        anyhow::bail!("invalid --url {:?}: missing port after ']'", url)
                    }
                    if !port_str.chars().all(|c| c.is_ascii_digit()) {
                        anyhow::bail!("invalid --url {:?}: port must be numeric", url)
                    }
                    match port_str.parse::<u16>() {
                        Ok(port) if port >= 1 => return Ok(rest.to_string()),
                        _ => {
                            anyhow::bail!("invalid --url {:?}: port must be in 1..=65535", url)
                        }
                    }
                }
            }
            Ok(format!("{}:80", rest))
        } else if rest.matches(':').count() == 1 {
            // A single colon indicates host:port; only treat a trailing numeric
            // port as a port separator.
            if let Some(idx) = rest.rfind(':') {
                let (h, p) = rest.split_at(idx);
                if !h.is_empty() && p[1..].chars().all(|c| c.is_ascii_digit()) {
                    match p[1..].parse::<u16>() {
                        Ok(port) if port >= 1 => return Ok(rest.to_string()),
                        _ => {
                            anyhow::bail!("invalid --url {:?}: port must be in 1..=65535", url)
                        }
                    }
                }
            }
            anyhow::bail!("invalid --url {:?}: expected host:port", url)
        } else if rest.contains(':') {
            // Multiple colons => unbracketed IPv6 literal; append default port.
            Ok(format!("{}:80", rest))
        } else {
            Ok(format!("{}:80", rest))
        }
    }
}

fn is_fallback_scheme(s: &str) -> bool {
    tunneld_core::is_fallback_scheme(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_parsing_http2() {
        for scheme in ["http2://", "h2://"] {
            let url = format!("{}127.0.0.1:4433", scheme);
            let (prefer_quic, addr, server_name) = parse_target(&url).unwrap();
            assert!(!prefer_quic);
            assert_eq!(addr, "127.0.0.1:4433".parse().unwrap());
            assert!(!server_name.is_empty());
        }
    }

    #[test]
    fn scheme_fallback_includes_http2() {
        assert!(tunneld_core::is_fallback_scheme("http2://127.0.0.1:4433"));
        assert!(tunneld_core::is_fallback_scheme("h2://127.0.0.1:4433"));
        assert!(!tunneld_core::is_fallback_scheme("quic://127.0.0.1:4433"));
        assert!(is_fallback_scheme("http2://127.0.0.1:4433"));
        assert!(is_fallback_scheme("h2://127.0.0.1:4433"));
        assert!(!is_fallback_scheme("quic://127.0.0.1:4433"));
    }
}
