use clap::Parser;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_server_config;
use tunneld_core::transport::quic::QuinnBiStream;
use tunneld_core::config::RelayConfig;
use quinn::crypto::rustls::QuicServerConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, ClientOpen, ClientOpenAck};

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    listen: String,
    #[arg(short, long)]
    config: Option<String>,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long)]
    service_token_hash: Option<String>,
    /// Allow running without a configured service token (development only).
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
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
            .map(|entry| entry.iter().filter(|c| c.close_reason().is_none()).cloned().collect())
            .unwrap_or_default()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();

    let cfg: Option<RelayConfig> = match &args.config {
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

    // expected hash
    let expected = if let Some(h) = &args.service_token_hash {
        tunneld_core::auth::hex_decode_32(h)
    } else if let Some(t) = &args.service_token {
        Some(tunneld_core::auth::hash_secret(t.as_bytes()))
    } else if let Some(c) = &cfg {
        if let Some(h) = &c.service_token_hash {
            tunneld_core::auth::hex_decode_32(h)
        } else if let Some(t) = &c.service_token {
            Some(tunneld_core::auth::hash_secret(t.as_bytes()))
        } else {
            None
        }
    } else {
        None
    };

    if expected.is_none() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to start without authentication. \
             Pass --service-token/--service-token-hash, configure service_token in config, \
             or run with --dev-mode for development."
        );
    }

    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!(%addr, "relay listening (QUIC)");

    let registry = Registry::new();

    while let Some(conn) = endpoint.accept().await {
        let conn = conn.await?;
        tracing::info!(remote = %conn.remote_address(), "connection accepted");
        let registry = registry.clone();
        let expected = expected;
        tokio::spawn(handle_conn(conn, registry, expected, dev_mode));
    }
    Ok(())
}

async fn handle_conn(conn: quinn::Connection, registry: Arc<Registry>, expected: Option<[u8; 32]>, dev_mode: bool) {
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let conn = conn.clone();
                let registry = registry.clone();
                tokio::spawn(handle_stream(conn, send, recv, registry, expected, dev_mode));
            }
            Err(e) => {
                tracing::debug!(%e, "accept_bi ended");
                break;
            }
        }
    }
}

async fn handle_stream(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    registry: Arc<Registry>,
    expected: Option<[u8; 32]>,
    dev_mode: bool,
) -> anyhow::Result<()> {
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
            // Authenticate the origin before registration.
            let origin_ok = match expected {
                Some(exp) => tunneld_core::auth::verify_secret(&reg.auth.tunnel_secret, &exp),
                None => dev_mode,
            };
            if !origin_ok {
                tracing::warn!(account = %reg.auth.account_tag, "invalid origin credentials");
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
            registry.register(keys, conn).await;

            let resp = RegisterConnectionResponse {
                conn_uuid: [0u8; 16],
                location: "local".into(),
                remotely_managed: false,
                sync_config: true,
            };
            let resp_payload = tunneld_proto::encode(&resp)?;
            let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
            let bytes = tunneld_proto::encode(&resp_env)?;
            send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
            send.write_all(&bytes).await?;
            send.flush().await?;
        }
        MessageKind::ClientOpen => {
            tracing::info!("client open received");
            let co: ClientOpen = match tunneld_proto::decode(&env.payload) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(%e, "decode client open");
                    send_ack(&mut send, false, Some("bad frame")).await?;
                    return Ok(());
                }
            };

            // validate token
            let token_ok = match expected {
                Some(exp) => tunneld_core::auth::verify_secret(co.service_token.as_bytes(), &exp),
                None => dev_mode,
            };
            if !token_ok {
                tracing::warn!("invalid service token");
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
                    send_ack(&mut send, false, Some(last_err.as_deref().unwrap_or("no origin tunnel"))).await?;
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
            let r = tokio::io::copy_bidirectional(&mut client_qs, &mut origin_qs).await;
            match &r {
                Ok(_) => tracing::info!(?r, "relay proxy ended"),
                Err(e) => tracing::warn!(%e, "relay proxy failed"),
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
