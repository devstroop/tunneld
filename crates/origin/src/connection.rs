use quinn::Connection as QuinnConnection;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use tunneld_core::config::{OriginConfig, SharedConfig};
use tunneld_proto::{
    self, ConnectionOptions, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    TunnelAuth, UnregisterConnection, UpdateConfiguration, UpdateConfigurationResponse,
};

// (endpoint lifetime is managed by keeping a live handle until connect_once returns)

pub struct OriginConnection {
    pub edge_addr: String,
    pub server_name: String,
    pub conn_index: u8,
    pub config: SharedConfig<OriginConfig>,
    pub token: CancellationToken,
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
        };
        let conn_uuid = reg.tunnel_id;
        let env = Envelope::new(
            MessageKind::RegisterConnection,
            tunneld_proto::encode(&reg)?,
        );
        write_frame(&mut send, &env).await?;
        // read response
        let resp_env = read_frame(&mut recv).await?;
        if resp_env.kind != MessageKind::RegisterConnectionResponse {
            anyhow::bail!("unexpected response kind");
        }
        let resp: RegisterConnectionResponse = tunneld_proto::decode(&resp_env.payload)?;
        // Honor the edge's remote-management intent from registration.
        if resp.remotely_managed {
            self.config.rcu(|cur| {
                let mut cfg = (**cur).clone();
                cfg.remotely_managed = true;
                Arc::new(cfg)
            });
        }
        tracing::info!(conn_index = self.conn_index, "registered with edge");
        if let Some(t) = tracker {
            t.set_state(self.conn_index, crate::supervisor::ConnState::Connected);
        }

        // control loop: handle incoming streams from edge + shutdown
        let conn_clone = conn.clone();
        let endpoint_clone = endpoint.clone();
        let token = self.token.clone();
        let config = self.config.clone();
        let handle = tokio::spawn(async move {
            control_loop(conn_clone, endpoint_clone, config, token).await;
        });
        let mut handle = Some(handle);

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
                true
            }
            _ = async {
                if let Some(h) = handle.as_mut() { let _ = h.await; }
            } => false
        };
        if clean_shutdown || self.token.is_cancelled() {
            Ok(())
        } else {
            conn.close(0u32.into(), b"closed");
            endpoint.close(0u32.into(), b"closed");
            anyhow::bail!("connection closed unexpectedly")
        }
    }
}

async fn control_loop(
    conn: QuinnConnection,
    endpoint: quinn::Endpoint,
    config: SharedConfig<OriginConfig>,
    token: CancellationToken,
) {
    // Keep the QUIC endpoint alive for the lifetime of this connection/control loop.
    let _endpoint = endpoint;
    loop {
        tokio::select! {
            _ = token.cancelled() => return,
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
                                        // apply config push
                                        let res = apply_remote_config(&config, &uc);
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
                            MessageKind::Heartbeat => {
                                let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                                let _ = write_frame(&mut send, &ack).await;
                            }
                            _ => {
                                let _ = send.finish();
                            }
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

fn apply_remote_config(
    config: &SharedConfig<OriginConfig>,
    uc: &UpdateConfiguration,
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
                return Err(anyhow::anyhow!("remote config parse failed"));
            }
        }
    } else {
        tracing::warn!(
            version = uc.version,
            "remote config not utf8; keeping current"
        );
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

        let new_arc = Arc::new(new_cfg);
        let prev = config.compare_and_swap(&*cur, new_arc);
        if std::sync::Arc::ptr_eq(&*cur, &*prev) {
            // swap succeeded
            tracing::info!(version = uc.version, "remote config applied");
            return Ok(());
        }
        // concurrent update; retry with latest snapshot
        cur = prev;
    }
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
