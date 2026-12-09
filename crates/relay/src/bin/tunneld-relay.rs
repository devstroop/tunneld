use clap::Parser;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_server_config;
use tunneld_relay::admin::{AdminConfig, Registry, ConnectionInfo, hex_encode};
use quinn::crypto::rustls::QuicServerConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse};
use uuid::Uuid;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    listen: String,
    #[arg(long, default_value = "127.0.0.1:20242", aliases = ["admin-address", "admin-addr", "admin", "metrics"])]
    admin_listen: String,
    #[arg(long, default_value = "", aliases = ["admin-token", "token"])]
    admin_token: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let addr: SocketAddr = args.listen.parse()?;
    let admin_addr: SocketAddr = args.admin_listen.parse()?;

    let shutdown = CancellationToken::new();
    let shutdown_ctrl = shutdown.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        shutdown_ctrl.cancel();
    });
    if args.admin_token.is_empty() {
        tracing::warn!("no admin token configured; admin endpoints on loopback are unauthenticated");
    }
    if args.admin_token.is_empty() && !admin_addr.ip().is_loopback() {
        tracing::warn!("no admin token configured for non-loopback bind; endpoints will deny requests");
    }
    if admin_addr.ip().is_unspecified() {
        tracing::warn!(%admin_addr, "admin server bound to all interfaces; consider 127.0.0.1");
    }

    // metrics
    if tunneld_core::metrics::install_prometheus().await.is_some() {
        tunneld_core::metrics::record_build_info();
    }

    let registry = Registry::new();
    let registry_for_admin = registry.clone();
    let registry_for_quic = registry.clone();

    // admin server
    let admin_cfg = AdminConfig {
        listen: admin_addr,
        admin_token: args.admin_token.clone(),
    };
    let shutdown_admin = shutdown.clone();
    let mut admin_task = tokio::spawn(async move {
        tunneld_relay::admin::serve_admin_with_shutdown(admin_cfg, registry_for_admin, shutdown_admin).await
    });

    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone()).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let shutdown_quic = shutdown.clone();
    let mut quic_task = tokio::spawn(async move {
        let endpoint = quinn::Endpoint::server(server_config, addr)?;
        tracing::info!(%addr, "relay listening (QUIC)");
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
                            let reg = registry_for_quic.clone();
                            tracing::info!(remote = %conn.remote_address(), "origin connected");
                            tokio::spawn(handle_conn(conn, reg));
                        }
                        None => break,
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    tokio::select! {
        res = &mut admin_task => {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(e.into()),
            }
        }
        res = &mut quic_task => {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(e.into()),
            }
        }
        _ = tokio::signal::ctrl_c() => { shutdown.cancel(); }
    }
    shutdown.cancel();
    let _ = admin_task.await;
    let _ = quic_task.await;
    Ok(())
}

/// RAII guard that unregisters a connection when dropped.
struct RegistryGuard {
    registry: Registry,
    tunnel_id: [u8; 16],
    conn_uuid: String,
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        self.registry.unregister_connection(self.tunnel_id, &self.conn_uuid);
    }
}

async fn handle_conn(conn: quinn::Connection, registry: Registry) {
    let remote = conn.remote_address().to_string();
    let registered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    loop {
        match conn.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let registry = registry.clone();
                let remote = remote.clone();
                let conn = conn.clone();
                let registered = registered.clone();
                tokio::spawn(async move {
                    // read one frame
                    let mut buf = vec![0u8; 4];
                    if AsyncReadExt::read_exact(&mut recv, &mut buf).await.is_err() { return; }
                    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    let mut payload = vec![0u8; len];
                    if AsyncReadExt::read_exact(&mut recv, &mut payload).await.is_err() { return; }
                    let env: Envelope = match tunneld_proto::decode(&payload) {
                        Ok(e) => e,
                        Err(e) => { tracing::error!(%e, "decode envelope"); return; }
                    };
                    if env.kind != MessageKind::RegisterConnection {
                        tracing::warn!(?env.kind, "unexpected first message");
                        return;
                    }
                    let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
                        Ok(r) => r,
                        Err(e) => { tracing::error!(%e, "decode register"); return; }
                    };
                    tracing::info!(conn_index = reg.conn_index, "registered origin");
                    if registered.compare_exchange(false, true, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst).is_err() {
                        tracing::debug!("connection already registered; skipping duplicate");
                        let dup_resp = RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "duplicate".into(),
                            remotely_managed: false,
                            sync_config: false,
                        };
                        if let Ok(resp_bytes) = tunneld_proto::encode(&dup_resp) {
                            let dup_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_bytes);
                            if let Ok(bytes) = tunneld_proto::encode(&dup_env) {
                                let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                let _ = send.write_all(&bytes).await;
                                let _ = send.flush().await;
                            }
                        }
                        let _ = send.finish();
                        return;
                    }
                    let conn_uuid = Uuid::new_v4();
                    let conn_uuid_bytes: [u8; 16] = *conn_uuid.as_bytes();
                    let conn_uuid_str = conn_uuid.to_string();
                    let _guard = RegistryGuard {
                        registry: registry.clone(),
                        tunnel_id: reg.tunnel_id,
                        conn_uuid: conn_uuid_str.clone(),
                    };
                    registry.register(reg.tunnel_id, ConnectionInfo {
                        conn_uuid: conn_uuid_str,
                        tunnel_id: hex_encode(&reg.tunnel_id),
                        account_tag: reg.auth.account_tag.clone(),
                        remote: remote.clone(),
                    });
                    let resp = RegisterConnectionResponse {
                        conn_uuid: conn_uuid_bytes,
                        location: "local".into(),
                        remotely_managed: false,
                        sync_config: true,
                    };
                    let resp_bytes = match tunneld_proto::encode(&resp) {
                        Ok(b) => b,
                        Err(e) => { tracing::warn!(%e, "failed to encode response"); return; }
                    };
                    let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_bytes);
                    let bytes = match tunneld_proto::encode(&resp_env) {
                        Ok(b) => b,
                        Err(e) => { tracing::warn!(%e, "failed to encode envelope"); return; }
                    };
                    if send.write_all(&(bytes.len() as u32).to_be_bytes()).await.is_err() {
                        tracing::warn!("failed to write registration length");
                    } else if send.write_all(&bytes).await.is_err() {
                        tracing::warn!("failed to write registration envelope");
                    }
                    let _ = send.flush().await;
                    let _ = send.finish();
                    // Wait for the connection to close, then clean up via guard drop.
                    let _ = conn.closed().await;
                    // _guard drops here, unregistering.
                });
            }
            Err(e) => { tracing::info!(%e, "accept_bi ended"); break; }
        }
    }
}
