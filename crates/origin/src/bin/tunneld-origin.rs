use clap::Parser;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_client_config;
use tunneld_origin::management::{ManagementConfig, serve_management_with_shutdown};
use quinn::crypto::rustls::QuicClientConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, TunnelAuth, ConnectionOptions};
use uuid::Uuid;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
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
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();

    // metrics
    if tunneld_core::metrics::install_prometheus().await.is_some() {
        tunneld_core::metrics::record_build_info();
    }

    let shutdown = CancellationToken::new();
    let shutdown_ctrl = shutdown.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        shutdown_ctrl.cancel();
    });

    // management server
    let mgmt_addr: SocketAddr = args.management_listen.parse()?;
    if mgmt_addr.ip().is_unspecified() {
        tracing::warn!(%mgmt_addr, "management server bound to all interfaces; consider 127.0.0.1");
    }
    if args.management_token.is_none() && !mgmt_addr.ip().is_loopback() {
        tracing::warn!("no management token configured for non-loopback bind; endpoints will deny requests");
    }
    let mgmt_cfg = ManagementConfig {
        listen: mgmt_addr,
        connector_id: Uuid::new_v4(),
        label: args.management_label.clone(),
        service_ip: args.management_service_ip.clone(),
        enable_diagnostics: args.management_diagnostics,
        admin_token: args.management_token.clone().filter(|t| !t.is_empty()),
    };
    let shutdown_for_mgmt = shutdown.clone();
    let mut mgmt_task = tokio::spawn(async move { serve_management_with_shutdown(mgmt_cfg, shutdown_for_mgmt).await });

    // attempt origin QUIC connection in background (best effort, with retry)
    let relay_addr = args.relay.clone();
    let shutdown_quic = shutdown.clone();
    let mut quic_task = tokio::spawn(async move {
        let bind_addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        loop {
            if shutdown_quic.is_cancelled() { break; }
            let addr: SocketAddr = match relay_addr.parse() {
                Ok(a) => a,
                Err(e) => { tracing::error!(%e, "invalid relay address"); continue; }
            };
            let client_config = dev_client_config();
            let quic_client_config = match QuicClientConfig::try_from(client_config.as_ref().clone()) {
                Ok(c) => c,
                Err(e) => { tracing::error!(%e, "quic client config"); tokio::time::sleep(std::time::Duration::from_secs(5)).await; continue; }
            };
            let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
            let mut endpoint = match quinn::Endpoint::client(bind_addr) {
                Ok(e) => e,
                Err(e) => { tracing::error!(%e, "endpoint client"); tokio::time::sleep(std::time::Duration::from_secs(5)).await; continue; }
            };
            endpoint.set_default_client_config(client_config);
            let connect: quinn::Connecting = match endpoint.connect(addr, "localhost") {
                Ok(c) => c,
                Err(e) => { tracing::error!(%e, "endpoint connect"); tokio::time::sleep(std::time::Duration::from_secs(5)).await; continue; }
            };
            let connect_result = tokio::select! {
                _ = shutdown_quic.cancelled() => { break; }
                res = connect => res,
            };
            match connect_result {
                Ok(conn) => {
                    tracing::info!("connected to relay");
                    if let Ok((mut send, mut recv)) = conn.open_bi().await {
                        let reg = RegisterConnection {
                            auth: TunnelAuth { account_tag: "dev".into(), tunnel_secret: vec![1,2,3] },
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
                        };
                        let reg_bytes = match tunneld_proto::encode(&reg) {
                            Ok(b) => b,
                            Err(e) => { tracing::warn!(%e, "failed to encode registration"); continue; }
                        };
                        let env = Envelope::new(MessageKind::RegisterConnection, reg_bytes);
                        let bytes = match tunneld_proto::encode(&env) {
                            Ok(b) => b,
                            Err(e) => { tracing::warn!(%e, "failed to encode envelope"); continue; }
                        };
                        if let Err(e) = send.write_all(&(bytes.len() as u32).to_be_bytes()).await {
                            tracing::warn!(%e, "failed to write registration length");
                        }
                        if let Err(e) = send.write_all(&bytes).await {
                            tracing::warn!(%e, "failed to write registration envelope");
                        }
                        if let Err(e) = send.flush().await {
                            tracing::warn!(%e, "failed to flush registration");
                        }
                        let mut buf = vec![0u8; 4];
                        if AsyncReadExt::read_exact(&mut recv, &mut buf).await.is_ok() {
                            let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                            let mut payload = vec![0u8; len];
                            if AsyncReadExt::read_exact(&mut recv, &mut payload).await.is_ok() {
                                if let Ok(resp_env) = tunneld_proto::decode::<Envelope>(&payload) {
                                    if let Ok(resp) = tunneld_proto::decode::<RegisterConnectionResponse>(&resp_env.payload) {
                                        tracing::info!(?resp, "registered");
                                    }
                                }
                            }
                        }
                        // React to connection closure or shutdown.
                        tokio::select! {
                            _ = shutdown_quic.cancelled() => {}
                            _ = conn.closed() => {}
                        }
                    }
                    conn.close(0u32.into(), b"done");
                }
                Err(e) => { tracing::error!(%e, "connect failed"); }
            }
            tokio::select! {
                _ = shutdown_quic.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        }
    });

    tokio::select! {
        res = &mut mgmt_task => {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(e) => return Err(e.into()),
            }
        }
        res = &mut quic_task => {
            match res {
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
        }
        _ = tokio::signal::ctrl_c() => {}
    }
    shutdown.cancel();
    let _ = mgmt_task.await;
    let _ = quic_task.await;
    Ok(())
}