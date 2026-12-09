use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tunneld_core::tls::dev_client_config;
use tunneld_core::transport::quic::QuinnBiStream;
use quinn::crypto::rustls::QuicClientConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, TunnelAuth, ConnectionOptions};

use tunneld_core::config::{OriginConfig, shared_config, load_toml};
use tunneld_core::shutdown::signal_token;
use tunneld_origin::supervisor::OriginSupervisor;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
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
    #[arg(short, long, default_value = "default")]
    account: String,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();

    let client_access_mode = args.dev_mode || args.service_token.is_some();

    if !client_access_mode {
        // Multi-HA / config-managed mode (preserves prior features).
        let (cfg, watch_path) = if let Some(path) = &args.config {
            match load_toml::<OriginConfig>(path) {
                Ok(c) => (c, Some(path.clone())),
                Err(e) => {
                    tracing::error!(error = %e, path = %path.display(), "failed to parse config file; falling back to CLI defaults (hot-reload disabled)");
                    (
                        OriginConfig {
                            relay_url: args.relay.clone(),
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
                    relay_url: args.relay.clone(),
                    account_tag: args.account_tag.clone(),
                    tunnel_secret: args.tunnel_secret.clone(),
                    ha_connections: args.ha_connections,
                    ..Default::default()
                },
                None,
            )
        };
        let store = shared_config(cfg);

        let token = signal_token();

        let supervisor = OriginSupervisor {
            config: store,
            config_path: watch_path,
            relay_addr: args.relay,
            server_name: "localhost".into(),
            token: token.clone(),
        };
        supervisor.run().await?;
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
    let addr: SocketAddr = args.relay.parse()?;
    if dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback relay targets");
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
    tracing::info!("connected to relay");

    let (mut send, mut recv) = conn.open_bi().await?;
    let reg = RegisterConnection {
        auth: TunnelAuth { account_tag: args.account.clone(), tunnel_secret: service_token.as_bytes().to_vec() },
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
    let resp: RegisterConnectionResponse = tunneld_proto::decode(&resp_env.payload)?;
    tracing::info!(?resp, "registered");
    drop(send);
    drop(recv);

    let target = args.target.clone();
    let shutdown = tunneld_core::shutdown::signal_token();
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
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}
