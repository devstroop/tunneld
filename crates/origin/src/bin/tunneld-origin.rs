use clap::Parser;
use std::net::SocketAddr;
use rand::RngCore;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_client_config;
use tunneld_core::transport::quic::QuinnBiStream;
use quinn::crypto::rustls::QuicClientConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, TunnelAuth, ConnectionOptions};

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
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
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();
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

    // register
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

    // read response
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
                tracing::info!("accept_bi returned");
                match res {
                    Ok((send, recv)) => {
                        tracing::info!("origin accepted data stream");
                        let target = target.clone();
                        tokio::spawn(async move {
                            let mut qs = QuinnBiStream { send, recv };
                            tracing::info!(target=%target, "origin connecting target");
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
