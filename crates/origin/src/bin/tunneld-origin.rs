use clap::Parser;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_client_config;
use quinn::crypto::rustls::QuicClientConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, TunnelAuth, ConnectionOptions};

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let addr: SocketAddr = args.relay.parse()?;
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())
        .expect("build QUIC client config from TLS config");
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    tracing::info!("connected to relay");
    let (mut send, mut recv) = conn.open_bi().await?;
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
    let reg_payload = match tunneld_proto::encode(&reg) {
        Ok(p) => p,
        Err(e) => { tracing::error!(%e, "encode register"); return Err(e.into()); }
    };
    let env = Envelope::new(MessageKind::RegisterConnection, reg_payload);
    let bytes = match tunneld_proto::encode(&env) {
        Ok(b) => b,
        Err(e) => { tracing::error!(%e, "encode envelope"); return Err(e.into()); }
    };
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;

    // read response
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let resp_env: Envelope = tunneld_proto::decode(&payload)?;
    let resp: RegisterConnectionResponse = tunneld_proto::decode(&resp_env.payload)?;
    tracing::info!(?resp, "registered");
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    conn.close(0u32.into(), b"done");
    Ok(())
}
