use clap::Parser;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_server_config;
use quinn::crypto::rustls::QuicServerConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse};

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    listen: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let addr: SocketAddr = args.listen.parse()?;
    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())
                    .expect("build QUIC server config from TLS config");
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!(%addr, "relay listening (QUIC)");
    while let Some(conn) = endpoint.accept().await {
        let conn = conn.await?;
        tracing::info!(remote = %conn.remote_address(), "origin connected");
        tokio::spawn(handle_conn(conn));
    }
    Ok(())
}

async fn handle_conn(conn: quinn::Connection) {
    loop {
        match conn.accept_bi().await {
            Ok((mut send, mut recv)) => {
                // read one frame
                let mut buf = vec![0u8; 4];
                if recv.read_exact(&mut buf).await.is_err() { break; }
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() { break; }
                let env: Envelope = match tunneld_proto::decode(&payload) {
                    Ok(e) => e,
                    Err(e) => { tracing::error!(%e, "decode envelope"); break; }
                };
                if env.kind != MessageKind::RegisterConnection {
                    tracing::warn!(?env.kind, "unexpected first message");
                    break;
                }
                let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
                    Ok(r) => r,
                    Err(e) => { tracing::error!(%e, "decode register"); break; }
                };
                tracing::info!(conn_index = reg.conn_index, "registered origin");
                let resp = RegisterConnectionResponse {
                    conn_uuid: [0u8; 16],
                    location: "local".into(),
                    remotely_managed: false,
                    sync_config: true,
                };
                let resp_payload = match tunneld_proto::encode(&resp) {
                    Ok(p) => p,
                    Err(e) => { tracing::error!(%e, "encode register response"); break; }
                };
                let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
                let bytes = match tunneld_proto::encode(&resp_env) {
                    Ok(b) => b,
                    Err(e) => { tracing::error!(%e, "encode register response envelope"); break; }
                };
                // write length-prefixed
                if let Err(e) = send.write_all(&(bytes.len() as u32).to_be_bytes()).await {
                    tracing::error!(%e, "write register response length");
                    break;
                }
                if let Err(e) = send.write_all(&bytes).await {
                    tracing::error!(%e, "write register response body");
                    break;
                }
                if let Err(e) = send.flush().await {
                    tracing::error!(%e, "flush register response");
                    break;
                }
                // keep connection alive
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
            Err(e) => { tracing::info!(%e, "accept_bi ended"); break; }
        }
    }
}
