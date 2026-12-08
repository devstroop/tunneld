use clap::Parser;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_server_config;
use tunneld_core::transport::quic::QuinnTransport;
use tunneld_core::transport::yamux::YamuxTransport;
use tunneld_core::TunnelTransport;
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

    // QUIC (UDP)
    let server_config = dev_server_config();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone()).unwrap();
    let server_config_quic = quinn::ServerConfig::with_crypto(Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config_quic, addr)?;

    // TLS+yamux (TCP) on same port number
    let tcp_listener = TcpListener::bind(addr).await.map_err(|e| {
        tracing::error!(%addr, %e, "failed to bind TCP listener");
        e
    })?;
    tracing::info!(%addr, "relay listening (QUIC+TCP/TLS)");

    let tls_server_config = dev_server_config();

    // QUIC accept loop
    let quic_handle = tokio::spawn({
        async move {
            while let Some(conn) = endpoint.accept().await {
                match conn.await {
                    Ok(c) => {
                        let transport = Box::new(QuinnTransport { conn: c });
                        tokio::spawn(handle_transport(transport));
                    }
                    Err(e) => tracing::warn!(%e, "quic accept error"),
                }
            }
        }
    });

    // TCP accept loop
    let tcp_handle = tokio::spawn({
        let tls_cfg = tls_server_config.clone();
        async move {
            loop {
                match tcp_listener.accept().await {
                    Ok((stream, peer)) => {
                        let cfg = tls_cfg.clone();
                        tokio::spawn(async move {
                            match YamuxTransport::accept_tls(stream, cfg).await {
                                Ok(t) => handle_transport(Box::new(t)).await,
                                Err(e) => tracing::warn!(%peer, %e, "tls accept error"),
                            }
                        });
                    }
                    Err(e) => { tracing::warn!(%e, "tcp accept error"); /* keep listening */ }
                }
            }
        }
    });

    // Observe both accept loops without coupling their lifetimes: log when
    // either terminates, but keep the other running.
    let mut quic_handle = Some(quic_handle);
    let mut tcp_handle = Some(tcp_handle);
    let monitor = async {
        while quic_handle.is_some() || tcp_handle.is_some() {
            tokio::select! {
                r = quic_handle.as_mut().unwrap(), if quic_handle.is_some() => {
                    tracing::error!(?r, "QUIC accept loop terminated");
                    quic_handle = None;
                }
                r = tcp_handle.as_mut().unwrap(), if tcp_handle.is_some() => {
                    tracing::error!(?r, "TCP accept loop terminated");
                    tcp_handle = None;
                }
            }
        }
    };
    tokio::select! {
        _ = monitor => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

async fn handle_transport(transport: Box<dyn TunnelTransport>) {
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
                tracing::info!(conn_index = reg.conn_index, "registered origin");
                let resp = RegisterConnectionResponse {
                    conn_uuid: [0u8; 16],
                    location: "local".into(),
                    remotely_managed: false,
                    sync_config: true,
                };
                let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, tunneld_proto::encode(&resp).unwrap());
                let bytes = tunneld_proto::encode(&resp_env).unwrap();
                if send.write_all(&(bytes.len() as u32).to_be_bytes()).await.is_err() {
                    break;
                }
                if send.write_all(&bytes).await.is_err() {
                    break;
                }
                if send.flush().await.is_err() {
                    break;
                }
                // Return to accept_bi immediately to service subsequent streams.
            }
            Err(e) => {
                tracing::info!(%e, "accept_bi ended");
                break;
            }
        }
    }
}
