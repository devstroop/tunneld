use clap::Parser;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;
use tunneld_core::tls::dev_client_config;
use tunneld_core::transport::quic::QuinnTransport;
use tunneld_core::transport::yamux::YamuxTransport;
use tunneld_core::TunnelTransport;
use quinn::crypto::rustls::QuicClientConfig;
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, TunnelAuth, ConnectionOptions};

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, alias = "relay-url", default_value = "quic://127.0.0.1:4433")]
    relay: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();

    let (prefer_quic, addr) = parse_target(&args.relay)?;
    tracing::info!(%addr, prefer_quic, "origin starting");

    let client_config = dev_client_config();
    let quic_client_config = Arc::new(QuicClientConfig::try_from(client_config.as_ref().clone()).unwrap());

    let transport: Box<dyn TunnelTransport> = if !prefer_quic {
        Box::new(YamuxTransport::connect_tcp(addr, client_config.clone(), "localhost").await?)
    } else {
        match timeout(Duration::from_secs(3), connect_quic(addr, quic_client_config.clone())).await {
            Ok(Ok(conn)) => Box::new(QuinnTransport { conn }),
            Ok(Err(e)) => {
                tracing::warn!(%e, "QUIC connect failed; falling back to TCP");
                Box::new(YamuxTransport::connect_tcp(addr, client_config.clone(), "localhost").await?)
            }
            Err(_) => {
                tracing::warn!("QUIC connect timed out; falling back to TCP");
                Box::new(YamuxTransport::connect_tcp(addr, client_config.clone(), "localhost").await?)
            }
        }
    };

    tracing::info!("connected to relay");
    register(&*transport).await?;
    tracing::info!("registered");

    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    transport.close("done").await;
    Ok(())
}

fn parse_target(s: &str) -> anyhow::Result<(bool, SocketAddr)> {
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
    } else {
        (true, s)
    };

    // Strip any trailing path/query just in case.
    let rest = rest.split('/').next().unwrap_or(rest);

    let addr = resolve_addr(rest)?;
    Ok((quic, addr))
}

fn resolve_addr(rest: &str) -> anyhow::Result<SocketAddr> {
    // Direct IP:port literal.
    if let Ok(a) = rest.parse::<SocketAddr>() {
        return Ok(a);
    }
    // hostname:port (or any ToSocketAddrs-compatible form). Prefer IPv4.
    if let Ok(it) = rest.to_socket_addrs() {
        let mut addrs: Vec<SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    // Bare host (no port): default to 4433.
    let with_port = format!("{}:4433", rest);
    if let Ok(it) = with_port.to_socket_addrs() {
        let mut addrs: Vec<SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    // Last resort: parse the defaulted form as a literal.
    with_port
        .parse::<SocketAddr>()
        .map_err(|e| anyhow::anyhow!("invalid address {:?}: {}", rest, e))
}

async fn connect_quic(addr: SocketAddr, quic_client_config: Arc<QuicClientConfig>) -> anyhow::Result<quinn::Connection> {
    let client_config = quinn::ClientConfig::new(quic_client_config);
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    Ok(conn)
}

async fn register(transport: &dyn TunnelTransport) -> anyhow::Result<()> {
    let (stream, _) = transport.open_bi().await.map_err(|e| anyhow::anyhow!(e))?;
    let (mut recv, mut send) = tokio::io::split(stream);

    let reg = RegisterConnection {
        auth: TunnelAuth { account_tag: "dev".into(), tunnel_secret: vec![1, 2, 3] },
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
    let env = Envelope::new(MessageKind::RegisterConnection, tunneld_proto::encode(&reg).unwrap());
    let bytes = tunneld_proto::encode(&env).unwrap();
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;

    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let resp_env: Envelope = tunneld_proto::decode(&payload)?;
    let resp: RegisterConnectionResponse = tunneld_proto::decode(&resp_env.payload)?;
    tracing::info!(?resp, "registered");
    Ok(())
}
