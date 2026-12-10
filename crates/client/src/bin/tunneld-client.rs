use clap::Parser;
use quinn::crypto::rustls::QuicClientConfig;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tunneld_core::config::ClientConfig;
use tunneld_core::tls::dev_client_config;
use tunneld_core::transport::quic::QuinnBiStream;
use tunneld_proto::{self, ClientOpen, ClientOpenAck, Envelope, MessageKind};

#[derive(Parser, Debug)]
#[command(name = "tunneld-client", version)]
struct Args {
    #[arg(short, long, default_value = "config.toml")]
    config: String,
    #[arg(long)]
    edge: Option<String>,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long)]
    local_listen: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
    // observability / logging
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
    #[arg(long)]
    log_sample_rate: Option<f64>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let json_logs = args.log_json
        || args.log_format.eq_ignore_ascii_case("json")
        || tunneld_core::tracing_init::json_from_env();
    let sample_rate = args
        .log_sample_rate
        .or_else(tunneld_core::tracing_init::sample_rate_from_env);
    tunneld_core::tracing_init::init_with_options(json_logs, sample_rate, None);
    tunneld_core::tls::install_crypto();
    let cfg: ClientConfig =
        match tunneld_core::config::load_toml(std::path::Path::new(&args.config)) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(%e, "failed to load config; using defaults");
                ClientConfig::default()
            }
        };
    let edge_url = args.edge.clone().unwrap_or_else(|| {
        if cfg.edge_url.is_empty() {
            "127.0.0.1:4433".into()
        } else {
            cfg.edge_url.clone()
        }
    });
    let service_token = args
        .service_token
        .clone()
        .unwrap_or(cfg.service_token.clone());
    let dev_mode = args.dev_mode || cfg.dev_mode;
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    let addr: SocketAddr = match edge_url.parse() {
        Ok(a) => a,
        Err(_) => {
            // First try the value as-is (host:port), then fall back to a
            // default port for bare hostnames/addresses.
            let addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&edge_url).await {
                Ok(a) => a.collect(),
                Err(_) => tokio::net::lookup_host(format!("{edge_url}:4433"))
                    .await?
                    .collect(),
            };
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no address resolved for {edge_url}"))?
        }
    };
    if dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let local_listen = args.local_listen.clone().unwrap_or_else(|| {
        if cfg.local_listen.is_empty() {
            "127.0.0.1:8080".into()
        } else {
            cfg.local_listen.clone()
        }
    });
    let target = args.target.clone().unwrap_or_else(|| {
        if cfg.target.is_empty() {
            "default".into()
        } else {
            cfg.target.clone()
        }
    });

    // QUIC client
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    tracing::info!("connected to edge");

    let listener = TcpListener::bind(&local_listen).await?;
    tracing::info!(%local_listen, "listening for local TCP connections");

    let shutdown = tunneld_core::shutdown::signal_token();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => { break; }
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(%e, "listener accept failed");
                        continue;
                    }
                };
                tracing::info!(%peer, "local connection accepted");
                let conn = conn.clone();
                let service_token = service_token.clone();
                let target = target.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(tcp, conn, service_token, target).await {
                        tracing::warn!(%e, "client connection failed");
                    }
                });
            }
        }
    }
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}

async fn handle_tcp(
    mut tcp: tokio::net::TcpStream,
    conn: quinn::Connection,
    service_token: String,
    target: String,
) -> anyhow::Result<()> {
    let (send, recv) = conn.open_bi().await?;
    let mut qs = QuinnBiStream { send, recv };

    // send ClientOpen
    let co = ClientOpen {
        service_token,
        target,
        udp: false,
    };
    let co_bytes = tunneld_proto::encode(&co)?;
    let env = Envelope::new(MessageKind::ClientOpen, co_bytes);
    let bytes = tunneld_proto::encode(&env)?;
    qs.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    qs.write_all(&bytes).await?;
    qs.flush().await?;

    // read ack
    let mut buf = [0u8; 4];
    qs.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes(buf) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    qs.read_exact(&mut payload).await?;
    let ack_env: Envelope = tunneld_proto::decode(&payload)?;
    let ack: ClientOpenAck = tunneld_proto::decode(&ack_env.payload)?;
    if !ack.ok {
        anyhow::bail!("client open rejected: {:?}", ack.error);
    }

    // bridge
    let r = tokio::io::copy_bidirectional(&mut tcp, &mut qs).await;
    tracing::info!(?r, "client bridge ended");
    r?;
    Ok(())
}
