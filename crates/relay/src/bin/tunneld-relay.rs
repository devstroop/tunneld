use clap::Parser;
use std::net::SocketAddr;
use tracing_subscriber::EnvFilter;
use tunneld_relay::server::RelayServer;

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
    let server = RelayServer::new(addr);
    server.run().await
}
