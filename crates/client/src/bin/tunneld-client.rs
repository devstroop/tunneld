use clap::Parser;
use std::net::SocketAddr;
use tracing_subscriber::EnvFilter;
use tunneld_client::run;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
    #[arg(short, long, default_value = "127.0.0.1:1080")]
    listen: String,
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    target: String,
    #[arg(long)]
    ws: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let args = Args::parse();
    let relay: SocketAddr = args.relay.parse()?;
    let listen: SocketAddr = args.listen.parse()?;
    run(relay, listen, args.target, args.ws).await
}
