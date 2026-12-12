use clap::Parser;
use std::net::SocketAddr;
use tunneld_control::admin::{self as admin, AdminConfig, Registry};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:20242", aliases = ["admin-address", "admin-addr", "admin", "metrics"])]
    admin_listen: String,
    #[arg(long, default_value = "", aliases = ["admin-token", "token"])]
    admin_token: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let admin_addr: SocketAddr = args.admin_listen.parse()?;
    let registry = Registry::new();
    let admin_cfg = AdminConfig {
        listen: admin_addr,
        admin_token: if args.admin_token.is_empty() {
            None
        } else {
            Some(args.admin_token.clone())
        },
    };
    // metrics
    let _ = tunneld_core::metrics::install_prometheus().await;
    admin::serve_admin(admin_cfg, registry).await
}
