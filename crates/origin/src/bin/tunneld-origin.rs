use clap::Parser;
use std::path::PathBuf;
use tunneld_core::config::{OriginConfig, shared_config, load_toml};
use tunneld_core::shutdown::signal_token;
use tunneld_origin::supervisor::OriginSupervisor;

#[derive(Parser, Debug)]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    relay: String,
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long, default_value = "dev")]
    account_tag: String,
    #[arg(long, default_value = "secret")]
    tunnel_secret: String,
    #[arg(long, default_value_t = 4)]
    ha_connections: u8,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args = Args::parse();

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
    Ok(())
}

