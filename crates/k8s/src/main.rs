use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;
use tunneld_edge::k8s::{K8sConfig, K8sController};
use tunneld_edge::registry::EdgeState;

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)]
    kubeconfig: Option<PathBuf>,
    #[arg(long)]
    namespace: Option<String>,
    #[arg(long, default_value = "30")]
    poll_seconds: u64,
    #[arg(long)]
    ingress_class: Option<String>,
    #[arg(long, default_value = "tunneld.io/tunnel-id")]
    annotation: String,
    // Edge admin push configuration
    #[arg(long, aliases = ["edge-url", "admin-url", "edge-admin-endpoint"])]
    edge_admin_url: Option<String>,
    #[arg(long, aliases = ["edge-token", "admin-token", "edge-admin-password"])]
    edge_admin_token: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    tunneld_core::tls::install_crypto();
    let args = Args::parse();
    let config = K8sConfig {
        kubeconfig: args.kubeconfig,
        namespace: args.namespace,
        poll_interval: Duration::from_secs(args.poll_seconds),
        annotation: args.annotation,
        ingress_class: args.ingress_class,
        edge_admin_url: args.edge_admin_url,
        edge_admin_token: args.edge_admin_token,
        ..Default::default()
    };
    let state = Arc::new(EdgeState::new());
    let controller = K8sController::new(config, state);
    tracing::info!("starting tunneld k8s ingress controller");
    controller.run().await
}
