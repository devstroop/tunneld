use clap::Parser;
use tunneld_edge::{run_edge_binary, EdgeArgs};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = EdgeArgs::parse();
    run_edge_binary(args).await
}
