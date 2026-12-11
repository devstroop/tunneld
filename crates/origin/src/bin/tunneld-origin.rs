use clap::Parser;
use tunneld_origin::{run_origin_binary, OriginArgs};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = OriginArgs::parse();
    run_origin_binary(args).await
}
