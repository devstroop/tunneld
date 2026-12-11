use clap::Parser;
use tunneld_client::Args;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let json_logs = args.log_json
        || args.log_format.eq_ignore_ascii_case("json")
        || tunneld_core::tracing_init::json_from_env();
    let sample_rate = args
        .log_sample_rate
        .or_else(tunneld_core::tracing_init::sample_rate_from_env);
    tunneld_core::tracing_init::init_with_options_and_otlp(
        json_logs,
        sample_rate,
        None,
        args.otlp_endpoint.as_deref(),
    );
    let _tracing_guard = tunneld_core::tracing_init::ShutdownGuard::new();
    tunneld_core::tls::install_crypto();
    tunneld_client::run_with_args(args).await
}
