//! Minimal metrics helpers shared by origin/relay binaries.

use metrics_exporter_prometheus::PrometheusHandle;
use std::sync::OnceLock;
use tokio::sync::Mutex;

static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
static INSTALL_LOCK: Mutex<()> = Mutex::const_new(());

/// Install a global Prometheus recorder and return a handle for rendering
/// `/metrics`. Safe to call once per process; subsequent calls return the
/// previously installed handle. Failures are not cached, so callers may retry.
/// Installation is serialized to avoid races between concurrent callers.
pub async fn install_prometheus() -> Option<PrometheusHandle> {
    let _guard = INSTALL_LOCK.lock().await;
    if HANDLE.get().is_none() {
        if let Ok(h) = metrics_exporter_prometheus::PrometheusBuilder::new()
            .install_recorder()
        {
            let _ = HANDLE.set(h);
        }
    }
    HANDLE.get().cloned()
}

pub fn record_build_info() {
    metrics::describe_gauge!("build_info", "Build and version information");
    metrics::gauge!("build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
}

pub fn get_prometheus() -> Option<PrometheusHandle> {
    HANDLE.get().cloned()
}

pub fn render(handle: &PrometheusHandle) -> String {
    handle.render()
}
