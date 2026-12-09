//! Metrics helpers shared by origin/relay/client binaries.

use metrics_exporter_prometheus::PrometheusHandle;
use std::sync::OnceLock;
use tokio::sync::Mutex;

static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
static INSTALL_LOCK: Mutex<()> = Mutex::const_new(());

pub async fn install_prometheus() -> Option<PrometheusHandle> {
    let _guard = INSTALL_LOCK.lock().await;
    if HANDLE.get().is_none() {
        if let Ok(h) = metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder() {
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

/// Increment the total connection counter and the active connection gauge.
/// Callers should follow up with `connections_active(count)` using the
/// authoritative connection count to reconcile the gauge.
pub fn connections_inc() {
    metrics::counter!("tunneld_connections_total").increment(1);
    // Keep the active gauge in sync so inc/dec can be used standalone.
    metrics::gauge!("tunneld_connections_active").increment(1.0);
}

/// Decrement the active connection gauge. Prefer reconciling with
/// `connections_active(count)` afterwards to avoid drift.
pub fn connections_dec() {
    metrics::gauge!("tunneld_connections_active").decrement(1.0);
}
pub fn connections_active(n: usize) {
    metrics::gauge!("tunneld_connections_active").set(n as f64);
}

pub fn streams_inc() {
    metrics::counter!("tunneld_streams_total").increment(1);
}

pub fn streams_active(n: usize) {
    metrics::gauge!("tunneld_streams_active").set(n as f64);
}

pub fn stream_duration_seconds(v: f64) {
    metrics::histogram!("tunneld_stream_duration_seconds").record(v);
}

pub fn request_duration_seconds(v: f64) {
    metrics::histogram!("tunneld_request_duration_seconds").record(v);
}

pub fn errors_inc(kind: &str) {
    metrics::counter!("tunneld_errors_total", "kind" => kind.to_string()).increment(1);
}

pub fn datagram_drop(reason: &str) {
    metrics::counter!("tunneld_datagram_drops_total", "reason" => reason.to_string()).increment(1);
}

pub fn datagram_drops_inc() {
    datagram_drop("unknown");
}

pub fn admin_status() {
    metrics::counter!("tunneld_admin_status_requests_total").increment(1);
}

/// Backwards-compatible alias used by older callers.
pub fn init() {
    crate::tracing_init::init();
}
