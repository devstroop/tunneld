//! Tracing initialization helpers: text/JSON output, sampling, and a live
//! log broadcast channel used by management servers.

use serde_json::json;
use std::sync::OnceLock;
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::Context;
use tracing_subscriber::prelude::*;
use tracing_subscriber::Layer;

static LOG_TX: OnceLock<broadcast::Sender<String>> = OnceLock::new();

pub fn log_sender() -> Option<broadcast::Sender<String>> {
    LOG_TX.get().cloned()
}

#[derive(Clone)]
struct SamplingFilter {
    sample: f64,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<S> tracing_subscriber::layer::Filter<S> for SamplingFilter
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span> + 'static,
{
    fn enabled(
        &self,
        _meta: &tracing::Metadata<'_>,
        _cx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if self.sample >= 1.0 {
            return true;
        }
        if self.sample <= 0.0 {
            return false;
        }
        let n = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let period = (1.0 / self.sample).round().max(1.0) as u64;
        n % period == 0
    }
}

#[derive(Clone)]
struct BroadcastLayer {
    tx: broadcast::Sender<String>,
    sample: f64,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Default)]
struct FieldVisitor {
    fields: serde_json::Map<String, serde_json::Value>,
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.insert(
            field.name().to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::Bool(value));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }
    #[cfg(feature = "std")]
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields.insert(
            field.name().to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let formatted = format!("{:?}", value);
        let stored = if field.name() == "message" {
            formatted
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .map(|s| s.to_string())
                .unwrap_or(formatted)
        } else {
            formatted
        };
        self.fields
            .insert(field.name().to_string(), serde_json::Value::String(stored));
    }
}

impl FieldVisitor {
    /// Convenience for f32 fields (tracing itself records these via
    /// `record_f64`, but expose a typed helper for direct callers/tests).
    pub fn record_f32(&mut self, field: &Field, value: f32) {
        <Self as Visit>::record_f64(self, field, value as f64);
    }
}

impl<S> Layer<S> for BroadcastLayer
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span> + 'static,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if self.sample < 1.0 {
            if self.sample <= 0.0 {
                return;
            }
            let n = self
                .counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let period = (1.0 / self.sample).round().max(1.0) as u64;
            if n % period != 0 {
                return;
            }
        }
        let meta = event.metadata();
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let message = visitor
            .fields
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut obj = serde_json::Map::new();
        obj.insert("timestamp".into(), json!(chrono_like_now()));
        obj.insert("level".into(), json!(meta.level().to_string()));
        obj.insert("target".into(), json!(meta.target()));
        obj.insert("message".into(), json!(message));
        if !visitor.fields.is_empty() {
            // merge remaining fields
            for (k, v) in visitor.fields {
                if k != "message" {
                    obj.insert(k, v);
                }
            }
        }
        let line = serde_json::to_string(&obj).unwrap_or_else(|_| "{}".to_string());
        let _ = self.tx.send(line);
    }
}

pub fn chrono_like_now() -> String {
    // RFC3339/ISO-8601 timestamp with sub-second precision.
    use time::OffsetDateTime;
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| {
            // Fallback to epoch seconds if formatting fails.
            use std::time::{SystemTime, UNIX_EPOCH};
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            format!("{}", dur.as_secs())
        })
}

/// Initialize with plain text output (backwards compatible).
pub fn init() {
    init_with_options(false, None, None);
}

pub fn init_json() {
    init_with_options(true, None, None);
}

/// `sample_rate`: fraction of events to keep (0.0..=1.0). `None` keeps all.
pub fn init_with_options(json: bool, sample_rate: Option<f64>, env_filter: Option<&str>) {
    use tracing_subscriber::EnvFilter;

    let filter_str = env_filter
        .map(|s| s.to_string())
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".to_string());

    let base_filter = EnvFilter::try_new(&filter_str).unwrap_or_else(|_| EnvFilter::new("info"));

    // Sampling via atomic counter (deterministic, dependency-free).
    let sample = sample_rate.unwrap_or(1.0).clamp(0.0, 1.0);
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let (tx, _) = broadcast::channel(4096);
    let _ = LOG_TX.set(tx.clone());

    let broadcast_layer = BroadcastLayer {
        tx,
        sample,
        counter: counter.clone(),
    };

    // Apply the same sampling policy to stderr so operators see a consistent
    // subset of events on both stderr and the broadcast/log stream. Each sink
    // keeps its own counter, but both start at zero with the same period, so
    // they select the same event indices.
    let stderr_counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stderr_filter = SamplingFilter {
        sample,
        counter: stderr_counter,
    };

    if json {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .json()
            .with_current_span(true)
            .with_filter(stderr_filter);
        let _ = tracing_subscriber::registry()
            .with(base_filter)
            .with(fmt_layer)
            .with(broadcast_layer)
            .try_init();
    } else {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(stderr_filter);
        let _ = tracing_subscriber::registry()
            .with(base_filter)
            .with(fmt_layer)
            .with(broadcast_layer)
            .try_init();
    }
}

/// Sampling rate from env var TUNNELD_LOG_SAMPLE (0.0..=1.0).
pub fn sample_rate_from_env() -> Option<f64> {
    std::env::var("TUNNELD_LOG_SAMPLE")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// JSON mode from env var TUNNELD_LOG_FORMAT=json.
pub fn json_from_env() -> bool {
    std::env::var("TUNNELD_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
        || std::env::var("TUNNELD_LOG_JSON")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}
