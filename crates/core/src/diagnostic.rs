//! Diagnostic bundle helpers: secret redaction and lightweight task watchdog.

use serde_json::Value;

/// Return `true` when a JSON object key looks like it carries a secret or
/// token that must not be leaked in diagnostic output.
///
/// Note: this is key-name based. Callers must not store secrets under generic
/// keys (e.g. "value", "url", "header"); such values are not redacted here.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "secret",
        "token",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "private_key",
        "signing_key",
        "access_key",
        "service_token",
        "admin_token",
        "tunnel_secret",
    ];
    NEEDLES.iter().any(|n| k.contains(n))
}

/// Recursively replace values whose keys look secret/token-like with a
/// redaction marker.
///
/// Redaction is key-name based only. Secrets stored under generic keys or
/// embedded in free-form strings are not detected; callers must avoid placing
/// secrets under generic keys in diagnostic bundles.
fn looks_like_secret_value(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("bearer ") {
        return true;
    }
    for prefix in [
        "sk-",
        "pk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
    ] {
        if v.starts_with(prefix) {
            return true;
        }
    }
    // JWT-like (three base64url segments). Require a minimum total length and
    // no path separators to avoid over-redacting ordinary dotted values.
    let parts: Vec<&str> = v.split('.').collect();
    if v.len() >= 40
        && !v.contains('/')
        && !v.contains('\\')
        && parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && parts.iter().all(|p| p.len() >= 8)
    {
        return true;
    }
    // URLs carrying credentials or secret query parameters.
    if lower.contains("://") {
        if let Some(after_scheme) = lower.split("://").nth(1) {
            let authority = after_scheme.split('/').next().unwrap_or("");
            if authority.contains('@') {
                return true;
            }
            if authority.contains(':') && !authority.ends_with(']') {
                // userinfo present (host:port has no colon in userinfo? heuristic: user:pass@)
                // Only treat as secret if an '@' follows, already handled above.
            }
        }
        for needle in [
            "token=",
            "password=",
            "passwd=",
            "secret=",
            "api_key=",
            "access_token=",
        ] {
            if lower.contains(needle) {
                return true;
            }
        }
    }
    false
}

pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if is_secret_key(&key) {
                    map.insert(key, Value::String("[REDACTED]".to_string()));
                } else if let Some(v) = map.get_mut(&key) {
                    // Redact string values that look like secrets even under generic keys.
                    if let Value::String(s) = v {
                        if looks_like_secret_value(s) {
                            map.insert(key, Value::String("[REDACTED]".to_string()));
                            continue;
                        }
                    }
                    redact_secrets(v);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                if let Value::String(s) = v {
                    if looks_like_secret_value(s) {
                        *v = Value::String("[REDACTED]".to_string());
                        continue;
                    }
                }
                redact_secrets(v);
            }
        }
        Value::String(s) if looks_like_secret_value(s) => {
            *value = Value::String("[REDACTED]".to_string());
        }
        Value::String(_) => {}
        _ => {}
    }
}

// Common aliases used by callers/tests.
pub fn redact_sensitive(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact_tokens(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact_secret_values(value: &mut Value) {
    redact_secrets(value);
}
pub fn sanitize_secrets(value: &mut Value) {
    redact_secrets(value);
}
pub fn sanitize(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact(value: &mut Value) {
    redact_secrets(value);
}

/// Redact secrets in a JSON value and return it (convenience for builders).
pub fn redacted(mut value: Value) -> Value {
    redact_secrets(&mut value);
    value
}

/// Lightweight watchdog that supervises a named async task factory, restarting
/// it with backoff when it exits or panics, and emitting an alert on each
/// failure. This is intentionally minimal and non-blocking for callers that
/// only want best-effort supervision.
pub struct Watchdog {
    name: String,
}

impl Watchdog {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Supervise `factory` (called to produce a future) in a loop, restarting
    /// on failure with a fixed backoff. Runs until `shutdown` is cancelled.
    pub async fn supervise<F, Fut>(
        &self,
        shutdown: tokio_util::sync::CancellationToken,
        mut factory: F,
    ) where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        use std::time::Duration;
        let mut backoff = Duration::from_secs(1);
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            // Isolate panics from the factory and its future so a panicking
            // task restarts instead of unwinding through the supervisor.
            #[allow(clippy::redundant_closure)]
            let fut = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| factory())) {
                Ok(fut) => fut,
                Err(_) => {
                    tracing::error!(task = %self.name, "watchdog task panicked in factory; scheduling restart");
                    if shutdown.is_cancelled() {
                        break;
                    }
                    tracing::warn!(task = %self.name, delay_secs = backoff.as_secs(), "watchdog alert: restarting task");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let handle = tokio::spawn(fut);
            let clean_exit = match handle.await {
                Ok(Ok(())) => {
                    tracing::info!(task = %self.name, "watchdog task exited cleanly");
                    true
                }
                Ok(Err(e)) => {
                    tracing::error!(task = %self.name, error = %e, "watchdog task failed; scheduling restart");
                    false
                }
                Err(e) if e.is_panic() => {
                    tracing::error!(task = %self.name, "watchdog task panicked; scheduling restart");
                    false
                }
                Err(e) => {
                    tracing::error!(task = %self.name, error = %e, "watchdog task join failed; scheduling restart");
                    false
                }
            };
            if clean_exit {
                backoff = Duration::from_secs(1);
            }
            if shutdown.is_cancelled() {
                break;
            }
            tracing::warn!(task = %self.name, delay_secs = backoff.as_secs(), "watchdog alert: restarting task");
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            if clean_exit {
                backoff = Duration::from_secs(1);
            } else {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

// Free function aliases for convenience.
pub async fn supervise_task<F, Fut>(
    name: &str,
    shutdown: tokio_util::sync::CancellationToken,
    factory: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
{
    Watchdog::new(name).supervise(shutdown, factory).await;
}

// Aliases for the watchdog type.
pub type TaskSupervisor = Watchdog;
pub type TaskWatchdog = Watchdog;
pub type Supervisor = Watchdog;
