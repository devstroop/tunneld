//! Localhost-only HTTP + WebSocket management server for tunneld-origin.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Extension;
use axum::{Json, Router};
use http::request::Parts;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::ingress::SharedIngress;
use crate::supervisor::{ConnState, ConnTracker, ReloadStatus};
use tunneld_core::config::{OriginConfig, SharedConfig};
#[derive(Clone)]
pub struct ManagementState {
    pub connector_id: Uuid,
    pub hostname: String,
    pub service_ip: String,
    pub enable_diagnostics: bool,
    pub admin_token: Option<String>,
    pub rate_limiter: Arc<tunneld_core::auth::RateLimiter>,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub cached_ip: Option<String>,
    pub config: Option<SharedConfig<OriginConfig>>,
    pub ingress: Option<SharedIngress>,
    pub conn_tracker: Option<ConnTracker>,
    pub reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
}

#[derive(Clone)]
pub struct ManagementConfig {
    pub listen: SocketAddr,
    pub connector_id: Uuid,
    pub label: String,
    pub service_ip: String,
    pub enable_diagnostics: bool,
    pub admin_token: Option<String>,
    pub config: Option<SharedConfig<OriginConfig>>,
    pub ingress: Option<SharedIngress>,
    pub conn_tracker: Option<ConnTracker>,
    pub reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:0".parse().unwrap(),
            connector_id: uuid::Uuid::nil(),
            label: String::new(),
            service_ip: String::new(),
            enable_diagnostics: false,
            admin_token: None,
            config: None,
            ingress: None,
            conn_tracker: None,
            reload_status: None,
        }
    }
}

impl Default for ManagementState {
    fn default() -> Self {
        Self {
            connector_id: uuid::Uuid::nil(),
            hostname: String::new(),
            service_ip: String::new(),
            enable_diagnostics: false,
            admin_token: None,
            rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            metrics_handle: None,
            loopback: true,
            cached_ip: None,
            config: None,
            ingress: None,
            conn_tracker: None,
            reload_status: None,
        }
    }
}

pub async fn serve_management(config: ManagementConfig) -> anyhow::Result<()> {
    serve_management_inner(config, None).await
}

pub async fn serve_management_with_shutdown(
    config: ManagementConfig,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_management_inner(config, Some(shutdown)).await
}

async fn serve_management_inner(
    config: ManagementConfig,
    shutdown: Option<tokio_util::sync::CancellationToken>,
) -> anyhow::Result<()> {
    let hostname = if config.label.is_empty() {
        std::env::var("HOSTNAME")
            .unwrap_or_else(|_| hostname::get().unwrap_or_else(|| "unknown".to_string()))
    } else {
        format!("custom:{}", config.label)
    };

    let metrics_handle = if let Some(h) = tunneld_core::metrics::get_prometheus() {
        Some(h)
    } else {
        tunneld_core::metrics::install_prometheus().await
    };

    let loopback = config.listen.ip().is_loopback();
    // Resolve the advertised IP once at startup to avoid blocking the
    // request path on every /host_details call.
    let cached_ip = tokio::task::spawn_blocking({
        let sip = config.service_ip.clone();
        move || private_ip(&sip)
    })
    .await
    .ok()
    .flatten();
    let mgmt_config = config.config.clone();
    let mgmt_ingress = config.ingress.clone();
    let mgmt_tracker = config.conn_tracker.clone();
    let mgmt_reload = config.reload_status.clone();
    let state = Arc::new(ManagementState {
        connector_id: config.connector_id,
        hostname,
        service_ip: config.service_ip,
        enable_diagnostics: config.enable_diagnostics,
        admin_token: config.admin_token,
        rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        metrics_handle,
        loopback,
        cached_ip,
        config: mgmt_config,
        ingress: mgmt_ingress,
        conn_tracker: mgmt_tracker,
        reload_status: mgmt_reload,
    });

    let mut router = Router::new()
        .route("/ping", get(ping).head(ping_head))
        .route("/health", get(origin_health))
        .route("/healthz", get(origin_health))
        .route("/host_details", get(host_details))
        .route("/host-details", get(host_details))
        .route("/hostdetails", get(host_details))
        .route("/details", get(host_details))
        .route("/logs", get(logs_ws))
        .route("/metrics", get(metrics_handler))
        .route("/ingress", get(ingress_handler))
        .route("/ingress_table", get(ingress_handler))
        .route("/connections", get(conn_tracker_handler))
        .route("/conn_tracker", get(conn_tracker_handler))
        .route("/connection_tracker", get(conn_tracker_handler))
        .route("/tracker", get(conn_tracker_handler))
        .route("/config", get(config_handler))
        .route("/configuration", get(config_handler))
        .route("/diagnostic/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostics/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic_bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic", get(diagnostic_bundle_handler))
        .route("/bundle", get(diagnostic_bundle_handler))
        .route("/ready", get(ready_handler))
        .route("/readyz", get(ready_handler))
        .route("/reload", get(reload_handler))
        .route("/reload_status", get(reload_handler))
        .route("/reload-status", get(reload_handler));

    if config.enable_diagnostics {
        router = router
            .route("/debug/pprof/", get(pprof_index))
            .route("/debug/pprof/heap", get(pprof_heap))
            .route("/debug/pprof/goroutine", get(pprof_goroutine));
    }

    router = router.layer(Extension(state.clone()));

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(addr = %config.listen, "origin management server listening");
    if let Some(shutdown) = shutdown {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await?;
    } else {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}

// ---- handlers ----

async fn origin_health(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    tunneld_core::metrics::admin_status();
    // Build ingress snapshot.
    let ingress_rules = if let Some(ing) = &state.ingress {
        let table = ing.load();
        table
            .rules
            .iter()
            .map(|r| {
                json!({
                    "hostname": r.hostname,
                    "path": r.path,
                    "service_url": r.service_url,
                    "methods": r.methods,
                    "weight": r.weight,
                    "health_check_path": r.health_check_path,
                    "healthy": r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let conn_tracker = if let Some(t) = &state.conn_tracker {
        t.snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<std::collections::BTreeMap<_, _>>()
    } else {
        std::collections::BTreeMap::new()
    };
    let reload_status = if let Some(rs) = &state.reload_status {
        if let Ok(g) = rs.lock() {
            json!({
                "applied_version": g.applied_version,
                "remotely_managed": g.remotely_managed,
                "last_error": g.last_error,
                "reload_count": g.reload_count,
            })
        } else {
            json!({})
        }
    } else if let Some(cfg) = &state.config {
        json!({
            "applied_version": cfg.load().applied_version,
            "remotely_managed": cfg.load().remotely_managed,
        })
    } else {
        json!({})
    };
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "connector_id": state.connector_id.to_string(),
        "ingress": ingress_rules,
        "conn_tracker": conn_tracker,
        "reload_status": reload_status,
    }))
    .into_response()
}

async fn ping(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (StatusCode::OK, "OK").into_response()
}

async fn ping_head(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> StatusCode {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED;
    }
    StatusCode::OK
}

#[derive(Deserialize, Default, Clone)]
pub struct HostDetailsQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

async fn host_details(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let ip = state.cached_ip.clone();
    Json(json!({
        "connector_id": state.connector_id.to_string(),
        "ip": ip.unwrap_or_default(),
        "hostname": state.hostname.clone(),
    }))
    .into_response()
}

async fn metrics_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let h = state
        .metrics_handle
        .clone()
        .or_else(tunneld_core::metrics::get_prometheus);
    if let Some(h) = h {
        (StatusCode::OK, h.render()).into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable").into_response()
    }
}

#[derive(Deserialize, Clone, Default)]
struct LogsQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    search: Option<String>,
}

#[derive(Clone, Default)]
struct LogFilters {
    level: Option<String>,
    target: Option<String>,
    search: Option<String>,
}

impl LogFilters {
    fn matches(&self, line: &str) -> bool {
        // parse JSON if possible
        let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
        // level filter (threshold)
        if let Some(lvl) = &self.level {
            let ev_level = v.get("level").and_then(|x| x.as_str()).unwrap_or("");
            if !level_at_least(ev_level, lvl) {
                return false;
            }
        }
        if let Some(t) = &self.target {
            let ev_target = v.get("target").and_then(|x| x.as_str()).unwrap_or("");
            if !ev_target.contains(t) {
                return false;
            }
        }
        if let Some(q) = &self.search {
            if !line.contains(q) {
                return false;
            }
        }
        true
    }
}

fn level_at_least(event: &str, threshold: &str) -> bool {
    fn rank(l: &str) -> i32 {
        match l.to_ascii_lowercase().as_str() {
            "trace" => 0,
            "debug" => 1,
            "info" => 2,
            "warn" | "warning" => 3,
            "error" => 4,
            _ => 2,
        }
    }
    rank(event) >= rank(threshold)
}

async fn logs_ws(
    ws: WebSocketUpgrade,
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let filters = LogFilters {
        level: q.level.clone(),
        target: q.target.clone(),
        search: q.search.clone(),
    };
    ws.on_upgrade(move |socket| handle_logs_socket(socket, filters))
}

async fn handle_logs_socket(mut socket: WebSocket, initial: LogFilters) {
    let filters = Arc::new(tokio::sync::Mutex::new(initial));
    let rx_opt = tunneld_core::tracing_init::log_sender();
    let mut rx = match rx_opt {
        Some(tx) => tx.subscribe(),
        None => {
            let _ = socket
                .send(Message::Text(
                    json!({"type":"logs","error":"log stream unavailable"})
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };
    let _ = socket
        .send(Message::Text(
            json!({"type":"logs","message":"management log stream started"})
                .to_string()
                .into(),
        ))
        .await;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(line) => {
                        let f = filters.lock().await.clone();
                        if f.matches(&line)
                            && socket.send(Message::Text(line.into())).await.is_err() {
                                break;
                            }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(t))) => {
                        // allow filter updates via JSON
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                            let mut f = filters.lock().await;
                            if let Some(l) = v.get("level").and_then(|x| x.as_str()) { f.level = Some(l.to_string()); }
                            if let Some(tg) = v.get("target").and_then(|x| x.as_str()) { f.target = Some(tg.to_string()); }
                            if let Some(q) = v.get("search").and_then(|x| x.as_str()) { f.search = Some(q.to_string()); }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            _ = interval.tick() => {
                if socket.send(Message::Ping(axum::body::Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn pprof_index(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (StatusCode::OK, "pprof index (local only)").into_response()
}

async fn pprof_heap(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut resp = Response::new(axum::body::Body::from(Vec::<u8>::new()));
    resp.headers_mut()
        .insert("content-type", "application/octet-stream".parse().unwrap());
    *resp.status_mut() = StatusCode::OK;
    resp
}

async fn pprof_goroutine(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut resp = Response::new(axum::body::Body::from(Vec::<u8>::new()));
    resp.headers_mut()
        .insert("content-type", "application/octet-stream".parse().unwrap());
    *resp.status_mut() = StatusCode::OK;
    resp
}

async fn ingress_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let rules = if let Some(ing) = &state.ingress {
        let table = ing.load();
        table
            .rules
            .iter()
            .map(|r| {
                json!({
                    "hostname": r.hostname,
                    "path": r.path,
                    "service_url": r.service_url,
                    "methods": r.methods,
                    "weight": r.weight,
                    "health_check_path": r.health_check_path,
                    "healthy": r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    Json(json!({ "rules": rules })).into_response()
}

async fn conn_tracker_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let snapshot = if let Some(t) = &state.conn_tracker {
        t.snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<std::collections::BTreeMap<_, _>>()
    } else {
        std::collections::BTreeMap::new()
    };
    Json(snapshot).into_response()
}

async fn reload_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(rs) = &state.reload_status {
        if let Ok(g) = rs.lock() {
            return Json(json!({
                "applied_version": g.applied_version,
                "remotely_managed": g.remotely_managed,
                "last_error": g.last_error,
                "reload_count": g.reload_count,
            }))
            .into_response();
        }
    }
    if let Some(cfg) = &state.config {
        let c = cfg.load();
        return Json(json!({
            "applied_version": c.applied_version,
            "remotely_managed": c.remotely_managed,
        }))
        .into_response();
    }
    Json(json!({})).into_response()
}

async fn config_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfg_snap = state.config.as_ref().map(|c| c.load());
    let rules = if let Some(ing) = &state.ingress {
        let table = ing.load();
        table
            .rules
            .iter()
            .map(|r| {
                json!({
                    "hostname": r.hostname,
                    "path": r.path,
                    "service_url": r.service_url,
                    "methods": r.methods,
                    "weight": r.weight,
                    "health_check_path": r.health_check_path,
                    "healthy": r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let ha_connections = cfg_snap.as_ref().map(|c| c.ha_connections).unwrap_or(0);
    let reload_status = if let Some(rs) = &state.reload_status {
        if let Ok(g) = rs.lock() {
            json!({
                "applied_version": g.applied_version,
                "remotely_managed": g.remotely_managed,
                "last_error": g.last_error,
                "reload_count": g.reload_count,
            })
        } else {
            json!({})
        }
    } else if let Some(cfg) = cfg_snap.as_ref() {
        json!({
            "applied_version": cfg.applied_version,
            "remotely_managed": cfg.remotely_managed,
        })
    } else {
        json!({})
    };
    let ingress_obj = json!({ "rules": rules });
    Json(json!({
        "ingress": ingress_obj.clone(),
        "ingress_table": ingress_obj,
        "rules": rules,
        "ha_connections": ha_connections,
        "config": {
            "ha_connections": ha_connections,
            "ingress": rules,
        },
        "reload_status": reload_status,
    }))
    .into_response()
}

async fn ready_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
) -> Response {
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let draining = state
        .conn_tracker
        .as_ref()
        .map(|t| {
            t.snapshot()
                .values()
                .any(|s| matches!(s, ConnState::Draining))
        })
        .unwrap_or(false);
    let ready = !draining;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ready": ready,
            "status": if ready { "ok" } else { "draining" },
            "draining": draining,
        })),
    )
        .into_response()
}

pub fn build_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    let cfg_snap = state
        .config
        .as_ref()
        .map(|c| c.load().clone().as_ref().clone());
    let mut config_value = cfg_snap.as_ref().and_then(|c| serde_json::to_value(c).ok());
    if let Some(v) = &mut config_value {
        tunneld_core::diagnostic::redact_secrets(v);
    }
    let conn_tracker = if let Some(t) = &state.conn_tracker {
        t.snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<std::collections::BTreeMap<_, _>>()
    } else {
        std::collections::BTreeMap::new()
    };
    let conn_tracker_value = serde_json::to_value(&conn_tracker).unwrap_or(serde_json::json!({}));
    let metrics_value = state
        .metrics_handle
        .clone()
        .or_else(tunneld_core::metrics::get_prometheus)
        .map(|h| h.render());
    let reload_status = if let Some(rs) = &state.reload_status {
        if let Ok(g) = rs.lock() {
            serde_json::json!({
                "applied_version": g.applied_version,
                "remotely_managed": g.remotely_managed,
                "last_error": g.last_error,
                "reload_count": g.reload_count,
            })
        } else {
            serde_json::json!({})
        }
    } else if let Some(cfg) = cfg_snap.as_ref() {
        serde_json::json!({
            "applied_version": cfg.applied_version,
            "remotely_managed": cfg.remotely_managed,
        })
    } else {
        serde_json::json!({})
    };
    let ingress_rules: Vec<_> = if let Some(ing) = &state.ingress {
        let table = ing.load();
        table
            .rules
            .iter()
            .map(|r| {
                serde_json::json!({
                    "hostname": r.hostname,
                    "path": r.path,
                    "service_url": r.service_url,
                    "methods": r.methods,
                    "weight": r.weight,
                    "health_check_path": r.health_check_path,
                    "healthy": r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let logs: Vec<serde_json::Value> = Vec::new();
    let mut bundle = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "connector_id": state.connector_id.to_string(),
        "hostname": state.hostname.clone(),
        "config": config_value.clone().unwrap_or(serde_json::Value::Null),
        "active_config": config_value.clone().unwrap_or(serde_json::Value::Null),
        "conn_tracker": conn_tracker.clone(),
        "connection_tracker": conn_tracker.clone(),
        "connections": conn_tracker_value.clone(),
        "conn_tracker_state": conn_tracker_value,
        "metrics": metrics_value.clone(),
        "prometheus_metrics": metrics_value,
        "metrics_text": metrics_value,
        "logs": logs.clone(),
        "recent_logs": logs,
        "reload_status": reload_status,
        "ingress": { "rules": ingress_rules.clone() },
        "ingress_rules": ingress_rules,
    });
    tunneld_core::diagnostic::redact_secrets(&mut bundle);
    bundle
}

#[derive(Clone, Copy)]
pub struct ClientAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientAddr(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0),
        ))
    }
}

fn origin_rate_key(client_addr: ClientAddr) -> Option<String> {
    client_addr.0.map(|addr| format!("origin:{}", addr.ip()))
}

pub async fn diagnostic_bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    if let Some(rate_key) = origin_rate_key(client_addr) {
        if !state.rate_limiter.check(&rate_key) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
    }
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let bundle = build_diagnostic_bundle(&state);
    Json(bundle).into_response()
}

pub async fn diagnostic_bundle(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostics_bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostic_bundle_endpoint(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}

pub fn diagnostic_bundle_build(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn generate_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn make_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn create_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}

fn authorized(
    state: &ManagementState,
    headers: &HeaderMap,
    q1: &Option<String>,
    q2: &Option<String>,
) -> bool {
    // localhost management server: allow if no token configured and bind is loopback
    let Some(expected) = &state.admin_token else {
        return state.loopback;
    };
    if expected.is_empty() {
        return state.loopback;
    }
    // query
    for t in [q1, q2].into_iter().flatten() {
        if t.as_bytes().ct_eq(expected.as_bytes()).into() {
            return true;
        }
    }
    // headers
    if let Some(v) = headers.get("authorization") {
        if let Ok(s) = v.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                if tok.as_bytes().ct_eq(expected.as_bytes()).into() {
                    return true;
                }
            }
        }
    }
    if let Some(v) = headers.get("x-admin-token") {
        if let Ok(s) = v.to_str() {
            if s.as_bytes().ct_eq(expected.as_bytes()).into() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IngressRule;
    use crate::IngressTable;
    use serde_json::Value;
    use std::sync::Arc;
    use tunneld_core::config::{shared_config, OriginConfig};

    fn make_state() -> Arc<ManagementState> {
        let ing = Arc::new(arc_swap::ArcSwap::from_pointee(IngressTable {
            rules: vec![IngressRule::new(
                "example.com",
                "/api",
                "http://127.0.0.1:8080",
            )],
            ..Default::default()
        }));
        let tracker = ConnTracker::new();
        tracker.set_state(0, ConnState::Connected);
        tracker.set_state(1, ConnState::Connecting);
        let cfg = shared_config(OriginConfig {
            ha_connections: 3,
            ..Default::default()
        });
        let rs = Arc::new(std::sync::Mutex::new(ReloadStatus {
            applied_version: 7,
            remotely_managed: true,
            last_error: None,
            reload_count: 2,
        }));
        Arc::new(ManagementState {
            loopback: true,
            ingress: Some(ing),
            conn_tracker: Some(tracker),
            config: Some(cfg),
            reload_status: Some(rs),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn config_endpoint_exposes_ingress_and_ha() {
        let state = make_state();
        let resp = config_handler(
            Extension(state),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ha_connections"], 3);
        assert!(v["rules"].is_array());
        assert_eq!(v["rules"][0]["hostname"], "example.com");
        assert!(v["ingress"]["rules"].is_array());
        assert!(v["ingress_table"]["rules"].is_array());
    }

    #[tokio::test]
    async fn connections_endpoint_exposes_states() {
        let state = make_state();
        let resp = conn_tracker_handler(
            Extension(state),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["0"], "Connected");
        assert_eq!(v["1"], "Connecting");
    }

    #[tokio::test]
    async fn ready_endpoint_reports_ready() {
        let state = make_state();
        let resp = ready_handler(
            Extension(state),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ready"], true);
    }

    #[tokio::test]
    async fn reload_endpoint_exposes_status() {
        let state = make_state();
        let resp = reload_handler(
            Extension(state),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["applied_version"], 7);
        assert_eq!(v["reload_count"], 2);
    }
}

fn private_ip(service_ip: &str) -> Option<String> {
    use std::net::TcpStream;
    use std::time::Duration;
    let addr = if service_ip.is_empty() {
        "1.1.1.1:80"
    } else {
        service_ip
    };
    let sock: std::net::SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(%e, addr, "failed to parse service_ip address");
            return None;
        }
    };
    let stream = match TcpStream::connect_timeout(&sock, Duration::from_secs(1)) {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(%e, addr, "failed to connect for private_ip");
            return None;
        }
    };
    let local = match stream.local_addr() {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(%e, "failed to read local_addr");
            return None;
        }
    };
    Some(local.ip().to_string())
}

// hostname crate not available; implement via libc? Use std fallback.
mod hostname {
    pub fn get() -> Option<String> {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
    }
}
