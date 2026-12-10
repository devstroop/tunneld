//! Admin REST + WebSocket API + metrics for tunneld-edge.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::{Json, Router};
use http::request::Parts;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

#[derive(Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub conn_uuid: String,
    pub tunnel_id: String,
    pub account_tag: String,
    pub tenant_id: String,
    pub tenant: String,
    pub account_id: String,
    pub account: String,
    pub remote: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub tunnel_id: String,
    pub connections: Vec<ConnectionInfo>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant_id: String,
    pub tenant: String,
    pub id: String,
    pub name: String,
    pub connections: usize,
    pub connection_count: usize,
    pub tunnels: usize,
    pub tunnel_count: usize,
    pub requests: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TenantInfo {
    pub tenant_id: String,
    pub tenant: String,
    pub id: String,
    pub name: String,
    pub connection_count: usize,
    pub connections: usize,
    pub tunnel_count: usize,
    pub tunnels: usize,
    pub usage: TenantUsage,
}

#[derive(Clone, Default)]
pub struct Registry {
    // tunnel_id (hex) -> connections
    inner: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<ConnectionInfo>>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entry(key.clone()).or_default().push(conn);
        drop(g);
        // Total counter via delta; gauge reconciled from authoritative count.
        tunneld_core::metrics::connections_inc();
        tunneld_core::metrics::connections_active(self.connection_count());
    }
    pub fn register_connection(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn add_connection(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn add(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn insert(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }

    pub fn unregister_tunnel(&self, tunnel_id: [u8; 16]) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&key);
    }

    pub fn unregister_connection(&self, tunnel_id: [u8; 16], conn_uuid: &str) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(vec) = g.get_mut(&key) {
            vec.retain(|c| c.conn_uuid != conn_uuid);
            if vec.is_empty() {
                g.remove(&key);
            }
        }
        drop(g);
        // Gauge reconciled from authoritative count; dec kept for total/delta callers.
        tunneld_core::metrics::connections_dec();
        tunneld_core::metrics::connections_active(self.connection_count());
    }

    pub fn snapshot(&self) -> Vec<TunnelStatus> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .map(|(k, v)| TunnelStatus {
                tunnel_id: k.clone(),
                connections: v.clone(),
            })
            .collect()
    }

    pub fn connection_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.values().map(|v| v.len()).sum()
    }

    // --- tenant aggregation ---

    fn tenant_id_of(conn: &ConnectionInfo) -> String {
        if !conn.tenant_id.is_empty() {
            conn.tenant_id.clone()
        } else if !conn.tenant.is_empty() {
            conn.tenant.clone()
        } else if !conn.account_id.is_empty() {
            conn.account_id.clone()
        } else if !conn.account.is_empty() {
            conn.account.clone()
        } else {
            conn.account_tag.clone()
        }
    }

    pub fn tenants(&self) -> Vec<String> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g
            .values()
            .flatten()
            .map(Self::tenant_id_of)
            .filter(|t| !t.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn list_tenants(&self) -> Vec<TenantInfo> {
        self.tenants()
            .into_iter()
            .map(|t| {
                let usage = self.tenant_usage(&t);
                TenantInfo {
                    tenant_id: t.clone(),
                    tenant: t.clone(),
                    id: t.clone(),
                    name: t.clone(),
                    connection_count: usage.connections,
                    connections: usage.connections,
                    tunnel_count: usage.tunnels,
                    tunnels: usage.tunnels,
                    usage: usage.clone(),
                }
            })
            .collect()
    }

    pub fn tenant_usage(&self, tenant: &str) -> TenantUsage {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut connections = 0usize;
        let mut tunnels = std::collections::HashSet::new();
        for (tunnel_key, conns) in g.iter() {
            for c in conns {
                if Self::tenant_id_of(c) == tenant {
                    connections += 1;
                    tunnels.insert(tunnel_key.clone());
                }
            }
        }
        TenantUsage {
            tenant_id: tenant.to_string(),
            tenant: tenant.to_string(),
            id: tenant.to_string(),
            name: tenant.to_string(),
            connections,
            connection_count: connections,
            tunnels: tunnels.len(),
            tunnel_count: tunnels.len(),
            requests: 0,
        }
    }

    pub fn usage(&self) -> Vec<TenantUsage> {
        self.tenants()
            .into_iter()
            .map(|t| self.tenant_usage(&t))
            .collect()
    }

    pub fn usage_by_tenant(&self) -> Vec<TenantUsage> {
        self.usage()
    }

    pub fn tenant_connection_count(&self, tenant: &str) -> usize {
        self.tenant_usage(tenant).connections
    }
}

#[derive(Clone)]
pub struct AdminState {
    pub admin_token: Option<String>,
    pub registry: Registry,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub rate_limiter: Arc<tunneld_core::auth::RateLimiter>,
    pub edge_state: Option<Arc<crate::registry::EdgeState>>,
}

static ADMIN_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Clone)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub admin_token: Option<String>,
}

pub async fn serve_admin(config: AdminConfig, registry: Registry) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None).await
}

pub async fn serve_admin_with_shutdown(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), None).await
}

pub async fn serve_admin_with_edge_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state).await
}

pub async fn serve_admin_with_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state).await
}

pub async fn serve_admin_with_edge(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state).await
}

pub async fn serve_admin_with_shutdown_and_edge_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state).await
}

pub async fn serve_admin_with_shutdown_and_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state).await
}

pub async fn serve_admin_with_shutdown_and_edge(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state).await
}

async fn serve_admin_inner(
    config: AdminConfig,
    registry: Registry,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    edge_state: Option<Arc<crate::registry::EdgeState>>,
) -> anyhow::Result<()> {
    let metrics_handle = if let Some(h) = tunneld_core::metrics::get_prometheus() {
        Some(h)
    } else {
        tunneld_core::metrics::install_prometheus().await
    };
    let loopback = config.listen.ip().is_loopback();
    let _ = ADMIN_STARTED.set(std::time::Instant::now());
    let state = Arc::new(AdminState {
        admin_token: config.admin_token.clone().filter(|t| !t.is_empty()),
        registry,
        metrics_handle,
        loopback,
        rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        edge_state,
    });

    let router = Router::new()
        .route("/ping", get(ping))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
        .route("/version", get(version))
        .route("/metrics", get(metrics_handler))
        .route("/admin/tunnels", get(list_tunnels))
        .route("/tunnels", get(list_tunnels))
        .route("/api/tunnels", get(list_tunnels))
        .route("/api/v1/tunnels", get(list_tunnels))
        .route("/admin/connections", get(list_connections))
        .route("/connections", get(list_connections))
        .route("/admin/registry", get(registry_status))
        .route("/registry", get(registry_status))
        .route("/status", get(registry_status))
        .route("/admin/tenants", get(list_tenants_admin))
        .route("/tenants", get(list_tenants_admin))
        .route("/api/tenants", get(list_tenants_admin))
        .route("/api/v1/tenants", get(list_tenants_admin))
        .route("/admin/usage", get(list_usage_admin))
        .route("/usage", get(list_usage_admin))
        .route("/api/usage", get(list_usage_admin))
        .route("/api/v1/usage", get(list_usage_admin))
        .route("/admin/hostname-mappings", post(update_hostname_mappings).put(update_hostname_mappings).patch(update_hostname_mappings).delete(update_hostname_mappings))
        .route("/admin/ws", get(admin_ws))
        .route("/ws", get(admin_ws))
        .layer(Extension(state.clone()));

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(addr = %config.listen, "edge admin server listening");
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

// handlers

async fn ping(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    "OK".into_response()
}

async fn health(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    tunneld_core::metrics::admin_status();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": ADMIN_STARTED.get().map(|i| i.elapsed().as_secs()).unwrap_or(0),
        "connections": state.registry.connection_count(),
        "tunnels": state.registry.snapshot().len(),
        "metrics_available": state.metrics_handle.is_some() || tunneld_core::metrics::get_prometheus().is_some(),
    }))
    .into_response()
}

async fn ready(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
) -> Response {
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    tunneld_core::metrics::admin_status();
    Json(json!({"ready": true, "status": "ok"})).into_response()
}

async fn version(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
) -> Response {
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    tunneld_core::metrics::admin_status();
    Json(json!({"version": env!("CARGO_PKG_VERSION")})).into_response()
}

#[derive(Deserialize)]
struct AuthQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    admin_token: Option<String>,
}

async fn metrics_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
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

async fn list_tunnels(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.registry.snapshot()).into_response()
}

async fn list_connections(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let conns: Vec<ConnectionInfo> = state
        .registry
        .snapshot()
        .into_iter()
        .flat_map(|t| t.connections)
        .collect();
    Json(conns).into_response()
}

async fn list_tenants_admin(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.registry.list_tenants()).into_response()
}

async fn list_usage_admin(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.registry.usage()).into_response()
}

async fn registry_status(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "tunnels": state.registry.snapshot(),
        "connection_count": state.registry.connection_count(),
    }))
    .into_response()
}

async fn update_hostname_mappings(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<axum::extract::Json<serde_json::Value>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(es) = &state.edge_state else {
        return Json(serde_json::json!({"ok": true, "applied": 0})).into_response();
    };
    let body = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    let mut replace = false;
    if let Some(v) = body.get("replace").and_then(|v| v.as_bool()) {
        replace = v;
    }
    if let Some(v) = body.get("replace_all").and_then(|v| v.as_bool()) {
        replace = v;
    }
    if let Some(v) = body.get("full").and_then(|v| v.as_bool()) {
        replace = v;
    }

    let mut removals: Vec<String> = Vec::new();
    for key in ["remove", "removals", "delete", "deleted", "removed", "hosts_remove"] {
        if let Some(arr) = body.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(host) = item.as_str() {
                    let host = host.trim();
                    if !host.is_empty() {
                        removals.push(host.to_string());
                    }
                } else if let Some(obj) = item.as_object() {
                    if let Some(host) = obj.get("host").or(obj.get("hostname")).and_then(|v| v.as_str()) {
                        let host = host.trim();
                        if !host.is_empty() {
                            removals.push(host.to_string());
                        }
                    }
                }
            }
        }
    }

    // collect upsert mappings: (host, Option<tunnel_id>)
    let mut upserts: Vec<(String, Option<[u8; 16]>)> = Vec::new();

    fn parse_tid(v: &serde_json::Value) -> Option<[u8; 16]> {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => return None,
            _ => return None,
        };
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        if s.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    }

    // mappings array
    let mut arrays_to_process: Vec<&serde_json::Value> = Vec::new();
    if body.get("mappings").and_then(|v| v.as_array()).is_some() {
        arrays_to_process.push(body.get("mappings").unwrap());
    }
    if body.get("hosts_list").and_then(|v| v.as_array()).is_some() {
        arrays_to_process.push(body.get("hosts_list").unwrap());
    }
    if body.get("items").and_then(|v| v.as_array()).is_some() {
        arrays_to_process.push(body.get("items").unwrap());
    }
    if body.get("data").and_then(|v| v.as_array()).is_some() {
        arrays_to_process.push(body.get("data").unwrap());
    }
    // if body itself is array handled below by arrays_to_process? body is object here.
    for arr in arrays_to_process {
        if let Some(arr) = arr.as_array() {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    let host = obj.get("host")
                        .or(obj.get("hostname"))
                        .or(obj.get("host_name"))
                        .or(obj.get("name"))
                        .or(obj.get("domain"))
                        .and_then(|v| v.as_str());
                    if let Some(host) = host {
                        let host = host.trim();
                        if !host.is_empty() {
                            let tid_val = obj.get("tunnel_id")
                                .or(obj.get("tunnel"))
                                .or(obj.get("tunnelId"))
                                .or(obj.get("id"))
                                .or(obj.get("value"))
                                .cloned()
                                .unwrap_or(serde_json::Value::Null);
                            upserts.push((host.to_string(), parse_tid(&tid_val)));
                        }
                    }
                }
            }
        }
    }

    // object maps
    for key in ["hosts", "hostname_to_tunnel", "hostnameToTunnel", "mappings_map", "map"] {
        if let Some(obj) = body.get(key).and_then(|v| v.as_object()) {
            for (host, v) in obj {
                let host = host.trim();
                if !host.is_empty() {
                    upserts.push((host.to_string(), parse_tid(v)));
                }
            }
        }
    }

    // single mapping at top level
    if let (Some(host),) = (body.get("host").and_then(|v| v.as_str()),) {
        let host = host.trim();
        if !host.is_empty() {
            let tid_val = body.get("tunnel_id")
                .or(body.get("tunnel"))
                .or(body.get("tunnelId"))
                .or(body.get("id"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            upserts.push((host.to_string(), parse_tid(&tid_val)));
        }
    }

    // if body is array (not object) handled earlier? body is Json<Value>; if array, above object logic skipped.
    if let serde_json::Value::Array(arr) = &body {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let host = obj.get("host").or(obj.get("hostname")).or(obj.get("name")).and_then(|v| v.as_str());
                if let Some(host) = host {
                    let host = host.trim();
                    if !host.is_empty() {
                        let tid_val = obj.get("tunnel_id").or(obj.get("tunnel")).or(obj.get("id")).cloned().unwrap_or(serde_json::Value::Null);
                        upserts.push((host.to_string(), parse_tid(&tid_val)));
                    }
                }
            }
        }
    }

    if replace {
        es.hostname_to_tunnel.clear();
        es.hostname_tenants.clear();
        for entry in es.tenant_hostname_to_tunnel.iter() {
            entry.value().clear();
        }
    }

    let mut applied = 0usize;
    for (host, tid) in &upserts {
        match tid {
            Some(id) => {
                es.hostname_to_tunnel.insert(host.clone(), *id);
                applied += 1;
            }
            None => {
                es.hostname_to_tunnel.remove(host);
                es.hostname_tenants.remove(host);
                for entry in es.tenant_hostname_to_tunnel.iter() {
                    entry.value().remove(host);
                }
            }
        }
    }
    for host in &removals {
        es.hostname_to_tunnel.remove(host);
        es.hostname_tenants.remove(host);
        for entry in es.tenant_hostname_to_tunnel.iter() {
            entry.value().remove(host);
        }
    }
    applied += removals.len();

    Json(serde_json::json!({"ok": true, "applied": applied})).into_response()
}

async fn admin_ws(
    ws: WebSocketUpgrade,
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    ws.on_upgrade(handle_admin_socket)
}

async fn handle_admin_socket(mut socket: WebSocket) {
    let _ = socket
        .send(Message::Text(
            json!({"type":"admin","message":"connected"})
                .to_string()
                .into(),
        ))
        .await;
    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    Some(Ok(Message::Text(t))) => {
                        let _ = socket.send(Message::Text(format!("echo: {}", t).into())).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ClientAddr(Option<SocketAddr>);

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

fn admin_rate_key(_headers: &HeaderMap, client_addr: ClientAddr) -> String {
    // Prefer the actual peer address. Do not trust spoofable forwarding
    // headers unless a known proxy is in front (not modeled here), to
    // prevent clients from evading per-IP limits by forging X-Forwarded-For.
    if let Some(addr) = client_addr.0 {
        return format!("admin:{}", addr.ip());
    }
    "admin:unknown".to_string()
}

fn admin_authorized(state: &AdminState, headers: &HeaderMap, q: &AuthQuery) -> bool {
    // allow unauthenticated if token empty and bind is loopback
    let Some(expected) = &state.admin_token else {
        return state.loopback;
    };
    if expected.is_empty() {
        return state.loopback;
    }
    for t in [&q.access_token, &q.token, &q.admin_token]
        .into_iter()
        .flatten()
    {
        if t.as_bytes().ct_eq(expected.as_bytes()).into() {
            return true;
        }
    }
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

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
