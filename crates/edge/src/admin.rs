//! Admin REST + WebSocket API + metrics for tunneld-edge.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::{Json, Router};
use http::request::Parts;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    pub inner: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<ConnectionInfo>>>>,
    pub draining_tunnels: Arc<std::sync::Mutex<HashSet<String>>>,
    pub cordoned: Arc<AtomicBool>,
    /// Shared http-proxy edge connection map (tunnel_id bytes -> transport), used
    /// for existence checks when `inner` is not populated (production http-proxy
    /// path). `None` in the standalone admin/QUIC path, where `inner` is the
    /// source of truth.
    pub edge_connections:
        Option<Arc<dashmap::DashMap<[u8; 16], Arc<dyn tunneld_core::TunnelTransport + Send + Sync>>>>,
    /// Shared unified origin connection registry, used for existence checks when
    /// `inner` is not populated.
    pub edge_registry: Option<Arc<crate::registry::EdgeRegistry>>,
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

    pub fn drain_tunnel(&self, tunnel_id: &str) -> bool {
        let tk = crate::registry::TunnelKey::from(tunnel_id);
        let key = tk.to_hex().to_ascii_lowercase();
        let bytes = tk.to_bytes();
        // Consult the shared draining/edge stores so a tunnel registered in the
        // production http-proxy or unified registry path can be located even when
        // `inner` (admin observability map) is empty.
        let exists = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.contains_key(&key)
        } || bytes
            .map(|b| {
                self.edge_connections
                    .as_ref()
                    .map(|m| m.contains_key(&b))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
            || self
                .edge_registry
                .as_ref()
                .map(|er| {
                    let guard = er.connections.read().unwrap_or_else(|e| e.into_inner());
                    guard
                        .iter()
                        .any(|c| tunneld_core::auth::hex_encode(&c.conn_uuid).to_ascii_lowercase() == key)
                })
                .unwrap_or(false);
        if !exists {
            return false;
        }
        // Keep the unified edge registry's draining set in sync (shared Arc in
        // practice, but be defensive).
        if let Some(er) = &self.edge_registry {
            let _ = er.drain_tunnel(tunnel_id);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.insert(key);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        let key = crate::registry::TunnelKey::from(tunnel_id)
            .to_hex()
            .to_ascii_lowercase();
        if let Some(er) = &self.edge_registry {
            let _ = er.undrain_tunnel(tunnel_id);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.remove(&key)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: &str) -> bool {
        let key = crate::registry::TunnelKey::from(tunnel_id)
            .to_hex()
            .to_ascii_lowercase();
        let draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.contains(&key)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = draining.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_secs: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Option<String>,
}

#[derive(Clone)]
pub struct AuditLog {
    entries: Arc<std::sync::Mutex<Vec<AuditEntry>>>,
    next_id: Arc<AtomicU64>,
    max_entries: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new(512)
    }
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(std::sync::Mutex::new(Vec::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            max_entries: max_entries.max(1),
        }
    }

    pub fn record(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: Option<String>,
    ) -> AuditEntry {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now,
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            detail,
        };
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.push(entry.clone());
        if g.len() > self.max_entries {
            let overflow = g.len() - self.max_entries;
            g.drain(0..overflow);
        }
        entry
    }

    pub fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AuditEntry> = g.iter().rev().cloned().collect();
        if let Some(n) = limit {
            out.truncate(n);
        }
        out
    }
}

#[derive(Clone)]
pub struct AdminState {
    pub admin_token: Option<String>,
    pub registry: Registry,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub rate_limiter: Arc<tunneld_core::auth::RateLimiter>,
    pub audit_log: Arc<AuditLog>,
}

static ADMIN_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Clone)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub admin_token: Option<String>,
}

pub fn build_admin_router(state: Arc<AdminState>) -> Router {
    Router::new()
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
        .route("/admin/tunnels/{id}/drain", post(drain_tunnel_handler))
        .route("/api/v1/tunnels/{id}/drain", post(drain_tunnel_handler))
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
        .route(
            "/admin/cordon",
            get(get_cordon_handler).post(post_cordon_handler),
        )
        .route(
            "/api/v1/cordon",
            get(get_cordon_handler).post(post_cordon_handler),
        )
        .route("/admin/audit", get(list_audit_handler))
        .route("/api/v1/audit", get(list_audit_handler))
        .route("/admin/ws", get(admin_ws))
        .route("/ws", get(admin_ws))
        .layer(Extension(state))
}

pub async fn serve_admin(config: AdminConfig, registry: Registry) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None).await
}

pub async fn serve_admin_with_shutdown(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown)).await
}

async fn serve_admin_inner(
    config: AdminConfig,
    registry: Registry,
    shutdown: Option<tokio_util::sync::CancellationToken>,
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
        audit_log: Arc::new(AuditLog::default()),
    });

    let router = build_admin_router(state);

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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    tunneld_core::metrics::admin_status();
    let cordoned = state.registry.is_cordoned();
    let draining = !state.registry.draining_tunnels().is_empty();
    let ready = !cordoned && !draining;
    let status = if cordoned {
        "cordoned"
    } else if draining {
        "draining"
    } else {
        "ok"
    };
    Json(json!({
        "ready": ready,
        "status": status,
        "cordoned": cordoned,
        "draining_tunnels": state.registry.draining_tunnels(),
    }))
    .into_response()
}

async fn version(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "tunnels": state.registry.snapshot(),
        "connection_count": state.registry.connection_count(),
    }))
    .into_response()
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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

fn admin_auth_identity(
    state: &AdminState,
    headers: &HeaderMap,
    q: &AuthQuery,
    client_addr: ClientAddr,
) -> Option<String> {
    let peer = client_addr
        .0
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    // allow unauthenticated if token empty and bind is loopback
    let Some(expected) = &state.admin_token else {
        return state.loopback.then(|| format!("loopback@{peer}"));
    };
    if expected.is_empty() {
        return state.loopback.then(|| format!("loopback@{peer}"));
    }
    for t in [&q.access_token, &q.token, &q.admin_token]
        .into_iter()
        .flatten()
    {
        if t.as_bytes().ct_eq(expected.as_bytes()).into() {
            return Some(format!("token:query@{peer}"));
        }
    }
    if let Some(v) = headers.get("authorization") {
        if let Ok(s) = v.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                if tok.as_bytes().ct_eq(expected.as_bytes()).into() {
                    return Some(format!("token:bearer@{peer}"));
                }
            }
        }
    }
    if let Some(v) = headers.get("x-admin-token") {
        if let Ok(s) = v.to_str() {
            if s.as_bytes().ct_eq(expected.as_bytes()).into() {
                return Some(format!("token:x-admin-token@{peer}"));
            }
        }
    }
    None
}

fn admin_authorized(
    state: &AdminState,
    headers: &HeaderMap,
    q: &AuthQuery,
    client_addr: ClientAddr,
) -> bool {
    admin_auth_identity(state, headers, q, client_addr).is_some()
}

#[derive(Deserialize, Default)]
struct CordonRequest {
    #[serde(default)]
    cordoned: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    admin_token: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn drain_tunnel_handler(
    Extension(state): Extension<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !state.registry.drain_tunnel(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "tunnel not found", "tunnel_id": id})),
        )
            .into_response();
    }
    let entry = state.audit_log.record(
        actor,
        "tunnel.drain",
        id.clone(),
        Some("marked draining via admin API".to_string()),
    );
    Json(json!({
        "status": "draining",
        "tunnel_id": id,
        "audit_id": entry.id,
    }))
    .into_response()
}

async fn get_cordon_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "cordoned": state.registry.is_cordoned(),
        "draining_tunnels": state.registry.draining_tunnels(),
    }))
    .into_response()
}

async fn post_cordon_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<Json<CordonRequest>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let req = body.map(|b| b.0).unwrap_or_default();
    let cordoned = req.cordoned.unwrap_or(true);
    let prev = state.registry.set_cordoned(cordoned);
    let action = if cordoned {
        "edge.cordon"
    } else {
        "edge.uncordon"
    };
    let entry = state.audit_log.record(actor, action, "edge", req.reason);
    Json(json!({
        "cordoned": cordoned,
        "previous": prev,
        "audit_id": entry.id,
    }))
    .into_response()
}

async fn list_audit_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let auth_q = AuthQuery {
        access_token: q.access_token,
        token: q.token,
        admin_token: q.admin_token,
    };
    if !admin_authorized(&state, &headers, &auth_q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let entries = state.audit_log.list(q.limit);
    Json(entries).into_response()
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send_http(addr: SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn audit_log_caps_entries_and_returns_newest_first() {
        let log = AuditLog::new(2);
        log.record("a", "act1", "t1", None);
        log.record("b", "act2", "t2", Some("d2".into()));
        log.record("c", "act3", "t3", None);
        let items = log.list(None);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].action, "act3");
        assert_eq!(items[1].action, "act2");
    }

    #[tokio::test]
    async fn mutating_control_api_drain_cordon_and_audit() {
        let registry = Registry::new();
        let tid = [0xab; 16];
        let tid_hex = hex_encode(&tid);
        registry.register(
            tid,
            ConnectionInfo {
                conn_uuid: "conn-1".into(),
                tunnel_id: tid_hex.clone(),
                account_tag: "acct-1".into(),
                tenant_id: "acct-1".into(),
                tenant: "acct-1".into(),
                account_id: "acct-1".into(),
                account: "acct-1".into(),
                remote: "127.0.0.1:9000".into(),
            },
        );

        let state = Arc::new(AdminState {
            admin_token: Some("secret-tok".into()),
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Unauthorized without token
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                tid_hex
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");

        // Authorized drain
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                tid_hex
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(registry.is_tunnel_draining(&tid_hex));

        // Cordon edge
        let body = r#"{"cordoned":true,"reason":"maintenance"}"#;
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(registry.is_cordoned());

        // Audit log contains both actions
        let resp = send_http(
            addr,
            "GET /admin/audit?limit=10 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains("edge.cordon"), "resp={resp}");
        assert!(resp.contains("tunnel.drain"), "resp={resp}");
        assert!(resp.contains("token:bearer@"), "resp={resp}");

        srv.abort();
    }
}
