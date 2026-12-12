//! Admin REST + WebSocket API + metrics for tunneld-control.

pub use crate::ControlState;
// Re-export policy helpers.
pub use crate::policy;
pub use crate::policy::*;

pub type EdgeConnectionMap =
    Arc<dashmap::DashMap<[u8; 16], Arc<dyn tunneld_core::TunnelTransport + Send + Sync>>>;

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
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Abstraction over the unified edge origin-connection registry, used by the
/// admin `Registry` to enrich connection listings, count connections, and check
/// existence/draining state when the admin observability map (`inner`) is empty.
pub trait UnifiedEdgeRegistry: Send + Sync {
    /// Look up account/tenant/remote metadata for a tunnel (by tunnel id bytes).
    fn lookup_connection(&self, tunnel_id: [u8; 16]) -> Option<(String, String, String)>;
    /// Number of active origin connections tracked by the unified registry.
    fn len(&self) -> usize;
    /// Whether the unified registry is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Whether a tunnel (hex id, case-insensitive) is present in the unified
    /// registry. Implementations should normalize case internally.
    fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool;
    /// Mark a tunnel as draining in the unified registry.
    fn drain_tunnel(&self, tunnel_id: &str) -> bool;
    /// Clear draining state for a tunnel in the unified registry.
    fn undrain_tunnel(&self, tunnel_id: &str) -> bool;
}

#[derive(Clone)]
pub struct Registry {
    // tunnel_id (hex) -> connections
    pub inner: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<ConnectionInfo>>>>,
    pub draining_tunnels: Arc<std::sync::Mutex<HashSet<String>>>,
    pub cordoned: Arc<AtomicBool>,
    /// Shared http-proxy edge connection map (tunnel_id bytes -> transport), used
    /// for existence checks when `inner` is not populated (production http-proxy
    /// path). `None` in the standalone admin/QUIC path, where `inner` is the
    /// source of truth.
    pub edge_connections: Option<EdgeConnectionMap>,
    /// Shared QUIC origin connection map (tunnel_id bytes -> quinn connection),
    /// used for existence checks when `inner` is not populated.
    pub edge_conns: Option<Arc<dashmap::DashMap<[u8; 16], quinn::Connection>>>,
    /// Shared unified origin connection registry, used for enrichment, counts,
    /// and existence checks when `inner` is not populated.
    pub edge_registry: Option<Arc<dyn UnifiedEdgeRegistry>>,
    /// Last received local configuration per tunnel.
    pub local_configurations: Arc<
        std::sync::Mutex<std::collections::HashMap<String, tunneld_proto::SendLocalConfiguration>>,
    >,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            draining_tunnels: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            cordoned: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            edge_connections: None,
            edge_conns: None,
            edge_registry: None,
            local_configurations: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }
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
        if !g.is_empty() {
            let out = g
                .iter()
                .map(|(k, v)| TunnelStatus {
                    tunnel_id: k.clone(),
                    connections: v.clone(),
                })
                .collect();
            drop(g);
            return out;
        }
        drop(g);
        // Helper to enrich a fallback ConnectionInfo from the shared unified
        // registry (tenant/account/remote) when available.
        let enrich = |tunnel_bytes: [u8; 16], key: String| -> ConnectionInfo {
            let (account_tag, tenant_id, remote) = if let Some(er) = &self.edge_registry {
                match er.lookup_connection(tunnel_bytes) {
                    Some((a, t, r)) => (a, t, r),
                    None => (String::new(), String::new(), String::new()),
                }
            } else {
                (String::new(), String::new(), String::new())
            };
            ConnectionInfo {
                conn_uuid: key.clone(),
                tunnel_id: key.clone(),
                account_tag: account_tag.clone(),
                tenant_id: tenant_id.clone(),
                tenant: tenant_id.clone(),
                account_id: account_tag.clone(),
                account: account_tag.clone(),
                remote,
            }
        };

        // Unified path: derive a snapshot from the shared connection map when
        // the observability map is empty.
        if let Some(m) = &self.edge_connections {
            if !m.is_empty() {
                return m
                    .iter()
                    .map(|e| {
                        let bytes = *e.key();
                        let key = hex_encode(&bytes);
                        TunnelStatus {
                            tunnel_id: key.clone(),
                            connections: vec![enrich(bytes, key)],
                        }
                    })
                    .collect();
            }
        }
        // Fallback to the quinn connection map when the transport map is empty.
        if let Some(m) = &self.edge_conns {
            if !m.is_empty() {
                return m
                    .iter()
                    .map(|e| {
                        let bytes = *e.key();
                        let key = hex_encode(&bytes);
                        TunnelStatus {
                            tunnel_id: key.clone(),
                            connections: vec![enrich(bytes, key)],
                        }
                    })
                    .collect();
            }
        }
        Vec::new()
    }

    pub fn connection_count(&self) -> usize {
        // The unified maps hold one entry per tunnel (one active origin
        // connection per tunnel), so their length is the connection count in
        // that path.
        if let Some(m) = &self.edge_connections {
            if !m.is_empty() {
                return m.len();
            }
        }
        if let Some(m) = &self.edge_conns {
            if !m.is_empty() {
                return m.len();
            }
        }
        if let Some(er) = &self.edge_registry {
            let n = er.len();
            if n > 0 {
                return n;
            }
        }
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
        let tk = crate::TunnelKey::from(tunnel_id);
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
                    || self
                        .edge_conns
                        .as_ref()
                        .map(|m| m.contains_key(&b))
                        .unwrap_or(false)
            })
            .unwrap_or(false)
            || self
                .edge_registry
                .as_ref()
                .map(|er| er.contains_tunnel(&key))
                .unwrap_or(false);
        if !exists {
            return false;
        }
        // Keep the unified edge registry's draining set in sync.
        if let Some(er) = &self.edge_registry {
            let _ = er.drain_tunnel(&key);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.insert(key);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        let key = crate::TunnelKey::from(tunnel_id)
            .to_hex()
            .to_ascii_lowercase();
        if let Some(er) = &self.edge_registry {
            let _ = er.undrain_tunnel(&key);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.remove(&key)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: &str) -> bool {
        let key = crate::TunnelKey::from(tunnel_id)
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

    pub fn store_local_configuration(
        &self,
        tunnel_id: [u8; 16],
        cfg: tunneld_proto::SendLocalConfiguration,
    ) {
        let key = hex_encode(&tunnel_id);
        let mut g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.insert(key, cfg);
    }

    pub fn remove_local_configuration(&self, tunnel_id: [u8; 16]) {
        let key = hex_encode(&tunnel_id);
        let mut g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.remove(&key);
    }

    pub fn local_configuration(
        &self,
        tunnel_id: [u8; 16],
    ) -> Option<tunneld_proto::SendLocalConfiguration> {
        let key = hex_encode(&tunnel_id);
        let g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.get(&key).cloned()
    }

    pub fn local_configurations(
        &self,
    ) -> std::collections::HashMap<String, tunneld_proto::SendLocalConfiguration> {
        match self.local_configurations.lock() {
            Ok(g) => g.clone(),
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner().clone()
            }
        }
    }
}

pub use tunneld_core::audit::{
    AuditBackend, AuditEntry, AuditLog, AuditLogBackend, AuditLogStore, AuditRepository,
    AuditStore, ExternalAuditStore, FileAuditStore, FileBackedAuditStore, InMemoryAuditStore,
    JsonFileAuditStore, JsonlAuditStore, MemAuditStore, MemoryAuditStore, PersistentAuditStore,
};

#[derive(Clone)]
pub struct AdminState {
    pub admin_token: Option<String>,
    pub registry: Registry,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub rate_limiter: Arc<tunneld_core::auth::RateLimiter>,
    pub audit_log: Arc<AuditLog>,
    pub edge_state: Option<Arc<crate::ControlState>>,
}

static ADMIN_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Clone)]

pub struct AdminConfig {
    pub listen: SocketAddr,
    pub admin_token: Option<String>,
}

async fn local_configuration_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfgs = state.registry.local_configurations();
    Json(json!({ "local_configurations": cfgs })).into_response()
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
        .route(
            "/admin/local-configuration",
            get(local_configuration_handler),
        )
        .route(
            "/admin/local_configuration",
            get(local_configuration_handler),
        )
        .route("/local-configuration", get(local_configuration_handler))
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
        .route("/diagnostic/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostics/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic_bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic", get(diagnostic_bundle_handler))
        .route("/bundle", get(diagnostic_bundle_handler))
        .route(
            "/admin/hostname-mappings",
            post(update_hostname_mappings)
                .put(update_hostname_mappings)
                .patch(update_hostname_mappings)
                .delete(update_hostname_mappings),
        )
        .route("/admin/ws", get(admin_ws))
        .route("/ws", get(admin_ws))
        .layer(Extension(state))
}

pub async fn serve_admin(config: AdminConfig, registry: Registry) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, None).await
}

pub async fn serve_admin_with_shutdown(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), None, None).await
}

pub async fn serve_admin_with_edge_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_edge(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

// Audit-aware variants.
pub async fn serve_admin_with_audit_log(
    config: AdminConfig,
    registry: Registry,
    audit_log: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, Some(audit_log)).await
}

pub async fn serve_admin_with_audit_store(
    config: AdminConfig,
    registry: Registry,
    audit_store: Arc<dyn AuditStore>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::with_store(audit_store))),
    )
    .await
}

pub async fn serve_admin_with_audit_store_path(
    config: AdminConfig,
    registry: Registry,
    audit_store_path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::from_path(audit_store_path))),
    )
    .await
}

pub async fn serve_admin_with_audit_path(
    config: AdminConfig,
    registry: Registry,
    path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_store_path(config, registry, path).await
}

pub async fn serve_admin_with_audit(
    config: AdminConfig,
    registry: Registry,
    audit: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_log(config, registry, audit).await
}

async fn serve_admin_inner(
    config: AdminConfig,
    registry: Registry,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    edge_state: Option<Arc<crate::ControlState>>,
    audit_log: Option<Arc<AuditLog>>,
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
        audit_log: audit_log.unwrap_or_else(|| Arc::new(AuditLog::default())),
        edge_state,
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

#[derive(Deserialize, Clone, Default)]
pub struct AuthQuery {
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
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
    for key in [
        "remove",
        "removals",
        "delete",
        "deleted",
        "removed",
        "hosts_remove",
    ] {
        if let Some(arr) = body.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(host) = item.as_str() {
                    let host = host.trim();
                    if !host.is_empty() {
                        removals.push(host.to_string());
                    }
                } else if let Some(obj) = item.as_object() {
                    if let Some(host) = obj
                        .get("host")
                        .or(obj.get("hostname"))
                        .and_then(|v| v.as_str())
                    {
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
                    let host = obj
                        .get("host")
                        .or(obj.get("hostname"))
                        .or(obj.get("host_name"))
                        .or(obj.get("name"))
                        .or(obj.get("domain"))
                        .and_then(|v| v.as_str());
                    if let Some(host) = host {
                        let host = host.trim();
                        if !host.is_empty() {
                            let tid_val = obj
                                .get("tunnel_id")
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
    for key in [
        "hosts",
        "hostname_to_tunnel",
        "hostnameToTunnel",
        "mappings_map",
        "map",
    ] {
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
            let tid_val = body
                .get("tunnel_id")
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
                let host = obj
                    .get("host")
                    .or(obj.get("hostname"))
                    .or(obj.get("name"))
                    .and_then(|v| v.as_str());
                if let Some(host) = host {
                    let host = host.trim();
                    if !host.is_empty() {
                        let tid_val = obj
                            .get("tunnel_id")
                            .or(obj.get("tunnel"))
                            .or(obj.get("id"))
                            .cloned()
                            .unwrap_or(serde_json::Value::Null);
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
        &actor,
        "tunnel.drain",
        &id,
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
    let entry = state.audit_log.record(&actor, action, "edge", req.reason);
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

pub fn build_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    let tunnels = state.registry.snapshot();
    let connection_count = state.registry.connection_count();
    let tenants = state.registry.list_tenants();
    let usage = state.registry.usage();
    let local_configurations = state.registry.local_configurations();
    let draining_tunnels = state.registry.draining_tunnels();
    let cordoned = state.registry.is_cordoned();
    let metrics_value = state
        .metrics_handle
        .clone()
        .or_else(tunneld_core::metrics::get_prometheus)
        .map(|h| h.render());
    let uptime_seconds = ADMIN_STARTED
        .get()
        .map(|i| i.elapsed().as_secs())
        .unwrap_or(0);
    let audit_entries = state.audit_log.list(Some(50));
    let edge_state_summary = state.edge_state.as_ref().map(|es| {
        serde_json::json!({
            "connections": es.connections.len(),
            "hostname_mappings": es.hostname_to_tunnel.len(),
            "tenants": es.connection_tenants.len(),
        })
    });
    let mut bundle = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": uptime_seconds,

        "connection_count": connection_count,
        "tunnels": tunnels,
        "tenants": tenants,
        "usage": usage,
        "draining_tunnels": draining_tunnels,
        "cordoned": cordoned,
        "local_configurations": local_configurations,
        "metrics": metrics_value.clone(),
        "prometheus_metrics": metrics_value,
        "metrics_text": metrics_value,
        "logs": [],
        "recent_logs": [],
        "audit": audit_entries,
        "edge_state": edge_state_summary,
    });
    tunneld_core::diagnostic::redact_secrets(&mut bundle);
    bundle
}

pub async fn diagnostic_bundle_handler(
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
    let bundle = build_diagnostic_bundle(&state);
    Json(bundle).into_response()
}

pub async fn diagnostic_bundle(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostics_bundle_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostic_bundle_endpoint(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}

pub fn diagnostic_bundle_build(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn generate_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn make_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn create_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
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
            edge_state: None,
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
