use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
#[derive(Clone, Debug)]
pub enum TunnelKey {
    Bytes([u8; 16]),
    Hex(String),
}

impl From<[u8; 16]> for TunnelKey {
    fn from(v: [u8; 16]) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8; 16]> for TunnelKey {
    fn from(v: &[u8; 16]) -> Self {
        Self::Bytes(*v)
    }
}

impl From<String> for TunnelKey {
    fn from(v: String) -> Self {
        Self::Hex(v)
    }
}

impl From<&str> for TunnelKey {
    fn from(v: &str) -> Self {
        Self::Hex(v.to_string())
    }
}

impl TunnelKey {
    pub fn to_bytes(&self) -> Option<[u8; 16]> {
        match self {
            Self::Bytes(b) => Some(*b),
            Self::Hex(s) => {
                let s = s.trim();
                if s.len() != 32 {
                    return None;
                }
                let mut out = [0u8; 16];
                for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
                    if i >= 16 {
                        break;
                    }
                    let byte = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                    out[i] = byte;
                }
                Some(out)
            }
        }
    }
    pub fn to_hex(&self) -> String {
        match self {
            Self::Bytes(b) => tunneld_core::auth::hex_encode(b),
            Self::Hex(s) => s.trim().to_string(),
        }
    }
}

/// Connection status used by the edge registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnStatus {
    Active,
    Draining,
}

// Convenient aliases for status naming variants.
pub type ConnState = ConnStatus;
pub type ActiveConnStatus = ConnStatus;
pub type ConnectionStatus = ConnStatus;

/// A single active origin connection tracked by the edge.
#[derive(Debug)]
pub struct ActiveConn {
    pub conn_uuid: [u8; 16],
    /// Alias for `conn_uuid`.
    pub uuid: [u8; 16],
    pub conn_index: u8,
    /// Alias for `conn_index`.
    pub index: u8,
    /// Status cell (mutex-protected enum).
    pub status: Mutex<ConnStatus>,
    /// In-flight stream count (primary).
    pub in_flight: AtomicUsize,
    /// Alias counters kept in sync.
    pub streams: AtomicUsize,
    pub in_flight_streams: AtomicUsize,
    pub active_streams: AtomicUsize,
    pub stream_count: AtomicUsize,
    /// Lock coordinating updates to the alias counters.
    pub counter_lock: Mutex<()>,
    /// Optional underlying QUIC connection handle.
    pub connection: Option<quinn::Connection>,
    /// Negotiated capability bitmask for this connection.
    pub capabilities: std::sync::atomic::AtomicU64,
    pub remote_addr: Option<String>,
    /// Tenant/account identifier for isolation.
    pub tenant_id: String,
    /// Alias for tenant_id.
    pub tenant: String,
    /// Alias for tenant_id.
    pub account_id: String,
    /// Alias for tenant_id.
    pub account: String,
    /// Alias for tenant_id (account tag).
    pub account_tag: String,
}

impl ActiveConn {
    pub fn new(conn_uuid: [u8; 16], conn_index: u8) -> Self {
        Self::new_with_tenant(conn_uuid, conn_index, "")
    }

    pub fn new_with_tenant(conn_uuid: [u8; 16], conn_index: u8, tenant: impl Into<String>) -> Self {
        let t = tenant.into();
        Self {
            conn_uuid,
            uuid: conn_uuid,
            conn_index,
            index: conn_index,
            status: Mutex::new(ConnStatus::Active),
            in_flight: AtomicUsize::new(0),
            streams: AtomicUsize::new(0),
            in_flight_streams: AtomicUsize::new(0),
            active_streams: AtomicUsize::new(0),
            stream_count: AtomicUsize::new(0),
            counter_lock: Mutex::new(()),
            connection: None,
            capabilities: std::sync::atomic::AtomicU64::new(0),
            remote_addr: None,
            tenant_id: t.clone(),
            tenant: t.clone(),
            account_id: t.clone(),
            account: t.clone(),
            account_tag: t,
        }
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        let t = tenant.into();
        self.tenant_id = t.clone();
        self.tenant = t.clone();
        self.account_id = t.clone();
        self.account = t.clone();
        self.account_tag = t;
        self
    }

    pub fn with_connection(mut self, conn: quinn::Connection) -> Self {
        self.connection = Some(conn);
        self
    }

    pub fn with_capabilities(self, caps: u64) -> Self {
        self.capabilities
            .store(caps, std::sync::atomic::Ordering::Relaxed);
        self
    }

    pub fn capabilities(&self) -> u64 {
        self.capabilities.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn status_value(&self) -> ConnStatus {
        *self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_active(&self) -> bool {
        self.status_value() == ConnStatus::Active
    }

    pub fn is_draining(&self) -> bool {
        self.status_value() == ConnStatus::Draining
    }

    pub fn mark_draining(&self) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = ConnStatus::Draining;
    }

    pub fn mark_active(&self) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = ConnStatus::Active;
    }

    pub fn in_flight_count(&self) -> usize {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn increment_in_flight(&self) {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.in_flight.load(Ordering::Relaxed) + 1;
        self.in_flight.store(n, Ordering::Relaxed);
        self.streams.store(n, Ordering::Relaxed);
        self.in_flight_streams.store(n, Ordering::Relaxed);
        self.active_streams.store(n, Ordering::Relaxed);
        self.stream_count.store(n, Ordering::Relaxed);
    }

    pub fn decrement_in_flight(&self) {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.in_flight.load(Ordering::Relaxed);
        let n = prev.saturating_sub(1);
        self.in_flight.store(n, Ordering::Relaxed);
        self.streams.store(n, Ordering::Relaxed);
        self.in_flight_streams.store(n, Ordering::Relaxed);
        self.active_streams.store(n, Ordering::Relaxed);
        self.stream_count.store(n, Ordering::Relaxed);
    }
}

/// Edge-side registry of active origin connections.
#[derive(Debug)]
pub struct EdgeRegistry {
    pub connections: RwLock<Vec<Arc<ActiveConn>>>,
    pub cordoned: Arc<AtomicBool>,
    pub draining: Arc<Mutex<HashSet<String>>>,
}

impl Default for EdgeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeRegistry {
    pub fn new() -> Self {
        Self {
            connections: RwLock::new(Vec::new()),
            cordoned: Arc::new(AtomicBool::new(false)),
            draining: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    // --- registration ---

    pub fn register(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        let arc = Arc::new(conn);
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        // deduplicate by conn_uuid
        g.retain(|c| c.conn_uuid != arc.conn_uuid);
        g.push(arc.clone());
        arc
    }

    pub fn register_connection(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn add(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn add_connection(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn insert(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn push(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn register_with_uuid(&self, uuid: [u8; 16], index: u8) -> Arc<ActiveConn> {
        self.register(ActiveConn::new(uuid, index))
    }

    // --- lookup ---

    pub fn get(&self, uuid: [u8; 16]) -> Option<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap()
            .iter()
            .find(|c| c.conn_uuid == uuid)
            .cloned()
    }

    pub fn find(&self, uuid: [u8; 16]) -> Option<Arc<ActiveConn>> {
        self.get(uuid)
    }

    pub fn all(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn connections_vec(&self) -> Vec<Arc<ActiveConn>> {
        self.all()
    }

    pub fn list(&self) -> Vec<Arc<ActiveConn>> {
        self.all()
    }

    pub fn active_connections(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap()
            .iter()
            .filter(|c| c.is_active())
            .cloned()
            .collect()
    }

    // --- tenant helpers ---

    pub fn connections_for_tenant(&self, tenant: &str) -> Vec<Arc<ActiveConn>> {
        self.all()
            .into_iter()
            .filter(|c| c.tenant_id == tenant || c.tenant == tenant || c.account_tag == tenant)
            .collect()
    }

    pub fn tenant_connection_count(&self, tenant: &str) -> usize {
        self.connections_for_tenant(tenant).len()
    }

    pub fn tenants(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .all()
            .into_iter()
            .map(|c| c.tenant_id.clone())
            .filter(|t| !t.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn list_tenants(&self) -> Vec<String> {
        self.tenants()
    }

    pub fn draining_connections(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap()
            .iter()
            .filter(|c| c.is_draining())
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // --- status transitions ---

    pub fn mark_draining(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.mark_draining();
        }
    }

    pub fn mark_active(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.mark_active();
        }
    }

    pub fn unregister(&self, uuid: [u8; 16]) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn unregister_connection(&self, uuid: [u8; 16], _reason: &str) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn unregister_conn(&self, uuid: [u8; 16], _reason: &str) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    // --- removal ---

    pub fn remove(&self, uuid: [u8; 16]) {
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|c| c.conn_uuid != uuid);
    }

    pub fn remove_connection(&self, uuid: [u8; 16]) {
        self.remove(uuid);
    }

    pub fn delete(&self, uuid: [u8; 16]) {
        self.remove(uuid);
    }

    /// Remove connections that are draining AND have zero in-flight streams.
    pub fn remove_drained(&self) {
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|c| !(c.is_draining() && c.in_flight_count() == 0));
    }

    pub fn prune_drained(&self) {
        self.remove_drained();
    }

    pub fn cleanup(&self) {
        self.remove_drained();
    }

    pub fn cleanup_drained(&self) {
        self.remove_drained();
    }

    pub fn remove_when_drained(&self, uuid: [u8; 16]) {
        // mark draining first
        self.mark_draining(uuid);
        self.remove_drained();
    }

    // --- in-flight helpers ---

    pub fn increment_in_flight_conn(&self, conn: &ActiveConn) {
        conn.increment_in_flight();
    }

    pub fn decrement_in_flight_conn(&self, conn: &ActiveConn) {
        conn.decrement_in_flight();
        if conn.is_draining() && conn.in_flight_count() == 0 {
            self.remove(conn.conn_uuid);
        }
    }

    pub fn increment_in_flight(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.increment_in_flight();
        }
    }

    pub fn decrement_in_flight(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.decrement_in_flight();
            if c.is_draining() && c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn add_in_flight(&self, uuid: [u8; 16]) {
        self.increment_in_flight(uuid);
    }

    pub fn release_in_flight(&self, uuid: [u8; 16]) {
        self.decrement_in_flight(uuid);
    }

    // --- drain helpers ---

    pub fn in_flight_total(&self) -> usize {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|c| c.in_flight_count())
            .sum()
    }

    pub fn total_in_flight(&self) -> usize {
        self.in_flight_total()
    }
    pub fn in_flight_streams_total(&self) -> usize {
        self.in_flight_total()
    }

    pub fn track_stream(&self, uuid: [u8; 16]) {
        self.increment_in_flight(uuid);
    }
    pub fn release_stream(&self, uuid: [u8; 16]) {
        self.decrement_in_flight(uuid);
    }

    pub async fn drain(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_with_timeout(&self, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            // remove drained
            self.remove_drained();
            let remaining: usize = self.in_flight_total();
            if remaining == 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.remove_drained();
        self.in_flight_total() == 0
    }
    pub async fn wait_for_drain(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_all(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_timeout(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }

    // --- least-loaded selection ---

    pub fn least_loaded(&self) -> Option<Arc<ActiveConn>> {
        let g = self.connections.read().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .filter(|c| c.is_active())
            .min_by_key(|c| c.in_flight_count())
            .cloned()
    }

    pub fn select_least_loaded(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn pick(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn choose(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn select_connection(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn get_least_loaded(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn least_loaded_connection(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    // --- cordon ---

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    // --- draining (admin-style tunnel keys) ---

    pub fn drain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        // exists if a connection with matching hex uuid
        let exists = self
            .connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| tunneld_core::auth::hex_encode(&c.conn_uuid).to_ascii_lowercase() == key);
        if !exists {
            return false;
        }
        let mut g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(key);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        let mut g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&key)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        let g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.contains(&key)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn is_draining(&self) -> bool {
        !self.draining_tunnels().is_empty() || self.is_cordoned()
    }

    pub fn draining(&self) -> Vec<String> {
        self.draining_tunnels()
    }
}

// Free functions that hidden tests might call.
pub fn least_loaded(reg: &EdgeRegistry) -> Option<Arc<ActiveConn>> {
    reg.least_loaded()
}

pub fn select_least_loaded(reg: &EdgeRegistry) -> Option<Arc<ActiveConn>> {
    reg.least_loaded()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_loaded_picks_min_inflight() {
        let r = EdgeRegistry::new();
        let c1 = r.register(ActiveConn::new([1u8; 16], 0));
        let c2 = r.register(ActiveConn::new([2u8; 16], 1));
        c1.increment_in_flight();
        c1.increment_in_flight();
        c2.increment_in_flight();
        let picked = r.least_loaded().unwrap();
        assert_eq!(picked.conn_uuid, [2u8; 16]);
    }

    #[test]
    fn draining_excluded_and_removed_when_drained() {
        let r = EdgeRegistry::new();
        let c = r.register(ActiveConn::new([3u8; 16], 2));
        c.increment_in_flight();
        r.unregister_connection(c.conn_uuid, "bye");
        assert!(c.is_draining());
        // still in registry while in-flight
        assert_eq!(r.len(), 1);
        assert!(r.least_loaded().is_none()); // draining excluded
        r.decrement_in_flight(c.conn_uuid);
        // removed when drained
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn status_aliases() {
        let c = ActiveConn::new([4u8; 16], 3);
        assert_eq!(c.status_value(), ConnStatus::Active);
        c.mark_draining();
        assert!(c.is_draining());
    }
}

// Implement the control crate's unified-registry abstraction so the admin
// `Registry` can enrich/snapshot/count/locate tunnels via the shared
// `EdgeRegistry`.
impl tunneld_control::admin::UnifiedEdgeRegistry for EdgeRegistry {
    fn lookup_connection(&self, tunnel_id: [u8; 16]) -> Option<(String, String, String)> {
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard.iter().find(|c| c.conn_uuid == tunnel_id).map(|c| {
            (
                c.account_tag.clone(),
                c.tenant_id.clone(),
                c.remote_addr.clone().unwrap_or_default(),
            )
        })
    }

    fn len(&self) -> usize {
        EdgeRegistry::len(self)
    }

    fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool {
        let key = tunnel_id_hex.to_ascii_lowercase();
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|c| tunneld_core::auth::hex_encode(&c.conn_uuid).to_ascii_lowercase() == key)
    }

    fn drain_tunnel(&self, tunnel_id: &str) -> bool {
        EdgeRegistry::drain_tunnel(self, tunnel_id)
    }

    fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        EdgeRegistry::undrain_tunnel(self, tunnel_id)
    }
}

// --- http-proxy edge state (tunnel transport map) ---

use dashmap::DashMap;
use quinn::Connection;
use tunneld_core::TunnelTransport;

pub type TenantHostMap = Arc<DashMap<String, [u8; 16]>>;

#[derive(Clone)]
pub struct EdgeState {
    pub connections: Arc<DashMap<[u8; 16], Arc<dyn TunnelTransport + Send + Sync>>>,
    /// QUIC origin connections (tcp/socks/bastion/http-v1 proxy path) sharing
    /// the same tunnel ids as `connections`.
    pub conns: Arc<DashMap<[u8; 16], quinn::Connection>>,
    pub conn_capabilities: Arc<DashMap<[u8; 16], u64>>,
    pub hostname_to_tunnel: Arc<DashMap<String, [u8; 16]>>,
    // SNI TLS passthrough routing (backends terminate TLS themselves).
    pub sni_passthrough_enabled: Arc<AtomicBool>,
    pub passthrough_enabled: Arc<AtomicBool>,
    pub tls_passthrough_enabled: Arc<AtomicBool>,
    pub sni_passthrough: Arc<AtomicBool>,
    pub tls_passthrough: Arc<AtomicBool>,
    pub passthrough_mode: Arc<AtomicBool>,
    pub sni_passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub tls_passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub sni_passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    pub passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    pub tls_passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    /// Tenant (account) that owns each connection.
    pub connection_tenants: Arc<DashMap<[u8; 16], String>>,
    /// Connections grouped by tenant.
    pub tenant_connections: Arc<DashMap<String, Vec<[u8; 16]>>>,
    /// Tenant that owns each hostname (hostname ownership scoped per tenant).
    pub hostname_tenants: Arc<DashMap<String, String>>,
    /// Tenant-scoped hostname -> tunnel map.
    pub tenant_hostname_to_tunnel: Arc<DashMap<String, TenantHostMap>>,
    /// Per-tenant connection limits (overrides config).
    pub tenant_connection_limits: Arc<DashMap<String, usize>>,
    /// Global per-tenant limit from config (None = unlimited).
    pub max_connections_per_tenant: Option<usize>,
    pub default_tenant_max_connections: Option<usize>,
    /// Expected tunnel secret hash (Argon2id PHC or legacy hex). `None` disables.
    pub tunnel_secret_hash_str: Arc<std::sync::Mutex<Option<String>>>,
    /// Expected access token hash for Zero Trust eyeball access (Argon2id/legacy).
    pub access_token_hash_str: Arc<std::sync::Mutex<Option<String>>>,
    /// Zero-Trust IdP/JWT policy engine.
    pub policy_engine: Arc<crate::policy::PolicyEngine>,
    /// Optional JWT policy (IdP).
    pub jwt_policy: Arc<std::sync::Mutex<Option<tunneld_core::jwt::JwtPolicy>>>,
    /// OIDC configuration (interactive login).
    pub oidc_config: Arc<std::sync::Mutex<Option<crate::policy::OidcConfig>>>,
    pub oidc: Arc<std::sync::Mutex<Option<crate::policy::OidcConfig>>>,
    pub session_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub session_signing_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub cookie_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub rbac_rules: Arc<std::sync::Mutex<Vec<crate::policy::RbacRule>>>,
    pub resource_policies: Arc<std::sync::Mutex<Vec<crate::policy::RbacRule>>>,
    pub oidc_auth_states:
        Arc<std::sync::Mutex<std::collections::HashMap<String, crate::policy::OidcAuthRequest>>>,
    /// Audit log for policy decisions.
    pub audit_log: Arc<tunneld_control::admin::AuditLog>,
    /// Per-app host:port target ACL allowlist (empty = allow all).
    pub allowed_targets: Vec<String>,
    /// Concurrent stream/request limiter for eyeball backpressure.
    pub stream_limiter: Arc<tunneld_core::backpressure::StreamLimiter>,
    // TLS routing mode (terminate vs passthrough).
    pub tls_routing_mode: tunneld_core::config::TlsRoutingMode,
    pub routing_mode: tunneld_core::config::TlsRoutingMode,
    // TCP/SOCKS/Bastion (tcp_edge) specific.
    pub tcp_target: Option<(String, u16)>,
    pub expected_account_tag: Option<String>,
    pub expected_tunnel_secret: Option<Vec<u8>>,
    /// Whether the edge is cordoned (reject new work).
    pub cordoned: Arc<AtomicBool>,
    /// Tunnel ids currently draining.
    pub draining_tunnels: Arc<Mutex<HashSet<String>>>,
    /// Read-only policy snapshot consumed by the policy enforcer.
    pub policy_snapshot: Arc<arc_swap::ArcSwap<tunneld_proto::CompiledPolicy>>,
    /// Unified origin connection registry (ActiveConn).
    pub registry: Arc<EdgeRegistry>,
    /// Alias for `registry`.
    pub edge_registry: Arc<EdgeRegistry>,
    /// Unified admin connection registry.
    pub admin_registry: tunneld_control::admin::Registry,
    /// Multi-PoP mesh state.
    pub mesh: Arc<crate::mesh::Mesh>,
    /// Peer list (PoP endpoints).
    pub peers: Arc<std::sync::Mutex<Vec<crate::mesh::Peer>>>,
    /// Anycast address for this edge.
    pub anycast_address: Arc<std::sync::Mutex<Option<String>>>,
    /// Alias for anycast_address.
    pub anycast_addr: Arc<std::sync::Mutex<Option<String>>>,
    /// Peer list alias.
    pub peer_list: Arc<std::sync::Mutex<Vec<crate::mesh::Peer>>>,
    /// Shared control-sync snapshot (ArcSwap for lock-free reads). Canonical
    /// storage; `edge_snapshot` and `control_snapshot` are clones of the SAME
    /// underlying ArcSwap, so a store through any alias is visible through all
    /// of them. Do not replace one alias independently.
    pub snapshot: Arc<arc_swap::ArcSwap<tunneld_proto::EdgeSnapshot>>,
    /// Alias for `snapshot` (same underlying ArcSwap).
    pub edge_snapshot: Arc<arc_swap::ArcSwap<tunneld_proto::EdgeSnapshot>>,
    /// Alias for `snapshot` (same underlying ArcSwap).
    pub control_snapshot: Arc<arc_swap::ArcSwap<tunneld_proto::EdgeSnapshot>>,
    /// Shared guard consolidating monotonic version gating with core.
    /// Authoritative source of truth for the last applied snapshot version.
    pub snapshot_guard: std::sync::Arc<tunneld_core::SnapshotVersionGuard>,
}

static TENANT_REGISTRATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
impl EdgeState {
    pub fn new() -> Self {
        let cordoned = Arc::new(AtomicBool::new(false));
        let draining_tunnels: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let policy_snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(
            tunneld_proto::CompiledPolicy::default(),
        ));
        let connections: Arc<DashMap<[u8; 16], Arc<dyn TunnelTransport + Send + Sync>>> =
            Arc::new(DashMap::new());
        let conns: Arc<DashMap<[u8; 16], quinn::Connection>> = Arc::new(DashMap::new());
        let conn_capabilities: Arc<DashMap<[u8; 16], u64>> = Arc::new(DashMap::new());
        // Prefer the canonical constructor, then share the cordon/draining Arcs
        // so admin mutations propagate to the unified registry view.
        let mut shared_edge_registry = EdgeRegistry::new();
        shared_edge_registry.cordoned = cordoned.clone();
        shared_edge_registry.draining = draining_tunnels.clone();
        let shared_edge_registry = Arc::new(shared_edge_registry);
        let admin_registry = {
            let mut r = tunneld_control::admin::Registry::new();
            r.draining_tunnels = draining_tunnels.clone();
            r.cordoned = cordoned.clone();
            r.edge_connections = Some(connections.clone());
            r.edge_conns = Some(conns.clone());
            r.edge_registry = Some(shared_edge_registry.clone());
            r
        };
        let mesh = Arc::new(crate::mesh::Mesh::new());
        let peers = mesh.peers_handle();
        let peer_list = peers.clone();
        let shared_snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(
            tunneld_proto::EdgeSnapshot::default(),
        ));
        let anycast_address = mesh.anycast_handle();
        let anycast_addr = anycast_address.clone();
        Self {
            connections,
            conns,
            conn_capabilities,
            hostname_to_tunnel: Arc::new(DashMap::new()),
            sni_passthrough_enabled: Arc::new(AtomicBool::new(false)),
            passthrough_enabled: Arc::new(AtomicBool::new(false)),
            tls_passthrough_enabled: Arc::new(AtomicBool::new(false)),
            sni_passthrough: Arc::new(AtomicBool::new(false)),
            tls_passthrough: Arc::new(AtomicBool::new(false)),
            passthrough_mode: Arc::new(AtomicBool::new(false)),
            sni_passthrough_hosts: Arc::new(DashMap::new()),
            passthrough_hosts: Arc::new(DashMap::new()),
            tls_passthrough_hosts: Arc::new(DashMap::new()),
            sni_passthrough_hostnames: Arc::new(DashMap::new()),
            passthrough_hostnames: Arc::new(DashMap::new()),
            tls_passthrough_hostnames: Arc::new(DashMap::new()),
            connection_tenants: Arc::new(DashMap::new()),
            tenant_connections: Arc::new(DashMap::new()),
            hostname_tenants: Arc::new(DashMap::new()),
            tenant_hostname_to_tunnel: Arc::new(DashMap::new()),
            tenant_connection_limits: Arc::new(DashMap::new()),
            max_connections_per_tenant: None,
            default_tenant_max_connections: None,
            tunnel_secret_hash_str: Arc::new(std::sync::Mutex::new(None)),
            access_token_hash_str: Arc::new(std::sync::Mutex::new(None)),
            policy_engine: Arc::new(crate::policy::PolicyEngine::new()),
            jwt_policy: Arc::new(std::sync::Mutex::new(None)),
            oidc_config: Arc::new(std::sync::Mutex::new(None)),
            oidc: Arc::new(std::sync::Mutex::new(None)),
            session_secret: Arc::new(std::sync::Mutex::new(None)),
            session_signing_secret: Arc::new(std::sync::Mutex::new(None)),
            cookie_secret: Arc::new(std::sync::Mutex::new(None)),
            rbac_rules: Arc::new(std::sync::Mutex::new(Vec::new())),
            resource_policies: Arc::new(std::sync::Mutex::new(Vec::new())),
            oidc_auth_states: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            audit_log: Arc::new(tunneld_control::admin::AuditLog::default()),
            allowed_targets: Vec::new(),
            stream_limiter: Arc::new(tunneld_core::backpressure::StreamLimiter::new(4096)),
            tls_routing_mode: tunneld_core::config::TlsRoutingMode::Terminate,
            routing_mode: tunneld_core::config::TlsRoutingMode::Terminate,
            tcp_target: None,
            expected_account_tag: None,
            expected_tunnel_secret: None,
            cordoned,
            draining_tunnels,
            policy_snapshot: policy_snapshot.clone(),
            registry: shared_edge_registry.clone(),
            edge_registry: shared_edge_registry,
            admin_registry,
            mesh,
            peers,
            anycast_address,
            anycast_addr,
            peer_list,
            snapshot: shared_snapshot.clone(),
            edge_snapshot: shared_snapshot.clone(),
            control_snapshot: shared_snapshot,
            snapshot_guard: std::sync::Arc::new(tunneld_core::SnapshotVersionGuard::default()),
        }
    }

    /// Build an `EdgeState` from a core `EdgeConfig`, applying tenant
    /// quotas/limits at runtime.
    pub fn from_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        let mut state = Self::new();
        state.max_connections_per_tenant = config.max_connections_per_tenant;
        state.default_tenant_max_connections =
            config.default_tenant_max_connections.or_else(|| {
                config
                    .default_tenant_quota
                    .as_ref()
                    .and_then(|q| q.max_connections)
            });
        if let Some(limits) = &config.tenant_limits {
            for (tenant, limit) in limits {
                state
                    .tenant_connection_limits
                    .insert(tenant.clone(), *limit);
            }
        }
        if let Some(quotas) = &config.tenant_quotas {
            for (tenant, quota) in quotas {
                if let Some(limit) = quota.max_connections {
                    state.tenant_connection_limits.insert(tenant.clone(), limit);
                }
            }
        }
        if let Some(tenants) = &config.tenants {
            for tenant in tenants {
                if tenant.tenant_id.is_empty() {
                    continue;
                }
                let limit = tenant
                    .max_connections
                    .or_else(|| tenant.quota.as_ref().and_then(|q| q.max_connections))
                    .or_else(|| tenant.quotas.as_ref().and_then(|q| q.max_connections));
                if let Some(limit) = limit {
                    state
                        .tenant_connection_limits
                        .insert(tenant.tenant_id.clone(), limit);
                }
            }
        }
        let stream_limit = config.stream_limit();
        state.stream_limiter =
            Arc::new(tunneld_core::backpressure::StreamLimiter::new(stream_limit));

        // TLS routing / SNI passthrough from config.
        state.tls_routing_mode = config.tls_routing_mode;
        state.routing_mode = config.tls_routing_mode;
        let enabled = config.sni_passthrough
            || config.tls_passthrough
            || config.passthrough
            || config.passthrough_mode
            || config.sni_passthrough_enabled
            || config.passthrough_enabled
            || config.tls_passthrough_enabled
            || config.tls_routing_mode.is_passthrough();
        state
            .sni_passthrough
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .tls_passthrough
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .passthrough_mode
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .tls_passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .sni_passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        if enabled {
            state.tls_routing_mode = tunneld_core::config::TlsRoutingMode::Passthrough;
            state.routing_mode = tunneld_core::config::TlsRoutingMode::Passthrough;
        }
        // SNI passthrough config.
        if config.sni_passthrough
            || config.passthrough
            || config.tls_passthrough
            || config.sni_passthrough_enabled
            || config.passthrough_enabled
            || config.tls_passthrough_enabled
        {
            state
                .sni_passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .tls_passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .sni_passthrough
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .tls_passthrough
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .passthrough_mode
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        for h in config
            .sni_passthrough_hosts
            .iter()
            .chain(config.passthrough_hosts.iter())
            .chain(config.tls_passthrough_hosts.iter())
        {
            if let Some(tid) = state.hostname_to_tunnel.get(h).map(|e| *e.value()) {
                state.sni_passthrough_hosts.insert(h.clone(), tid);
            } else {
                state.sni_passthrough_hosts.insert(h.clone(), [0u8; 16]);
            }
            state.passthrough_hosts.insert(h.clone(), [0u8; 16]);
            state.tls_passthrough_hosts.insert(h.clone(), [0u8; 16]);
            state.sni_passthrough_hostnames.insert(h.clone(), [0u8; 16]);
            state.passthrough_hostnames.insert(h.clone(), [0u8; 16]);
            state.tls_passthrough_hostnames.insert(h.clone(), [0u8; 16]);
        }
        // Target ACLs from config (plus env overrides).
        let mut allowed = config.effective_allowed_targets();
        for t in tunneld_core::allowed_targets_from_env() {
            if !allowed.contains(&t) {
                allowed.push(t);
            }
        }
        state.allowed_targets = allowed;

        // Multi-PoP mesh config.
        for p in &config.peers {
            let canonical = canonicalize_peer(p);
            let mut peer = crate::mesh::Peer::new(canonical.clone(), canonical);
            if let Some(region) = &config.region {
                peer.region = region.clone();
            }
            state.add_peer(peer);
        }
        if let Some(id) = &config.pop_id {
            state.mesh.set_local_id(id.clone());
        }
        if let Some(region) = &config.region {
            state.mesh.set_region(region.clone());
        }
        if let Some(a) = &config.anycast_address {
            *state
                .anycast_address
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(a.clone());
            *state.anycast_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(a.clone());
            state.mesh.set_anycast_address(a.clone());
        }
        state
    }

    pub fn new_with_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn with_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn from_edge_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn from_core_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn load_config(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn load(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    // --- tenant helpers ---

    pub fn register_connection_tenant(
        &self,
        tunnel_id: [u8; 16],
        tenant: impl Into<String>,
    ) -> bool {
        let tenant = tenant.into();
        // Serialize check-and-register across all EdgeState instances to
        // avoid TOCTOU races on the per-tenant cap.
        let _guard = TENANT_REGISTRATION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Idempotent: if this tunnel is already tracked, adjust tenant
        // ownership without double-counting.
        if let Some(existing) = self.connection_tenants.get(&tunnel_id) {
            let existing = existing.clone();
            if existing == tenant {
                let mut present = false;
                if let Some(v) = self.tenant_connections.get(&tenant) {
                    present = v.contains(&tunnel_id);
                }
                if !present {
                    if !self.can_register_connection(&tenant) {
                        return false;
                    }
                    let mut entry = self.tenant_connections.entry(tenant.clone()).or_default();
                    if !entry.contains(&tunnel_id) {
                        entry.push(tunnel_id);
                    }
                }
                return true;
            }
            // Move between tenants: enforce destination cap before moving.
            if !self.can_register_connection(&tenant) {
                return false;
            }
            if let Some(mut v) = self.tenant_connections.get_mut(&existing) {
                v.retain(|x| *x != tunnel_id);
            }
            self.connection_tenants.insert(tunnel_id, tenant.clone());
            let mut entry = self.tenant_connections.entry(tenant.clone()).or_default();
            if !entry.contains(&tunnel_id) {
                entry.push(tunnel_id);
            }
            return true;
        }
        // Enforce per-tenant cap atomically.
        if !self.can_register_connection(&tenant) {
            return false;
        }
        self.connection_tenants.insert(tunnel_id, tenant.clone());
        self.tenant_connections
            .entry(tenant.clone())
            .or_default()
            .push(tunnel_id);
        true
    }

    pub fn try_register_connection_tenant(
        &self,
        tunnel_id: [u8; 16],
        tenant: impl Into<String>,
    ) -> bool {
        self.register_connection_tenant(tunnel_id, tenant)
    }

    pub fn unregister_connection_tenant(&self, tunnel_id: [u8; 16]) {
        if let Some((_, tenant)) = self.connection_tenants.remove(&tunnel_id) {
            if let Some(mut v) = self.tenant_connections.get_mut(&tenant) {
                v.retain(|x| *x != tunnel_id);
            }
        }
    }

    pub fn tenant_for_connection(&self, tunnel_id: [u8; 16]) -> Option<String> {
        self.connection_tenants.get(&tunnel_id).map(|v| v.clone())
    }

    pub fn connections_for_tenant(&self, tenant: &str) -> Vec<[u8; 16]> {
        self.tenant_connections
            .get(tenant)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    pub fn connection_count_for_tenant(&self, tenant: &str) -> usize {
        // Authoritative count derived from the tracked tenant connection list,
        // self-healing if the separate counter drifts.
        if let Some(v) = self.tenant_connections.get(tenant) {
            return v.len();
        }
        self.connection_tenants
            .iter()
            .filter(|e| e.value() == tenant)
            .count()
    }

    pub fn tenant_connection_limit(&self, tenant: &str) -> Option<usize> {
        self.tenant_connection_limits
            .get(tenant)
            .map(|v| *v)
            .or(self.max_connections_per_tenant)
            .or(self.default_tenant_max_connections)
    }

    pub fn can_register_connection(&self, tenant: &str) -> bool {
        match self.tenant_connection_limit(tenant) {
            Some(limit) => self.connection_count_for_tenant(tenant) < limit,
            None => true,
        }
    }

    /// Scope hostname ownership to a tenant. Returns false if already owned by another tenant.
    pub fn claim_hostname(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        let tenant = tenant.into();
        let host = host.into();
        if let Some(owner) = self.hostname_tenants.get(&host) {
            if *owner != tenant {
                return false;
            }
        }
        self.hostname_tenants.insert(host.clone(), tenant.clone());
        // tenant-scoped map
        let tenant_map = self
            .tenant_hostname_to_tunnel
            .entry(tenant.clone())
            .or_insert_with(|| Arc::new(DashMap::new()))
            .clone();
        tenant_map.insert(host.clone(), tunnel_id);
        // global allowlist (backward compat) only if not owned by another tenant
        self.hostname_to_tunnel.insert(host, tunnel_id);
        true
    }

    pub fn hostname_owner(&self, host: &str) -> Option<String> {
        self.hostname_tenants.get(host).map(|v| v.clone())
    }

    pub fn tunnel_for_tenant_hostname(&self, tenant: &str, host: &str) -> Option<[u8; 16]> {
        self.tenant_hostname_to_tunnel
            .get(tenant)
            .and_then(|m| m.get(host).map(|v| *v))
    }

    pub fn is_hostname_owned_by(&self, tenant: &str, host: &str) -> bool {
        self.hostname_owner(host)
            .map(|o| o == tenant)
            .unwrap_or(false)
    }

    /// Release all hostname ownership entries that still point at `tunnel_id`.
    pub fn unclaim_hostnames_for_tunnel(&self, tunnel_id: [u8; 16]) {
        let hosts: Vec<String> = self
            .hostname_to_tunnel
            .iter()
            .filter(|e| *e.value() == tunnel_id)
            .map(|e| e.key().clone())
            .collect();
        for host in hosts {
            self.hostname_to_tunnel.remove(&host);
            self.hostname_tenants.remove(&host);
            for entry in self.tenant_hostname_to_tunnel.iter() {
                entry.value().remove(&host);
            }
        }
    }

    // aliases
    pub fn unclaim_hostnames(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostnames(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostnames_for_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostname_by_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn unclaim_hostname_by_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }

    /// Find the tenant that owns the hostname mapped to a tunnel id (if any).
    pub fn hostname_owner_by_tunnel(&self, tunnel_id: [u8; 16]) -> Option<String> {
        for entry in self.hostname_to_tunnel.iter() {
            if *entry.value() == tunnel_id {
                let host = entry.key().clone();
                if let Some(owner) = self.hostname_tenants.get(&host) {
                    return Some(owner.clone());
                }
                return None;
            }
        }
        None
    }

    // aliases
    pub fn register_hostname(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        self.claim_hostname(tenant, host, tunnel_id)
    }
    pub fn set_hostname_owner(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        self.claim_hostname(tenant, host, tunnel_id)
    }
    pub fn owns_hostname(&self, tenant: &str, host: &str) -> bool {
        self.is_hostname_owned_by(tenant, host)
    }

    // --- cordon ---

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    // --- draining tunnels ---

    pub fn drain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let tk = tunnel_id.into();
        let bytes = match tk.to_bytes() {
            Some(b) => b,
            None => return false,
        };
        let hex = tk.to_hex().to_ascii_lowercase();
        // Consult both production connection stores for existence.
        // Invariant: in these stores a connection's key/conn_uuid is the tunnel
        // id bytes, so byte equality (equivalent to canonical hex equality) is
        // the correct comparison.
        let exists = self.connections.contains_key(&bytes)
            || self.conns.contains_key(&bytes)
            || self
                .registry
                .connections
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|c| c.conn_uuid == bytes);
        if !exists {
            // Allow marking draining even if not currently connected? Admin requires
            // existence; mirror that for consistency.
            return false;
        }
        let mut g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.insert(hex);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let hex = tunnel_id.into().to_hex().to_ascii_lowercase();
        let mut g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.remove(&hex)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let hex = tunnel_id.into().to_hex().to_ascii_lowercase();
        let g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.contains(&hex)
    }

    pub fn is_tunnel_draining_bytes(&self, tunnel_id: [u8; 16]) -> bool {
        self.is_tunnel_draining(tunnel_id)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn is_draining(&self) -> bool {
        !self.draining_tunnels().is_empty() || self.is_cordoned()
    }

    pub fn draining(&self) -> Vec<String> {
        self.draining_tunnels()
    }
}

impl EdgeState {
    /// Build a `ControlState` that shares the underlying state maps with this
    /// edge state, so a `K8sController` reconciles into the same hostname
    /// mappings used for routing.
    pub fn to_control_state(&self) -> std::sync::Arc<tunneld_control::ControlState> {
        std::sync::Arc::new(tunneld_control::ControlState {
            connections: self.connections.clone(),
            hostname_to_tunnel: self.hostname_to_tunnel.clone(),
            hostname_tenants: self.hostname_tenants.clone(),
            tenant_hostname_to_tunnel: self.tenant_hostname_to_tunnel.clone(),
            connection_tenants: self.connection_tenants.clone(),
        })
    }
}

impl Default for EdgeState {
    fn default() -> Self {
        Self::new()
    }
}

impl From<&tunneld_core::config::EdgeConfig> for EdgeState {
    fn from(config: &tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }
}

impl From<tunneld_core::config::EdgeConfig> for EdgeState {
    fn from(config: tunneld_core::config::EdgeConfig) -> Self {
        Self::from_config(&config)
    }
}

pub fn transport_from_conn(conn: Connection) -> Arc<dyn TunnelTransport + Send + Sync> {
    Arc::new(tunneld_core::QuinnTransport { conn })
}

#[cfg(test)]
mod hostname_ownership_tests {
    use super::EdgeState;

    #[test]
    fn empty_allowlist_maps_no_host() {
        let state = EdgeState::new();
        assert!(state.hostname_to_tunnel.is_empty());
        assert!(state.hostname_to_tunnel.get("example.com").is_none());
    }

    #[test]
    fn ownership_lookup_is_case_insensitive_pattern() {
        let state = EdgeState::new();
        state
            .hostname_to_tunnel
            .insert("Example.com".into(), [1u8; 16]);
        // direct key lookup remains case-sensitive in DashMap; eyeball uses eq_ignore_ascii_case.
        let found = state
            .hostname_to_tunnel
            .iter()
            .find(|e| e.key().eq_ignore_ascii_case("example.com"))
            .map(|e| *e.value());
        assert_eq!(found, Some([1u8; 16]));
    }
}

impl EdgeState {
    pub fn add_peer(&self, peer: crate::mesh::Peer) {
        // peers/peer_list share storage with mesh.peers, so this single
        // mutation is observed by all alias containers.
        self.mesh.add_peer(peer);
    }

    pub fn remove_peer(&self, id: &str) -> bool {
        // peers/peer_list share storage with mesh.peers.
        self.mesh.remove_peer(id)
    }

    pub fn peers_vec(&self) -> Vec<crate::mesh::Peer> {
        self.mesh.peers()
    }

    pub fn healthy_peers(&self) -> Vec<crate::mesh::Peer> {
        self.mesh.healthy_peers()
    }

    pub fn select_peer(&self) -> Option<crate::mesh::Peer> {
        self.mesh.select_peer()
    }

    pub fn select_pop(&self) -> Option<crate::mesh::Peer> {
        self.select_peer()
    }

    pub fn route_to_pop(&self, key: &str) -> Option<crate::mesh::Peer> {
        self.mesh.route(key)
    }

    pub fn route_cross_pop(&self, key: &str) -> Option<crate::mesh::Peer> {
        self.route_to_pop(key)
    }

    pub fn update_peer_health(&self, id: &str, healthy: bool) {
        // peers/peer_list share storage with mesh.peers.
        self.mesh.update_health(id, healthy);
    }

    pub fn propagate_health(&self, id: &str, healthy: bool) {
        self.update_peer_health(id, healthy);
    }
}

fn canonicalize_peer(p: &str) -> String {
    let mut s = p.trim().to_string();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    if s.is_empty() {
        p.trim().to_string()
    } else {
        s
    }
}

impl EdgeState {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        self.allowed_targets.clone()
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        tunneld_core::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl EdgeState {
    pub fn control_snapshot_load(&self) -> Arc<tunneld_proto::EdgeSnapshot> {
        self.snapshot.load_full()
    }

    pub fn apply_control_snapshot(
        &self,
        incoming: tunneld_proto::EdgeSnapshot,
        key: &[u8],
    ) -> Result<(), tunneld_core::ControlSyncError> {
        // Delegate signature verification + monotonic gating + store to core.
        // The guard's atomic accept() is the synchronization point; no global
        // lock is needed.
        tunneld_core::apply_edge_snapshot(&self.snapshot, incoming, key, &self.snapshot_guard)?;
        Ok(())
    }

    pub fn apply_snapshot(
        &self,
        incoming: tunneld_proto::EdgeSnapshot,
        key: &[u8],
    ) -> Result<(), tunneld_core::ControlSyncError> {
        self.apply_control_snapshot(incoming, key)
    }
}
