use std::sync::Arc;
use tunneld_core::transport::TunnelTransport;

use crate::registry::{ActiveConn, EdgeRegistry, EdgeState};

/// Preserve crate_name helper for module diagnostics.
pub fn crate_name() -> &'static str {
    "router"
}

/// Normalize a Host header / authority by stripping an optional `:port` and
/// lowercasing ASCII characters.
pub fn normalize_host(host: &str) -> String {
    tunneld_core::strip_port(host.trim()).to_ascii_lowercase()
}

/// Match a normalized hostname against a pattern (supports exact match and
/// single-label leading wildcard `*.domain`).
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_host(host);
    let p = normalize_host(pattern);
    if h == p {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // Require `<label>.<suffix>` with a non-empty single label.
        if let Some(prefix) = h.strip_suffix(suffix) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// Resolve a tunnel ID for a given HTTP/SNI hostname from `EdgeState`.
/// Prefers exact case-insensitive match, then falls back to `*.domain` wildcard.
pub fn resolve_tunnel_for_host(state: &EdgeState, host: &str) -> Option<[u8; 16]> {
    let norm = normalize_host(host);
    if let Some(entry) = state
        .hostname_to_tunnel
        .iter()
        .find(|e| normalize_host(e.key()) == norm)
    {
        return Some(*entry.value());
    }
    state
        .hostname_to_tunnel
        .iter()
        .find(|e| e.key().starts_with("*.") && host_matches_pattern(&norm, e.key()))
        .map(|e| *e.value())
}

/// Resolve a tunnel ID scoped to a specific tenant, checking exact match first
/// and then wildcard `*.domain` entries owned by that tenant.
pub fn resolve_tenant_tunnel_for_host(
    state: &EdgeState,
    tenant: &str,
    host: &str,
) -> Option<[u8; 16]> {
    let norm = normalize_host(host);
    if let Some(id) = state.tunnel_for_tenant_hostname(tenant, &norm) {
        return Some(id);
    }
    let tenant_map = state.tenant_hostname_to_tunnel.get(tenant)?;
    let res = tenant_map
        .iter()
        .find(|e| e.key().starts_with("*.") && host_matches_pattern(&norm, e.key()))
        .map(|e| *e.value());
    res
}

/// Resolve both the target tunnel ID and its active transport for `host`.
pub type ResolvedTransport = ([u8; 16], Option<Arc<dyn TunnelTransport + Send + Sync>>);

pub fn resolve_transport_for_host(state: &EdgeState, host: &str) -> Option<ResolvedTransport> {
    let tunnel_id = resolve_tunnel_for_host(state, host)?;
    let transport = state.connections.get(&tunnel_id).map(|c| c.value().clone());
    Some((tunnel_id, transport))
}

/// Check whether `tunnel_id` is present in the edge hostname allowlist.
pub fn is_tunnel_allowed(state: &EdgeState, tunnel_id: [u8; 16]) -> bool {
    !state.hostname_to_tunnel.is_empty()
        && state
            .hostname_to_tunnel
            .iter()
            .any(|e| *e.value() == tunnel_id)
}

/// Select the least-loaded active connection from an `EdgeRegistry`.
pub fn select_conn(reg: &EdgeRegistry) -> Option<Arc<ActiveConn>> {
    reg.least_loaded()
}

/// SNI TLS passthrough routing helpers.
pub fn is_passthrough_mode(state: &EdgeState) -> bool {
    state
        .sni_passthrough
        .load(std::sync::atomic::Ordering::SeqCst)
        || state
            .tls_passthrough
            .load(std::sync::atomic::Ordering::SeqCst)
        || state
            .passthrough_mode
            .load(std::sync::atomic::Ordering::SeqCst)
        || state.tls_routing_mode.is_passthrough()
}

pub fn tls_routing_mode(state: &EdgeState) -> tunneld_core::config::TlsRoutingMode {
    state.tls_routing_mode
}

pub fn set_passthrough_mode(state: &EdgeState, enabled: bool) {
    state
        .sni_passthrough_enabled
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
    state
        .passthrough_enabled
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
    state
        .tls_passthrough_enabled
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
    state
        .sni_passthrough
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
    state
        .tls_passthrough
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
    state
        .passthrough_mode
        .store(enabled, std::sync::atomic::Ordering::SeqCst);
}

pub fn sni_passthrough_route(state: &EdgeState, bytes: &[u8]) -> Option<ResolvedTransport> {
    let sni = tunneld_core::tls::parse_sni_from_client_hello(bytes)?;
    if !is_passthrough_mode(state) && !is_sni_passthrough_host(state, &sni) {
        return None;
    }
    resolve_transport_for_host(state, &sni)
}

// parse_sni is re-exported from tunneld_core::tls below.

// ---------------------------------------------------------------------------
// SNI TLS passthrough routing mode (backends terminate TLS themselves)
// ---------------------------------------------------------------------------

use std::sync::atomic::Ordering;

/// Whether SNI passthrough mode is enabled globally on this edge.
pub fn sni_passthrough_enabled(state: &EdgeState) -> bool {
    state.sni_passthrough_enabled.load(Ordering::Relaxed)
        || state.passthrough_enabled.load(Ordering::Relaxed)
        || state.tls_passthrough_enabled.load(Ordering::Relaxed)
        || state.sni_passthrough.load(Ordering::Relaxed)
        || state.tls_passthrough.load(Ordering::Relaxed)
        || state.passthrough_mode.load(Ordering::Relaxed)
}

pub fn passthrough_enabled(state: &EdgeState) -> bool {
    sni_passthrough_enabled(state)
}
pub fn tls_passthrough_enabled(state: &EdgeState) -> bool {
    sni_passthrough_enabled(state)
}
pub fn is_passthrough_enabled(state: &EdgeState) -> bool {
    sni_passthrough_enabled(state)
}

/// Host-level passthrough checks: a host is passthrough if present in any
/// passthrough host map, or global passthrough mode is on and it resolves.
pub fn is_sni_passthrough_host(state: &EdgeState, host: &str) -> bool {
    let norm = normalize_host(host);
    if state.sni_passthrough_hosts.contains_key(&norm)
        || state.passthrough_hosts.contains_key(&norm)
        || state.tls_passthrough_hosts.contains_key(&norm)
        || state.sni_passthrough_hostnames.contains_key(&norm)
        || state.passthrough_hostnames.contains_key(&norm)
        || state.tls_passthrough_hostnames.contains_key(&norm)
    {
        return true;
    }
    // wildcard membership
    for m in [
        &state.sni_passthrough_hosts,
        &state.passthrough_hosts,
        &state.tls_passthrough_hosts,
        &state.sni_passthrough_hostnames,
        &state.passthrough_hostnames,
        &state.tls_passthrough_hostnames,
    ] {
        for e in m.iter() {
            if host_matches_pattern(&norm, e.key()) {
                return true;
            }
        }
    }
    sni_passthrough_enabled(state) && resolve_tunnel_for_host(state, host).is_some()
}

pub fn is_passthrough_host(state: &EdgeState, host: &str) -> bool {
    is_sni_passthrough_host(state, host)
}
pub fn host_is_passthrough(state: &EdgeState, host: &str) -> bool {
    is_sni_passthrough_host(state, host)
}
pub fn passthrough_host(state: &EdgeState, host: &str) -> bool {
    is_sni_passthrough_host(state, host)
}
pub fn is_tls_passthrough_host(state: &EdgeState, host: &str) -> bool {
    is_sni_passthrough_host(state, host)
}

/// Resolve tunnel for a passthrough host (only if passthrough applies).
pub fn resolve_passthrough_for_host(state: &EdgeState, host: &str) -> Option<[u8; 16]> {
    if !is_sni_passthrough_host(state, host) {
        return None;
    }
    resolve_tunnel_for_host(state, host)
}
pub fn resolve_sni_passthrough(state: &EdgeState, host: &str) -> Option<[u8; 16]> {
    resolve_passthrough_for_host(state, host)
}
pub fn resolve_tls_passthrough(state: &EdgeState, host: &str) -> Option<[u8; 16]> {
    resolve_passthrough_for_host(state, host)
}
pub fn resolve_passthrough_tunnel(state: &EdgeState, host: &str) -> Option<[u8; 16]> {
    resolve_passthrough_for_host(state, host)
}

pub fn resolve_passthrough_transport_for_host(
    state: &EdgeState,
    host: &str,
) -> Option<ResolvedTransport> {
    let tunnel_id = resolve_passthrough_for_host(state, host)?;
    let transport = state.connections.get(&tunnel_id).map(|c| c.value().clone());
    Some((tunnel_id, transport))
}
pub fn resolve_sni_passthrough_transport(
    state: &EdgeState,
    host: &str,
) -> Option<ResolvedTransport> {
    resolve_passthrough_transport_for_host(state, host)
}

/// Extract SNI (re-export from core).
pub use tunneld_core::tls::extract_sni;
pub use tunneld_core::tls::parse_sni;
pub use tunneld_core::tls::peek_sni;
pub use tunneld_core::tls::sni_from_bytes;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_exact_case_insensitive_and_strips_port() {
        let state = EdgeState::new();
        let tid = [7u8; 16];
        state
            .hostname_to_tunnel
            .insert("App.Example.COM".into(), tid);

        assert_eq!(
            resolve_tunnel_for_host(&state, "app.example.com"),
            Some(tid)
        );
        assert_eq!(
            resolve_tunnel_for_host(&state, "APP.EXAMPLE.COM:8443"),
            Some(tid)
        );
        assert_eq!(resolve_tunnel_for_host(&state, "other.example.com"), None);
    }

    #[test]
    fn resolves_wildcard_without_overmatching() {
        let state = EdgeState::new();
        let wild_tid = [1u8; 16];
        let exact_tid = [2u8; 16];
        state
            .hostname_to_tunnel
            .insert("*.example.com".into(), wild_tid);
        state
            .hostname_to_tunnel
            .insert("api.example.com".into(), exact_tid);

        // Exact match takes precedence over wildcard.
        assert_eq!(
            resolve_tunnel_for_host(&state, "api.example.com"),
            Some(exact_tid)
        );
        // Single-label subdomain matches wildcard.
        assert_eq!(
            resolve_tunnel_for_host(&state, "web.example.com"),
            Some(wild_tid)
        );
        // Bare apex and multi-label subdomain do not match single-label wildcard.
        assert_eq!(resolve_tunnel_for_host(&state, "example.com"), None);
        assert_eq!(resolve_tunnel_for_host(&state, "a.b.example.com"), None);
    }

    #[test]
    fn sni_passthrough_host_resolution() {
        let state = EdgeState::new();
        let tid = [9u8; 16];
        state.hostname_to_tunnel.insert("example.com".into(), tid);
        state
            .sni_passthrough_hosts
            .insert("example.com".into(), tid);
        state.sni_passthrough.store(true, Ordering::Relaxed);
        assert!(is_sni_passthrough_host(&state, "example.com"));
        assert_eq!(
            resolve_passthrough_for_host(&state, "example.com"),
            Some(tid)
        );
        assert_eq!(parse_sni(&[0u8; 4]), None);
    }

    #[test]
    fn tenant_scoped_resolution_isolates_and_supports_wildcards() {
        let state = EdgeState::new();
        let t1 = [10u8; 16];
        let t2 = [20u8; 16];
        assert!(state.claim_hostname("tenant-a", "*.a.test", t1));
        assert!(state.claim_hostname("tenant-b", "app.b.test", t2));

        assert_eq!(
            resolve_tenant_tunnel_for_host(&state, "tenant-a", "foo.a.test:443"),
            Some(t1)
        );
        assert_eq!(
            resolve_tenant_tunnel_for_host(&state, "tenant-b", "foo.a.test"),
            None
        );
        assert_eq!(
            resolve_tenant_tunnel_for_host(&state, "tenant-b", "app.b.test"),
            Some(t2)
        );
        assert!(is_tunnel_allowed(&state, t1));
        assert!(!is_tunnel_allowed(&state, [99u8; 16]));
    }
}
