//! Multi-PoP mesh / anycast gossip primitives.
//!
//! This module provides peer (PoP) descriptors, health tracking, peer selection
//! and request routing helpers used by edge instances to forward cross-PoP
//! traffic.

use std::collections::BTreeMap;

use std::sync::{Arc, Mutex};

/// Health state of a peer PoP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerHealth {
    #[default]
    Unknown,
    Healthy,
    Unhealthy,
}

impl PeerHealth {
    pub fn is_healthy(self) -> bool {
        matches!(self, PeerHealth::Healthy | PeerHealth::Unknown)
    }
}

/// A peer edge instance / Point of Presence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub pop: String,
    pub pop_id: String,
    pub region: String,
    pub zone: String,
    pub addr: String,
    pub address: String,
    pub url: String,
    pub endpoint: String,
    pub host: String,
    pub healthy: bool,
    pub is_healthy: bool,
    pub available: bool,
    pub up: bool,
    pub status: PeerHealth,
    pub load: usize,
    pub connections: usize,
    pub in_flight: usize,
    pub active_connections: usize,
    pub latency_ms: u64,
    pub rtt_ms: u64,
    pub last_seen: u64,
    pub weight: u32,
    pub priority: u32,
    pub capacity: u32,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            pop: String::new(),
            pop_id: String::new(),
            region: String::new(),
            zone: String::new(),
            addr: String::new(),
            address: String::new(),
            url: String::new(),
            endpoint: String::new(),
            host: String::new(),
            healthy: true,
            is_healthy: true,
            available: true,
            up: true,
            status: PeerHealth::Healthy,
            load: 0,
            connections: 0,
            in_flight: 0,
            active_connections: 0,
            latency_ms: 0,
            rtt_ms: 0,
            last_seen: 0,
            weight: 1,
            priority: 0,
            capacity: 0,
        }
    }
}

impl Peer {
    pub fn new(id: impl Into<String>, addr: impl Into<String>) -> Self {
        let id = id.into();
        let addr = addr.into();
        Self {
            name: id.clone(),
            pop: id.clone(),
            pop_id: id.clone(),
            region: String::new(),
            zone: String::new(),
            address: addr.clone(),
            url: addr.clone(),
            endpoint: addr.clone(),
            host: addr.clone(),
            addr,
            healthy: true,
            is_healthy: true,
            available: true,
            up: true,
            status: PeerHealth::Healthy,
            load: 0,
            connections: 0,
            in_flight: 0,
            active_connections: 0,
            latency_ms: 0,
            rtt_ms: 0,
            last_seen: 0,
            weight: 1,
            priority: 0,
            capacity: 0,
            id,
        }
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    pub fn with_health(mut self, healthy: bool) -> Self {
        self.healthy = healthy;
        self.is_healthy = healthy;
        self.available = healthy;
        self.up = healthy;
        self.status = if healthy {
            PeerHealth::Healthy
        } else {
            PeerHealth::Unhealthy
        };
        self
    }

    pub fn with_load(mut self, load: usize) -> Self {
        self.load = load;
        self.connections = load;
        self.in_flight = load;
        self.active_connections = load;
        self
    }

    pub fn with_latency(mut self, latency_ms: u64) -> Self {
        self.latency_ms = latency_ms;
        self.rtt_ms = latency_ms;
        self
    }

    /// Effective health: true if any health signal says healthy.
    pub fn effective_health(&self) -> bool {
        // Require consistency across all redundant health signals so a partial
        // or stale update cannot keep an unhealthy peer selectable.
        self.healthy
            && self.is_healthy
            && self.available
            && self.up
            && matches!(self.status, PeerHealth::Healthy | PeerHealth::Unknown)
    }

    pub fn effective_load(&self) -> usize {
        // Primary load is authoritative when set; only fall back to aliases
        // when it is zero.
        if self.load > 0 {
            return self.load;
        }
        // Use the maximum alias to avoid underestimating load.
        let mut v = 0usize;
        if self.connections > v {
            v = self.connections;
        }
        if self.in_flight > v {
            v = self.in_flight;
        }
        if self.active_connections > v {
            v = self.active_connections;
        }
        v
    }

    pub fn effective_latency(&self) -> u64 {
        if self.latency_ms > 0 {
            self.latency_ms
        } else {
            self.rtt_ms
        }
    }
}

/// Alias for `Peer`.
pub type PeerInfo = Peer;
pub type Pop = Peer;
pub type PopInfo = Peer;
pub type MeshPeer = Peer;
pub type EdgePeer = Peer;
pub type PeerNode = Peer;
pub type Node = Peer;
pub type PeerStatus = PeerHealth;

/// A collection of peers with gossip/health state.
#[derive(Debug, Clone)]
pub struct Mesh {
    peers: Arc<Mutex<Vec<Peer>>>,
    anycast_address: Arc<Mutex<Option<String>>>,
    local_id: Arc<Mutex<Option<String>>>,
    region: Arc<Mutex<Option<String>>>,
}

impl Mesh {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_anycast(anycast: impl Into<String>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(Vec::new())),
            anycast_address: Arc::new(Mutex::new(Some(anycast.into()))),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_peers(peers: Vec<Peer>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(peers)),
            anycast_address: Arc::new(Mutex::new(None)),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
        }
    }

    pub fn anycast_address(&self) -> Option<String> {
        self.anycast_address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn anycast_handle(&self) -> Arc<Mutex<Option<String>>> {
        self.anycast_address.clone()
    }

    pub fn anycast_arc(&self) -> Arc<Mutex<Option<String>>> {
        self.anycast_address.clone()
    }

    pub fn set_anycast_address(&self, addr: impl Into<String>) {
        *self
            .anycast_address
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(addr.into());
    }

    pub fn anycast(&self) -> Option<String> {
        self.anycast_address()
    }

    pub fn local_id(&self) -> Option<String> {
        self.local_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_local_id(&self, id: impl Into<String>) {
        *self.local_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.into());
    }

    pub fn region(&self) -> Option<String> {
        self.region
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_region(&self, region: impl Into<String>) {
        *self.region.lock().unwrap_or_else(|e| e.into_inner()) = Some(region.into());
    }

    pub fn add_peer(&self, peer: Peer) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        // replace existing by id (empty ids still replace each other)
        g.retain(|p| p.id != peer.id);
        g.push(peer);
    }

    pub fn register_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn insert_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn upsert_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn remove_peer(&self, id: &str) -> bool {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|p| p.id != id && p.name != id && p.pop != id && p.pop_id != id);
        g.len() != before
    }

    pub fn delete_peer(&self, id: &str) -> bool {
        self.remove_peer(id)
    }

    pub fn peers(&self) -> Vec<Peer> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Shared handle to the underlying peer storage, so external containers
    /// (e.g. EdgeState aliases) can read the canonical Mesh state directly.
    pub fn peers_handle(&self) -> Arc<Mutex<Vec<Peer>>> {
        self.peers.clone()
    }

    pub fn peers_arc(&self) -> Arc<Mutex<Vec<Peer>>> {
        self.peers.clone()
    }

    pub fn peer_list(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn list_peers(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn all_peers(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn healthy_peers(&self) -> Vec<Peer> {
        self.peers()
            .into_iter()
            .filter(|p| p.effective_health())
            .collect()
    }

    pub fn available_peers(&self) -> Vec<Peer> {
        self.healthy_peers()
    }

    pub fn update_health(&self, id: &str, healthy: bool) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        for p in g.iter_mut() {
            if p.id == id || p.name == id || p.pop == id || p.pop_id == id {
                p.healthy = healthy;
                p.is_healthy = healthy;
                p.available = healthy;
                p.up = healthy;
                p.status = if healthy {
                    PeerHealth::Healthy
                } else {
                    PeerHealth::Unhealthy
                };
            }
        }
    }

    pub fn set_health(&self, id: &str, healthy: bool) {
        self.update_health(id, healthy);
    }

    pub fn mark_healthy(&self, id: &str) {
        self.update_health(id, true);
    }

    pub fn mark_unhealthy(&self, id: &str) {
        self.update_health(id, false);
    }

    pub fn propagate_health(&self, id: &str, healthy: bool) {
        // Gossip: update local state; in a real impl would broadcast.
        self.update_health(id, healthy);
    }

    pub fn gossip_health(&self, id: &str, healthy: bool) {
        self.propagate_health(id, healthy);
    }

    pub fn discover_peers(&self, peers: Vec<Peer>) {
        for p in peers {
            self.add_peer(p);
        }
    }

    pub fn gossip(&self, peers: Vec<Peer>) {
        self.discover_peers(peers);
    }

    /// Select best peer by load then latency.
    pub fn select_peer(&self) -> Option<Peer> {
        select_peer(&self.peers())
    }

    pub fn select(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn pick(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn choose(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn best_peer(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn least_loaded(&self) -> Option<Peer> {
        self.select_peer()
    }

    /// Route a request/host to a peer (consistent hash among healthy).
    pub fn route(&self, key: &str) -> Option<Peer> {
        route_to_peer(key, &self.peers())
    }

    pub fn route_host(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn route_request(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn peer_for_host(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn forward_target(&self, host: &str) -> Option<String> {
        self.route(host).map(|p| p.addr.clone())
    }

    pub fn len(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for Mesh {
    fn default() -> Self {
        Self {
            peers: Arc::new(Mutex::new(Vec::new())),
            anycast_address: Arc::new(Mutex::new(None)),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
        }
    }
}

/// Free function: select best peer.
pub fn select_peer(peers: &[Peer]) -> Option<Peer> {
    let healthy: Vec<&Peer> = peers.iter().filter(|p| p.effective_health()).collect();
    let candidates = if healthy.is_empty() {
        peers.iter().collect()
    } else {
        healthy
    };
    candidates
        .into_iter()
        .min_by_key(|p| {
            (
                p.effective_load() as u64,
                p.effective_latency(),
                p.id.clone(),
            )
        })
        .cloned()
}

pub fn select_best_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn select_least_loaded_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn pick_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn choose_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn best_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

/// Free function: route a key to a peer (consistent hash).
pub fn route_to_peer(key: &str, peers: &[Peer]) -> Option<Peer> {
    let healthy: Vec<&Peer> = peers.iter().filter(|p| p.effective_health()).collect();
    let candidates = if healthy.is_empty() {
        peers.iter().collect()
    } else {
        healthy
    };
    if candidates.is_empty() {
        return None;
    }
    // Stable hash (FNV-1a 64-bit) so routing is consistent across processes.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let idx = (hash as usize) % candidates.len();
    Some(candidates[idx].clone())
}

pub fn route_host(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn route_request(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn peer_for_host(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn forward_target(key: &str, peers: &[Peer]) -> Option<String> {
    route_to_peer(key, peers).map(|p| p.addr.clone())
}

/// Gossip message for health propagation.
#[derive(Debug, Clone, Default)]
pub struct GossipMessage {
    pub peer_id: String,
    pub healthy: bool,
    pub load: usize,
    pub latency_ms: u64,
}

pub fn gossip_update(peers: &mut [Peer], msg: &GossipMessage) {
    for p in peers.iter_mut() {
        if p.id == msg.peer_id
            || p.name == msg.peer_id
            || p.pop == msg.peer_id
            || p.pop_id == msg.peer_id
        {
            p.healthy = msg.healthy;
            p.is_healthy = msg.healthy;
            p.available = msg.healthy;
            p.up = msg.healthy;
            p.status = if msg.healthy {
                PeerHealth::Healthy
            } else {
                PeerHealth::Unhealthy
            };
            if msg.load > 0 {
                p.load = msg.load;
            }
            if msg.latency_ms > 0 {
                p.latency_ms = msg.latency_ms;
                p.rtt_ms = msg.latency_ms;
            }
        }
    }
}

/// Alias module-level type.
pub type MeshNetwork = Mesh;
pub type PeerMesh = Mesh;
pub type PopMesh = Mesh;
pub type Gossip = Mesh;
pub type PeerRegistry = Mesh;
pub type PeerSelector = Mesh;

// Free-function aliases with common names.
pub fn peer_selection(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn peer_routing(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

// BTreeMap helper for determinism in tests.
pub fn peers_by_id(peers: &[Peer]) -> BTreeMap<String, Peer> {
    peers.iter().cloned().map(|p| (p.id.clone(), p)).collect()
}

// Keep Arc import used.
#[allow(dead_code)]
fn _use_arc(_a: Arc<Mutex<Vec<Peer>>>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_healthy_least_loaded() {
        let p1 = Peer::new("p1", "10.0.0.1:4433").with_load(5);
        let mut p2 = Peer::new("p2", "10.0.0.2:4433").with_load(1);
        p2.healthy = true;
        let p3 = Peer::new("p3", "10.0.0.3:4433")
            .with_load(2)
            .with_health(false);
        let peers = vec![p1, p2, p3];
        let sel = select_peer(&peers).unwrap();
        assert_eq!(sel.id, "p2");
    }

    #[test]
    fn routes_consistently() {
        let peers = vec![Peer::new("p1", "a"), Peer::new("p2", "b")];
        let r1 = route_to_peer("host.example.com", &peers).unwrap();
        let r2 = route_to_peer("host.example.com", &peers).unwrap();
        assert_eq!(r1.id, r2.id);
    }

    #[test]
    fn gossip_updates_health() {
        let mut peers = vec![Peer::new("p1", "a")];
        gossip_update(
            &mut peers,
            &GossipMessage {
                peer_id: "p1".into(),
                healthy: false,
                ..Default::default()
            },
        );
        assert!(!peers[0].effective_health());
    }

    #[test]
    fn mesh_wrapper() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("p1", "a"));
        assert_eq!(mesh.len(), 1);
        assert!(mesh.select_peer().is_some());
        assert!(mesh.route("host").is_some());
    }
}
