use std::sync::Arc;
use dashmap::DashMap;
use tunneld_core::{TunnelTransport, QuinnTransport};
use quinn::Connection;

#[derive(Clone)]
pub struct RelayState {
    pub connections: Arc<DashMap<[u8; 16], Arc<dyn TunnelTransport + Send + Sync>>>,
    pub hostname_to_tunnel: Arc<DashMap<String, [u8; 16]>>,
    /// Expected tunnel secret hash (SHA-256). `None` disables validation (dev mode).
    pub tunnel_secret_hash: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
}

impl RelayState {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(DashMap::new()),
            hostname_to_tunnel: Arc::new(DashMap::new()),
            tunnel_secret_hash: Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

pub fn transport_from_conn(conn: Connection) -> Arc<dyn TunnelTransport + Send + Sync> {
    Arc::new(tunneld_core::QuinnTransport { conn })
}
