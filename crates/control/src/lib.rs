pub mod admin;
pub mod k8s;
pub mod policy;

use dashmap::DashMap;
use std::sync::Arc;

pub type EdgeConnectionMap =
    Arc<DashMap<[u8; 16], Arc<dyn tunneld_core::TunnelTransport + Send + Sync>>>;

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

pub type TenantHostMap = Arc<DashMap<String, [u8; 16]>>;

#[derive(Clone)]
pub struct ControlState {
    pub connections: Arc<DashMap<[u8; 16], Arc<dyn tunneld_core::TunnelTransport + Send + Sync>>>,
    pub hostname_to_tunnel: Arc<DashMap<String, [u8; 16]>>,
    pub hostname_tenants: Arc<DashMap<String, String>>,
    pub tenant_hostname_to_tunnel: Arc<DashMap<String, TenantHostMap>>,
    pub connection_tenants: Arc<DashMap<[u8; 16], String>>,
}

impl ControlState {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(DashMap::new()),
            hostname_to_tunnel: Arc::new(DashMap::new()),
            hostname_tenants: Arc::new(DashMap::new()),
            tenant_hostname_to_tunnel: Arc::new(DashMap::new()),
            connection_tenants: Arc::new(DashMap::new()),
        }
    }
}

impl Default for ControlState {
    fn default() -> Self {
        Self::new()
    }
}

// Backwards-compatible alias expected by callers moving from edge.
pub type EdgeState = ControlState;

pub use k8s::*;

pub fn crate_name() -> &'static str {
    "control"
}
