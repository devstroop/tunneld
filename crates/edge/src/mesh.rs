//! Multi-PoP mesh helpers for the edge.

pub use tunneld_core::mesh::*;

use std::sync::Arc;

/// Edge-level mesh state wrapper.
#[derive(Debug, Clone, Default)]
pub struct EdgeMesh {
    pub mesh: Arc<Mesh>,
}

impl EdgeMesh {
    pub fn new() -> Self {
        Self {
            mesh: Arc::new(Mesh::new()),
        }
    }

    pub fn with_peers(peers: Vec<Peer>) -> Self {
        Self {
            mesh: Arc::new(Mesh::with_peers(peers)),
        }
    }

    pub fn with_anycast(anycast: impl Into<String>) -> Self {
        Self {
            mesh: Arc::new(Mesh::with_anycast(anycast)),
        }
    }

    pub fn select_peer(&self) -> Option<Peer> {
        self.mesh.select_peer()
    }

    pub fn route(&self, key: &str) -> Option<Peer> {
        self.mesh.route(key)
    }
}

pub type MeshState = EdgeMesh;
pub type PopMeshState = EdgeMesh;
