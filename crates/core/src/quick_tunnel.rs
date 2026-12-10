//! Ephemeral "quick tunnel" helpers.

/// Generate an ephemeral tunnel id (16 random bytes).
pub fn ephemeral_tunnel_id() -> [u8; 16] {
    crate::dns::ephemeral_tunnel_id()
}

/// Hex-encode a tunnel id.
pub fn tunnel_id_hex(id: &[u8; 16]) -> String {
    crate::dns::tunnel_id_hex(id)
}

/// Build a quick-tunnel public URL from an edge base URL and tunnel id.
pub fn quick_tunnel_url(edge_base: &str, id: &[u8; 16]) -> String {
    let host = edge_base.trim_end_matches('/');
    format!("{}/{}", host, tunnel_id_hex(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_differ() {
        assert_ne!(ephemeral_tunnel_id(), ephemeral_tunnel_id());
    }
}
