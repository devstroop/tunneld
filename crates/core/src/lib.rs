//! Shared primitives for tunneld: transport trait, TLS, config, shutdown, metrics.

pub mod audit;
pub mod auth;
pub mod config;
pub mod control_sync;
pub use arc_swap::ArcSwap;
pub use control_sync::*;
pub mod dns;
pub mod jwt;
pub use dns::*;
pub mod edgediscovery;
pub use edgediscovery as dns_srv;
pub use edgediscovery as dns_srv_discovery;
pub use edgediscovery as srv;
pub use edgediscovery as srv_discovery;
pub use edgediscovery as edge_discovery;
pub use edgediscovery as pop_discovery;
pub use edgediscovery as dns_discovery;
pub use edgediscovery as discovery;
pub use edgediscovery::*;
pub mod quick_tunnel;
pub mod validation;
pub use tunneld_proto::packet;
#[cfg(feature = "acme")]
pub mod acme;
pub mod anycast;
pub mod backpressure;
pub mod circuit_breaker;
pub mod cross_pop;
pub mod diagnostic;
pub mod drain;
pub mod error;
pub mod gossip;
pub mod l3;
pub mod mesh;
pub mod metrics;
pub mod multi_pop;
pub mod multi_pop_mesh;
pub mod peer;
pub mod peer_selection;
pub mod peers;
pub mod pop;
pub mod reconnect;
pub mod route;
pub mod shutdown;
pub mod tls;
#[cfg(feature = "acme")]
pub use acme::*;
pub mod tracing_init;
pub mod transport;
pub mod tun;

pub use tokio_util::sync::CancellationToken;
pub use transport::TunnelTransport;

pub use transport::http2::Http2Transport;
pub use transport::quic::QuinnTransport;
pub use transport::racing::*;
pub use transport::yamux::YamuxTransport;

pub use error::Context as ErrorContext;
pub use error::{Context, CoreError, Error};

// Re-export modules' primary types at crate root for convenience.
pub use audit::*;
pub use backpressure::*;
pub use circuit_breaker::*;
pub use diagnostic::*;
pub use drain::*;
pub use jwt::*;
pub use mesh::*;
pub use reconnect::*;

/// Strip a port (if any) from a host string, preserving bracketed IPv6 literals.
pub fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let after = &rest[idx + 1..];
            // Only accept an optional numeric port after the closing bracket.
            if after.is_empty() {
                return &host[..idx + 2];
            }
            if let Some(port) = after.strip_prefix(':') {
                if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                    return &host[..idx + 2];
                }
            }
            // Malformed trailing data: return unchanged.
            return host;
        }
        // Malformed bracketed literal: return unchanged.
        return host;
    }
    if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        // Unbracketed IPv6 literals are returned unchanged; callers must
        // bracket IPv6 hosts (RFC 3986) for port stripping to apply.
        host
    }
}
pub use error as errors;

#[cfg(test)]
mod tests {
    use super::strip_port;

    #[test]
    fn strip_port_ipv6() {
        assert_eq!(strip_port("[::1]"), "[::1]");
        assert_eq!(strip_port("[::1]:443"), "[::1]");
        assert_eq!(strip_port("example.com:8080"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
    }
    #[test]
    fn strip_port_malformed() {
        assert_eq!(strip_port("[::1"), "[::1");
        assert_eq!(strip_port("::1"), "::1");
    }
}

pub mod target_acl;
pub use target_acl::*;
