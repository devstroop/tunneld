//! Shared primitives for tunneld: transport trait, TLS, config, shutdown, metrics.

pub mod auth;
pub mod config;
pub mod shutdown;
pub mod tls;
pub mod transport;
pub mod tracing_init;

pub use transport::TunnelTransport;
pub use tokio_util::sync::CancellationToken;

pub use transport::quic::QuinnTransport;
