use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use tunneld_proto::ProtoError;

/// Unified abstraction over a bidirectional tunnel transport (QUIC or TLS+yamux).
#[async_trait]
pub trait TunnelTransport: Send + Sync {
    /// Open a new bidirectional stream to the remote peer.
    async fn open_bi(&self)
        -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError>;

    /// Accept the next inbound bidirectional stream.
    async fn accept_bi(
        &self,
    ) -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError>;

    /// Send a single unreliable datagram (QUIC datagram / WS binary frame).
    async fn send_datagram(&self, data: Bytes) -> Result<(), TransportError>;
    async fn recv_datagram(&self) -> Result<Bytes, TransportError>;
    async fn close(&self, reason: &str);
}

pub trait AsyncReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite {}

impl<T> AsyncReadWrite for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite {}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("closed")]
    Closed,
    #[error("other: {0}")]
    Other(String),
}

pub mod http2;
pub mod quic;
pub mod racing;
pub use racing::*;
pub mod yamux;
