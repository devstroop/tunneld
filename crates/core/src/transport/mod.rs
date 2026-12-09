use async_trait::async_trait;
use bytes::Bytes;
use std::io;
use tunneld_proto::ProtoError;

/// Unified abstraction over a bidirectional tunnel transport (QUIC or TLS+yamux).
///
/// All higher-level code (HTTP, WS, TCP, control plane) is written against this
/// trait so transport selection is transparent.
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

    /// Receive the next datagram.
    async fn recv_datagram(&self) -> Result<Bytes, TransportError>;

    /// Close the transport.
    async fn close(&self, reason: &str);
}

/// Marker trait for a boxed async read+write half.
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

pub mod quic;

pub mod yamux;
