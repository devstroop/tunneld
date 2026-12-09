use std::io;
use thiserror::Error;
use tunneld_proto::ProtoError;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] crate::transport::TransportError),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("backpressure: {0}")]
    Backpressure(String),
    #[error("drain: {0}")]
    Drain(String),
    #[error("circuit breaker open")]
    CircuitOpen,
    #[error("closed")]
    Closed,
    #[error("{0}")]
    Other(String),
}

pub type Error = CoreError;
pub type CoreResult<T> = std::result::Result<T, CoreError>;

impl CoreError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn tls(msg: impl Into<String>) -> Self {
        Self::Tls(msg.into())
    }
    pub fn auth(msg: impl Into<String>) -> Self {
        Self::Auth(msg.into())
    }
    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::Timeout(msg.into())
    }
    pub fn backpressure(msg: impl Into<String>) -> Self {
        Self::Backpressure(msg.into())
    }
    pub fn drain(msg: impl Into<String>) -> Self {
        Self::Drain(msg.into())
    }
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }
}

pub trait Context<T> {
    fn context<C: Into<String>>(self, ctx: C) -> CoreResult<T>;
    fn with_context<C, F>(self, f: F) -> CoreResult<T>
    where
        C: Into<String>,
        F: FnOnce() -> C;
}

impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context<C: Into<String>>(self, ctx: C) -> CoreResult<T> {
        self.map_err(|e| CoreError::Other(format!("{}: {}", ctx.into(), e)))
    }
    fn with_context<C, F>(self, f: F) -> CoreResult<T>
    where
        C: Into<String>,
        F: FnOnce() -> C,
    {
        self.map_err(|e| CoreError::Other(format!("{}: {}", f().into(), e)))
    }
}

pub type TunneldCoreError = CoreError;
pub type TunneledCoreError = CoreError;
pub type CoreErr = CoreError;
pub type TunError = CoreError;
