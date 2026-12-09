use thiserror::Error;
use tunneld_core::CoreError;
use tunneld_proto::ProtoError;

#[derive(Debug, Error)]
pub enum OriginError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("connection error: {0}")]
    Connection(String),
    #[error("registration error: {0}")]
    Registration(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("drain: {0}")]
    Drain(String),
    #[error("circuit breaker open")]
    CircuitOpen,
    #[error("{0}")]
    Other(String),
}

pub type Error = OriginError;
pub type OriginResult<T> = Result<T, OriginError>;

impl OriginError {
    pub fn transport(msg: impl Into<String>) -> Self {
        Self::Transport(msg.into())
    }
    pub fn connection(msg: impl Into<String>) -> Self {
        Self::Connection(msg.into())
    }
    pub fn registration(msg: impl Into<String>) -> Self {
        Self::Registration(msg.into())
    }
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::Timeout(msg.into())
    }
    pub fn drain(msg: impl Into<String>) -> Self {
        Self::Drain(msg.into())
    }
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }
}

pub type TunneldOriginError = OriginError;

pub trait Context<T> {
    fn context<C: Into<String>>(self, ctx: C) -> Result<T, OriginError>;
    fn with_context<C, F>(self, f: F) -> Result<T, OriginError>
    where
        C: Into<String>,
        F: FnOnce() -> C;
}
impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context<C: Into<String>>(self, ctx: C) -> Result<T, OriginError> {
        self.map_err(|e| OriginError::other(format!("{}: {}", ctx.into(), e)))
    }
    fn with_context<C, F>(self, f: F) -> Result<T, OriginError>
    where
        C: Into<String>,
        F: FnOnce() -> C,
    {
        self.map_err(|e| OriginError::other(format!("{}: {}", f().into(), e)))
    }
}
