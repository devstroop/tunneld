pub use super::ProtoError;
pub use super::ProtoError as Error;
pub use super::ProtoResult as Result;

pub trait Context<T> {
    fn context<C: Into<String>>(self, ctx: C) -> std::result::Result<T, ProtoError>;
    fn with_context<C, F>(self, f: F) -> std::result::Result<T, ProtoError>
    where
        C: Into<String>,
        F: FnOnce() -> C;
}
impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context<C: Into<String>>(self, ctx: C) -> std::result::Result<T, ProtoError> {
        self.map_err(|e| ProtoError::Serde(format!("{}: {}", ctx.into(), e)))
    }
    fn with_context<C, F>(self, f: F) -> std::result::Result<T, ProtoError>
    where
        C: Into<String>,
        F: FnOnce() -> C,
    {
        self.map_err(|e| ProtoError::Serde(format!("{}: {}", f().into(), e)))
    }
}
