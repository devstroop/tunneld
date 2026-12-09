pub mod registry;
pub mod server;
pub use registry::*;
pub use server::*;

pub fn crate_name() -> &'static str { "relay" }

pub type Registry = crate::registry::RelayRegistry;
pub type ConnectionRegistry = crate::registry::RelayRegistry;
pub type ActiveConnection = crate::registry::ActiveConn;
pub type Connection = crate::registry::ActiveConn;
