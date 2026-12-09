pub mod registry;
pub mod server;
pub mod router;
pub mod eyeball;
pub mod tcp_relay;

pub use registry::*;
pub use server::*;
pub use tcp_relay::spawn_relay;
pub use tcp_relay::RelayHandle;

pub fn crate_name() -> &'static str { "relay" }

pub type Registry = crate::registry::RelayRegistry;
pub type ConnectionRegistry = crate::registry::RelayRegistry;
pub type ActiveConnection = crate::registry::ActiveConn;
pub type Connection = crate::registry::ActiveConn;
