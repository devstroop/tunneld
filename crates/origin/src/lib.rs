pub mod connection;
pub mod supervisor;
pub use supervisor::*;
pub use connection::OriginConnection;

pub fn crate_name() -> &'static str { "origin" }

pub type Supervisor = crate::supervisor::OriginSupervisor;
pub use crate::supervisor::spawn_connections;
