pub mod connection;
pub mod supervisor;
pub mod ingress;
pub mod proxy;
pub mod origin_agent;

pub use supervisor::*;
pub use connection::OriginConnection;
pub use ingress::{IngressRule, IngressTable, SharedIngress};
pub use proxy::{handle_data_stream, run_origin};
pub use origin_agent::OriginAgent;

pub fn crate_name() -> &'static str { "origin" }

pub type Supervisor = crate::supervisor::OriginSupervisor;
pub use crate::supervisor::spawn_connections;
