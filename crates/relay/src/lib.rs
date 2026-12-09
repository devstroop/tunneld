pub mod registry;
pub mod router;
pub mod eyeball;
pub mod server;

pub use registry::RelayState;
pub use server::{run_relay, RelayConfig};

pub fn crate_name() -> &'static str { "relay" }
