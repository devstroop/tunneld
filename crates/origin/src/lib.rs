pub fn crate_name() -> &'static str { "origin" }

pub mod management;
pub use management as mgmt;
pub use management as management_server;
pub use management::*;
