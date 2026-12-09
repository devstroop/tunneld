pub fn crate_name() -> &'static str { "relay" }

pub mod admin;
pub use admin as management;
pub use admin as admin_api;
pub use admin::*;
