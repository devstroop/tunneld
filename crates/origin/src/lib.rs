pub mod ingress;
pub mod proxy;

pub use ingress::{IngressRule, IngressTable, SharedIngress};
pub use proxy::{handle_data_stream, run_origin};

pub fn crate_name() -> &'static str { "origin" }
