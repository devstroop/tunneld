//! Kubernetes ingress controller crate for tunneld.
//!
//! Re-exports [`tunneld_control::k8s`] so callers can depend on either this crate
//! or the `k8s` module of `tunneld-control`.

pub use tunneld_control::k8s;
pub use tunneld_control::k8s::*;

pub fn crate_name() -> &'static str {
    "k8s"
}
