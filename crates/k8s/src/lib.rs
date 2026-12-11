//! Kubernetes ingress controller crate for tunneld.
//!
//! Re-exports [`tunneld_edge::k8s`] so callers can depend on either this crate
//! or the `k8s` module of `tunneld-edge`.

pub use tunneld_edge::k8s;
pub use tunneld_edge::k8s::*;

pub fn crate_name() -> &'static str {
    "k8s"
}
