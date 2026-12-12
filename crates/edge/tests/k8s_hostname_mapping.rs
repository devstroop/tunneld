#![cfg(feature = "compat")]
use k8s_openapi::api::networking::v1::{Ingress, IngressRule, IngressSpec};
use std::collections::BTreeMap;
use std::collections::HashSet;
use tunneld_control::k8s::{apply_ingresses, DEFAULT_TUNNEL_ID_ANNOTATION};
use tunneld_control::ControlState as EdgeState;

fn mk_ingress(hosts: &[&str], tid: Option<&str>) -> Ingress {
    let mut ann = BTreeMap::new();
    if let Some(t) = tid {
        ann.insert(DEFAULT_TUNNEL_ID_ANNOTATION.to_string(), t.to_string());
    }
    let rules = hosts
        .iter()
        .map(|h| IngressRule {
            host: Some(h.to_string()),
            http: None,
        })
        .collect();
    Ingress {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            annotations: Some(ann),
            ..Default::default()
        },
        spec: Some(IngressSpec {
            rules: Some(rules),
            ..Default::default()
        }),
        status: None,
    }
}

#[test]
fn reconciliation_applies_and_removes_managed_stale() {
    let state = EdgeState::new();
    // pre-existing unmanaged mapping should be preserved
    state
        .hostname_to_tunnel
        .insert("unmanaged.example.com".into(), [7u8; 16]);

    let mut managed = HashSet::new();
    managed.insert("old.example.com".to_string());
    state
        .hostname_to_tunnel
        .insert("old.example.com".into(), [9u8; 16]);

    let ing = mk_ingress(
        &["new.example.com"],
        Some("0123456789abcdef0123456789abcdef"),
    );
    let n = apply_ingresses(&state, &[ing], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
    assert_eq!(n, 1);
    assert!(state.hostname_to_tunnel.get("new.example.com").is_some());
    assert!(state.hostname_to_tunnel.get("old.example.com").is_none());
    // unmanaged preserved
    assert!(state
        .hostname_to_tunnel
        .get("unmanaged.example.com")
        .is_some());
    assert!(managed.contains("new.example.com"));
    assert!(!managed.contains("old.example.com"));
}

#[test]
fn reconciliation_updates_host_to_new_tunnel() {
    let state = EdgeState::new();
    let mut managed = HashSet::new();
    let ing1 = mk_ingress(&["a.example.com"], Some("0123456789abcdef0123456789abcdef"));
    apply_ingresses(&state, &[ing1], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
    let first = *state.hostname_to_tunnel.get("a.example.com").unwrap();

    let ing2 = mk_ingress(&["a.example.com"], Some("ffffffffffffffffffffffffffffffff"));
    apply_ingresses(&state, &[ing2], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
    let second = *state.hostname_to_tunnel.get("a.example.com").unwrap();
    assert_ne!(first, second);
}

#[test]
fn reconciliation_no_ingresses_clears_managed() {
    let state = EdgeState::new();
    let mut managed = HashSet::new();
    let ing = mk_ingress(&["a.example.com"], Some("0123456789abcdef0123456789abcdef"));
    apply_ingresses(&state, &[ing], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
    assert!(state.hostname_to_tunnel.get("a.example.com").is_some());

    apply_ingresses(&state, &[], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
    assert!(state.hostname_to_tunnel.get("a.example.com").is_none());
}
