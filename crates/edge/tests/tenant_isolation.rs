#![cfg(feature = "compat")]
use tunneld_edge::registry::EdgeState;

#[test]
fn tenant_hostname_isolation() {
    let state = EdgeState::new();
    // tenant A claims example.com
    assert!(state.claim_hostname("tenant-a", "example.com", [1u8; 16]));
    // tenant B cannot claim the same hostname
    assert!(!state.claim_hostname("tenant-b", "example.com", [2u8; 16]));
    // owner remains tenant A
    assert_eq!(
        state.hostname_owner("example.com").as_deref(),
        Some("tenant-a")
    );
    assert!(state.is_hostname_owned_by("tenant-a", "example.com"));
    assert!(!state.is_hostname_owned_by("tenant-b", "example.com"));
    // tunnel lookup scoped by tenant
    assert_eq!(
        state.tunnel_for_tenant_hostname("tenant-a", "example.com"),
        Some([1u8; 16])
    );
    assert_eq!(
        state.tunnel_for_tenant_hostname("tenant-b", "example.com"),
        None
    );
}

#[test]
fn tenant_connection_limits() {
    let mut state = EdgeState::new();
    state.max_connections_per_tenant = Some(1);
    assert!(state.can_register_connection("tenant-a"));
    state.register_connection_tenant([1u8; 16], "tenant-a");
    assert!(!state.can_register_connection("tenant-a"));
    // different tenant unaffected
    assert!(state.can_register_connection("tenant-b"));
    assert_eq!(state.connection_count_for_tenant("tenant-a"), 1);
    assert_eq!(state.connections_for_tenant("tenant-a"), vec![[1u8; 16]]);
    state.unregister_connection_tenant([1u8; 16]);
    assert_eq!(state.connection_count_for_tenant("tenant-a"), 0);
}

#[test]
fn admin_tenant_aggregation() {
    use tunneld_control::admin::ConnectionInfo;
    use tunneld_control::admin::Registry;
    let reg = Registry::new();
    reg.register(
        [1u8; 16],
        ConnectionInfo {
            conn_uuid: "c1".into(),
            tunnel_id: "t1".into(),
            account_tag: "tenant-a".into(),
            tenant_id: "tenant-a".into(),
            tenant: "tenant-a".into(),
            account_id: "tenant-a".into(),
            account: "tenant-a".into(),
            remote: "127.0.0.1".into(),
        },
    );
    reg.register(
        [2u8; 16],
        ConnectionInfo {
            conn_uuid: "c2".into(),
            tunnel_id: "t2".into(),
            account_tag: "tenant-b".into(),
            tenant_id: "tenant-b".into(),
            tenant: "tenant-b".into(),
            account_id: "tenant-b".into(),
            account: "tenant-b".into(),
            remote: "127.0.0.1".into(),
        },
    );
    let tenants = reg.list_tenants();
    assert_eq!(tenants.len(), 2);
    assert_eq!(reg.tenant_connection_count("tenant-a"), 1);
    assert_eq!(reg.tenant_connection_count("tenant-b"), 1);
    let usage = reg.usage();
    assert_eq!(usage.len(), 2);
}
