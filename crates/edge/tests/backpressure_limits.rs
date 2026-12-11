use tunneld_core::backpressure::BackpressureGuard;
use tunneld_core::config::EdgeConfig;
use tunneld_edge::tcp_edge::EdgeState;

#[test]
fn edge_stream_limiter_enforces_configured_limit() {
    let cfg = EdgeConfig {
        max_streams_per_connection: Some(1),
        ..Default::default()
    };
    let state = EdgeState::from_config(&cfg);
    assert_eq!(state.stream_limiter.max(), 1);

    let _g1 = BackpressureGuard::new(state.stream_limiter.clone());
    assert!(_g1.acquired());

    let g2 = BackpressureGuard::new(state.stream_limiter.clone());
    assert!(!g2.acquired());
}

#[test]
fn edge_stream_limiter_defaults_to_4096() {
    let state = EdgeState::new();
    assert_eq!(state.stream_limiter.max(), 4096);
    assert!(state.stream_limiter.try_acquire());
}
