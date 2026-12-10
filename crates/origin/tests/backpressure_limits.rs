use std::sync::Arc;
use tunneld_core::backpressure::{BackpressureGuard, StreamLimiter};
use tunneld_origin::ingress::IngressTable;

#[test]
fn origin_stream_limiter_enforces_configured_limit() {
    let table = IngressTable {
        stream_limiter: Arc::new(StreamLimiter::new(1)),
        ..Default::default()
    };
    let _g1 = BackpressureGuard::new(table.stream_limiter.clone());
    assert!(_g1.acquired());

    let g2 = BackpressureGuard::new(table.stream_limiter.clone());
    assert!(!g2.acquired());
}

#[test]
fn origin_ingress_table_defaults_to_4096() {
    let table = IngressTable::default();
    assert_eq!(table.stream_limiter.max(), 4096);
}
