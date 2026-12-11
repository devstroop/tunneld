use tunneld_proto::{decode, encode, Envelope, MessageKind};

#[test]
fn traceparent_propagates_through_envelope() {
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string();
    let mut env = Envelope::new(MessageKind::Heartbeat, vec![]);
    env.set_traceparent(Some(tp.clone()));
    let bytes = encode(&env).unwrap();
    let dec: Envelope = decode(&bytes).unwrap();
    assert_eq!(dec.traceparent.as_deref(), Some(tp.as_str()));
}

#[test]
fn envelope_traceparent_defaults_to_none() {
    let env = Envelope::new(MessageKind::Heartbeat, vec![]);
    assert!(env.traceparent.is_none());
    let bytes = encode(&env).unwrap();
    let dec: Envelope = decode(&bytes).unwrap();
    assert!(dec.traceparent.is_none());
}

#[test]
fn envelope_with_traceparent_builder() {
    let tp = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".to_string();
    let env = Envelope::new(MessageKind::TcpOpen, vec![1, 2, 3]).with_traceparent(Some(tp.clone()));
    assert_eq!(env.traceparent.as_deref(), Some(tp.as_str()));
}
