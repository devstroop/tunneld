use tunneld_proto::{
    decode, encode, ConnectionOptions, ProtoErrorPayload, RegisterConnection,
    RegisterConnectionResponse, TunnelAuth, PROTOCOL_VERSION,
};

fn sample_options() -> ConnectionOptions {
    ConnectionOptions {
        client_version: "0.1.0".into(),
        os_arch: "x86_64".into(),
        replace_existing: false,
        compression_quality: 0,
        num_previous_attempts: 0,
    }
}

fn sample_auth() -> TunnelAuth {
    TunnelAuth {
        account_tag: "acct".into(),
        tunnel_secret: vec![1, 2, 3],
    }
}

#[test]
fn register_connection_v2_roundtrip() {
    let reg = RegisterConnection {
        auth: sample_auth(),
        tunnel_id: [7u8; 16],
        conn_index: 3,
        config_hash: 42,
        options: sample_options(),
        capabilities: 0b1010,
        min_protocol_version: 2,
    };
    let bytes = encode(&reg).unwrap();
    let dec: RegisterConnection = decode(&bytes).unwrap();
    assert_eq!(dec.capabilities, 0b1010);
    assert_eq!(dec.min_protocol_version, 2);
    assert_eq!(dec.conn_index, 3);
}

#[test]
fn register_connection_v1_fallback() {
    // Simulate a v1 peer by encoding only the original fields.
    #[derive(serde::Serialize)]
    struct V1 {
        auth: TunnelAuth,
        tunnel_id: [u8; 16],
        conn_index: u8,
        config_hash: u64,
        options: ConnectionOptions,
    }
    let v1 = V1 {
        auth: sample_auth(),
        tunnel_id: [9u8; 16],
        conn_index: 1,
        config_hash: 7,
        options: sample_options(),
    };
    let bytes = encode(&v1).unwrap();
    let dec: RegisterConnection = decode(&bytes).unwrap();
    assert_eq!(dec.capabilities, 0);
    assert_eq!(dec.min_protocol_version, 1);
    assert_eq!(dec.tunnel_id, [9u8; 16]);
}

#[test]
fn register_connection_response_v2_roundtrip() {
    let resp = RegisterConnectionResponse {
        conn_uuid: [1u8; 16],
        location: "local".into(),
        remotely_managed: true,
        sync_config: true,
        capabilities: 0b1100,
        min_protocol_version: 2,
    };
    let bytes = encode(&resp).unwrap();
    let dec: RegisterConnectionResponse = decode(&bytes).unwrap();
    assert_eq!(dec.capabilities, 0b1100);
    assert_eq!(dec.min_protocol_version, 2);
}

#[test]
fn register_connection_response_v1_fallback() {
    #[derive(serde::Serialize)]
    struct V1 {
        conn_uuid: [u8; 16],
        location: String,
        remotely_managed: bool,
        sync_config: bool,
    }
    let v1 = V1 {
        conn_uuid: [2u8; 16],
        location: "edge".into(),
        remotely_managed: false,
        sync_config: false,
    };
    let bytes = encode(&v1).unwrap();
    let dec: RegisterConnectionResponse = decode(&bytes).unwrap();
    assert_eq!(dec.capabilities, 0);
    assert_eq!(dec.min_protocol_version, 1);
    assert_eq!(dec.location, "edge");
}

#[test]
fn proto_error_payload_roundtrip() {
    let p = ProtoErrorPayload {
        code: 401,
        message: "invalid origin credentials".into(),
        retryable: false,
    };
    let bytes = encode(&p).unwrap();
    let dec: ProtoErrorPayload = decode(&bytes).unwrap();
    assert_eq!(dec, p);
}

#[test]
fn capability_negotiation_intersect() {
    assert_eq!(
        tunneld_proto::negotiate_capabilities(0b1111, 0b1010),
        0b1010
    );
}

#[test]
fn protocol_version_is_v2() {
    assert_eq!(PROTOCOL_VERSION, 2);
}
