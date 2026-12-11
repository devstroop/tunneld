//! Wire protocol types and framing for tunneld.
//!
//! All messages are serialized with `postcard` and framed with a
//! length-delimited codec (see [`framing`]).

pub mod error;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol version. Bumped on incompatible wire changes.
pub const PROTOCOL_VERSION: u16 = 2;

/// Hard cap on a single frame's payload size (OOM-DoS guard).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// Negotiate capabilities by intersecting peer sets.
pub fn negotiate_capabilities(a: u64, b: u64) -> u64 {
    a & b
}

/// Capability bitmask advertised by the edge.
pub const EDGE_CAPABILITIES: u64 = 0b11111;

/// Capability bit: zero-copy raw byte relay (1-shot header + raw body).
pub const ZERO_COPY: u64 = 1 << 4;
pub const ZERO_COPY_RELAY: u64 = ZERO_COPY;
pub const CAP_ZERO_COPY: u64 = ZERO_COPY;
pub const CAPABILITY_ZERO_COPY: u64 = ZERO_COPY;
pub const ZERO_COPY_CAPABILITY: u64 = ZERO_COPY;

/// Capability bitmask advertised by the origin.
pub const ORIGIN_CAPABILITIES: u64 = 0b11111;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum MessageKind {
    // Control plane
    RegisterConnection = 1,
    RegisterConnectionResponse = 2,
    UnregisterConnection = 3,
    UpdateConfiguration = 4,
    SendLocalConfiguration = 5,
    RegisterDatagramSession = 6,
    UnregisterDatagramSession = 7,
    RegisterDatagramSessionResponse = 10,
    UnregisterDatagramSessionResponse = 11,
    Heartbeat = 8,
    HeartbeatAck = 9,
    UpdateConfigurationResponse = 12,
    // Data plane
    HttpRequestHead = 20,
    HttpResponseHead = 21,
    BodyChunk = 22,
    BodyEnd = 23,
    TcpOpen = 30,
    TcpAck = 31,
    ClientOpen = 40,
    ClientOpenAck = 41,
    Error = 99,
    // L3 / ICMP (v2)
    L3Packet = 50,
    L3Register = 51,
    L3RegisterAck = 52,
    // Control sync plane
    ControlHello = 100,
    ControlHelloAck = 101,
    EdgeSnapshot = 102,
    EdgeSnapshotAck = 103,
    AuditEventBatch = 104,
    PopTelemetry = 105,
}

#[derive(Debug, Clone, Serialize)]
pub struct Envelope {
    pub version: u16,
    pub kind: MessageKind,
    pub payload: Vec<u8>,
    /// Optional W3C trace context (`traceparent`) carried across the tunnel
    /// streams. `None` when tracing is disabled or no span is active.
    pub traceparent: Option<String>,
}

impl<'de> serde::Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Envelope;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "Envelope")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let version: u16 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing version"))?;
                let kind: MessageKind = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing kind"))?;
                let payload: Vec<u8> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing payload"))?;
                // Backward-compatible: older (v1) envelopes omit traceparent.
                // A missing trailing field (or any read failure) resolves to
                // `None`, mirroring the other backward-compatible decoders.
                let traceparent: Option<String> = seq
                    .next_element::<Option<String>>()
                    .ok()
                    .flatten()
                    .flatten();
                Ok(Envelope {
                    version,
                    kind,
                    payload,
                    traceparent,
                })
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                const FIELDS: &[&str] = &["version", "kind", "payload", "traceparent"];
                let _ = FIELDS;
                let mut version: Option<u16> = None;
                let mut kind: Option<MessageKind> = None;
                let mut payload: Option<Vec<u8>> = None;
                let mut traceparent: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "version" => version = Some(map.next_value()?),
                        "kind" => kind = Some(map.next_value()?),
                        "payload" => payload = Some(map.next_value()?),
                        "traceparent" => traceparent = map.next_value::<Option<String>>()?,
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(Envelope {
                    version: version.ok_or_else(|| serde::de::Error::custom("missing version"))?,
                    kind: kind.ok_or_else(|| serde::de::Error::custom("missing kind"))?,
                    payload: payload.ok_or_else(|| serde::de::Error::custom("missing payload"))?,
                    traceparent,
                })
            }
        }
        const FIELDS: &[&str] = &["version", "kind", "payload", "traceparent"];
        deserializer.deserialize_struct("Envelope", FIELDS, V)
    }
}

impl Envelope {
    pub fn new(kind: MessageKind, payload: Vec<u8>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind,
            payload,
            traceparent: None,
        }
    }

    /// Attach a `traceparent` value to this envelope.
    pub fn with_traceparent(mut self, traceparent: Option<String>) -> Self {
        self.traceparent = traceparent;
        self
    }

    /// Set the `traceparent` value in place.
    pub fn set_traceparent(&mut self, traceparent: Option<String>) {
        self.traceparent = traceparent;
    }

    /// Returns the carried `traceparent`, if any.
    pub fn traceparent(&self) -> Option<&str> {
        self.traceparent.as_deref()
    }

    /// Alias for [`Self::traceparent`].
    pub fn trace_context(&self) -> Option<&str> {
        self.traceparent()
    }
}

/// Extract the `traceparent` carried by an envelope.
pub fn extract_traceparent(env: &Envelope) -> Option<String> {
    env.traceparent.clone()
}

/// Authentication presented at registration time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelAuth {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionOptions {
    pub client_version: String,
    pub os_arch: String,
    pub replace_existing: bool,
    pub compression_quality: u8,
    pub num_previous_attempts: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterConnection {
    pub auth: TunnelAuth,
    pub tunnel_id: [u8; 16],
    pub conn_index: u8,
    pub config_hash: u64,
    pub options: ConnectionOptions,
    pub capabilities: u64,
    pub min_protocol_version: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterConnectionResponse {
    pub conn_uuid: [u8; 16],
    pub location: String,
    pub remotely_managed: bool,
    pub sync_config: bool,
    pub capabilities: u64,
    pub min_protocol_version: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtoErrorPayload {
    pub code: u16,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnregisterConnection {
    pub conn_uuid: [u8; 16],
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDatagramSession {
    pub session_id: u64,
    pub dst_ip: Vec<u8>,
    pub dst_port: u16,
    pub close_after_idle_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnregisterDatagramSession {
    pub session_id: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDatagramSessionResponse {
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnregisterDatagramSessionResponse {
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestHead {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub has_body: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponseHead {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub has_body: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyChunk {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyEnd {
    pub trailers: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpOpen {
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpAck {
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientOpen {
    pub service_token: String,
    pub target: String,
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientOpenAck {
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfiguration {
    pub version: i32,
    pub config: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfigurationResponse {
    pub latest_applied_version: i32,
    pub err: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendLocalConfiguration {
    pub config_hash: u64,
    pub routes: Vec<u8>,
}

// L3 / ICMP v2 wire helpers
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L3Register {
    pub client_ip: Vec<u8>,
    pub prefix_len: u8,
    pub mtu: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L3RegisterAck {
    pub ok: bool,
    pub assigned_ip: Vec<u8>,
    pub gateway_ip: Vec<u8>,
    pub prefix_len: u8,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L3Packet {
    pub bytes: Vec<u8>,
}

/// Handshake message sent by an edge when establishing a control-sync session.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlHello {
    #[serde(default)]
    pub edge_id: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub last_applied_version: u64,
    #[serde(default)]
    pub last_version: u64,
    #[serde(default)]
    pub capabilities: u64,
    #[serde(default)]
    pub min_protocol_version: u16,
}

/// A single hostname -> tunnel mapping carried in an `EdgeSnapshot`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteMapping {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub tunnel_id: [u8; 16],
    #[serde(default)]
    pub target: String,
}

/// Compiled policy bundle pushed to edges.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledPolicy {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub data: Vec<u8>,
    #[serde(default)]
    pub rules: Vec<u8>,
    #[serde(default)]
    pub policy: String,
}

/// Certificate bundle pushed to edges.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertBundle {
    #[serde(default)]
    pub cert: Vec<u8>,
    #[serde(default)]
    pub key: Vec<u8>,
    #[serde(default)]
    pub certs: Vec<Vec<u8>>,
    #[serde(default)]
    pub ca: Vec<u8>,
}

/// Batch of audit events shipped over control sync.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEventBatch {
    #[serde(default)]
    pub events: Vec<u8>,
    #[serde(default)]
    pub entries: Vec<u8>,
    #[serde(default)]
    pub count: u64,
}

/// Telemetry reported by a PoP over control sync.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PopTelemetry {
    #[serde(default)]
    pub pop_id: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub data: Vec<u8>,
    #[serde(default)]
    pub metrics: Vec<u8>,
}

/// Authoritative snapshot pushed from control to edges.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeSnapshot {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub snapshot_version: u64,
    #[serde(default)]
    pub issued_at: u64,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub routes: Vec<RouteMapping>,
    #[serde(default)]
    pub route_mappings: Vec<RouteMapping>,
    #[serde(default)]
    pub policy: CompiledPolicy,
    #[serde(default)]
    pub compiled_policy: CompiledPolicy,
    #[serde(default)]
    pub certs: CertBundle,
    #[serde(default)]
    pub cert_bundle: CertBundle,
    #[serde(default)]
    pub audit: AuditEventBatch,
    #[serde(default)]
    pub audit_events: AuditEventBatch,
    #[serde(default)]
    pub telemetry: PopTelemetry,
    #[serde(default)]
    pub pop_telemetry: PopTelemetry,
    #[serde(default)]
    pub signature: Vec<u8>,
    #[serde(default)]
    pub sig: Vec<u8>,
}

impl<'de> serde::Deserialize<'de> for RegisterConnection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = RegisterConnection;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "RegisterConnection")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let auth: TunnelAuth = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing auth"))?;
                let tunnel_id: [u8; 16] = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing tunnel_id"))?;
                let conn_index: u8 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing conn_index"))?;
                let config_hash: u64 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing config_hash"))?;
                let options: ConnectionOptions = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing options"))?;
                // Backward-compatible fallback for v1 payloads, which stop here.
                // A missing trailing field (v1) defaults; any decode error is
                // treated as "no more data" for backward compatibility.
                let capabilities: u64 = seq.next_element::<u64>().ok().flatten().unwrap_or(0);
                let min_protocol_version: u16 =
                    seq.next_element::<u16>().ok().flatten().unwrap_or(1);
                Ok(RegisterConnection {
                    auth,
                    tunnel_id,
                    conn_index,
                    config_hash,
                    options,
                    capabilities,
                    min_protocol_version,
                })
            }
        }
        deserializer.deserialize_tuple(7, V)
    }
}

impl<'de> serde::Deserialize<'de> for RegisterConnectionResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = RegisterConnectionResponse;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "RegisterConnectionResponse")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let conn_uuid: [u8; 16] = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing conn_uuid"))?;
                let location: String = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing location"))?;
                let remotely_managed: bool = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing remotely_managed"))?;
                let sync_config: bool = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing sync_config"))?;
                let capabilities: u64 = seq.next_element::<u64>().ok().flatten().unwrap_or(0);
                let min_protocol_version: u16 =
                    seq.next_element::<u16>().ok().flatten().unwrap_or(1);
                Ok(RegisterConnectionResponse {
                    conn_uuid,
                    location,
                    remotely_managed,
                    sync_config,
                    capabilities,
                    min_protocol_version,
                })
            }
        }
        deserializer.deserialize_tuple(6, V)
    }
}

pub mod packet;
pub use packet::*;
pub mod validation;
pub use validation::*;

pub type Error = ProtoError;
pub type ProtoResult<T> = Result<T, ProtoError>;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large: {0} > {1}")]
    FrameTooLarge(usize, usize),
    #[error("protocol version mismatch: got {got}, expected {expected}")]
    VersionMismatch { got: u16, expected: u16 },
    #[error("unknown message kind: {0}")]
    UnknownKind(u16),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("invalid hostname: {0}")]
    InvalidHostname(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid header: {0}")]
    InvalidHeader(String),
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    postcard::to_allocvec(value).map_err(|e| ProtoError::Serde(e.to_string()))
}

pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtoError> {
    postcard::from_bytes(bytes).map_err(|e| ProtoError::Serde(e.to_string()))
}

pub mod framing {
    use super::{ProtoError, MAX_FRAME_SIZE};
    use bytes::{Buf, BufMut, BytesMut};
    use tokio_util::codec::{Decoder, Encoder};

    #[derive(Debug, Default, Clone, Copy)]
    pub struct FrameCodec {
        pub max_frame_size: usize,
    }

    impl FrameCodec {
        pub fn new() -> Self {
            Self {
                max_frame_size: MAX_FRAME_SIZE,
            }
        }
    }

    impl Decoder for FrameCodec {
        type Item = bytes::Bytes;
        type Error = ProtoError;

        fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
            if src.len() < 4 {
                return Ok(None);
            }
            let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
            if len > self.max_frame_size {
                return Err(ProtoError::FrameTooLarge(len, self.max_frame_size));
            }
            if src.len() < 4 + len {
                src.reserve(4 + len - src.len());
                return Ok(None);
            }
            src.advance(4);
            let payload = src.split_to(len).freeze();
            Ok(Some(payload))
        }
    }

    impl Encoder<bytes::Bytes> for FrameCodec {
        type Error = ProtoError;

        fn encode(&mut self, item: bytes::Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
            if item.len() > self.max_frame_size {
                return Err(ProtoError::FrameTooLarge(item.len(), self.max_frame_size));
            }
            dst.reserve(4 + item.len());
            dst.put_u32(item.len() as u32);
            dst.put_slice(&item);
            Ok(())
        }
    }
}

/// Encode a QUIC/WS datagram frame: [u64 session_id (8B BE)][payload].
pub fn encode_datagram(session_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a datagram frame. Returns (session_id, payload).
pub fn decode_datagram(data: &[u8]) -> Option<(u64, &[u8])> {
    if data.len() < 8 {
        return None;
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&data[..8]);
    Some((u64::from_be_bytes(sid), &data[8..]))
}
pub use error as errors;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use tokio_util::codec::Decoder;

    #[test]
    fn roundtrip_envelope() {
        let env = Envelope::new(MessageKind::Heartbeat, vec![1, 2, 3]);
        let bytes = encode(&env).unwrap();
        let dec: Envelope = decode(&bytes).unwrap();
        assert_eq!(dec.kind, MessageKind::Heartbeat);
        assert_eq!(dec.payload, vec![1, 2, 3]);
        assert_eq!(dec.version, PROTOCOL_VERSION);
    }

    #[test]
    fn frame_too_large() {
        let mut codec = framing::FrameCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32((MAX_FRAME_SIZE + 1) as u32);
        let res = codec.decode(&mut buf);
        assert!(matches!(res, Err(ProtoError::FrameTooLarge(_, _))));
    }
}

#[cfg(test)]
mod protocol_wiring_tests {
    use super::*;

    #[test]
    fn send_local_configuration_roundtrip() {
        let msg = SendLocalConfiguration {
            config_hash: 42,
            routes: vec![1, 2, 3],
        };
        let bytes = encode(&msg).unwrap();
        let dec: SendLocalConfiguration = decode(&bytes).unwrap();
        assert_eq!(dec.config_hash, 42);
        assert_eq!(dec.routes, vec![1, 2, 3]);
        let env = Envelope::new(MessageKind::SendLocalConfiguration, bytes);
        let env_bytes = encode(&env).unwrap();
        let env_dec: Envelope = decode(&env_bytes).unwrap();
        assert_eq!(env_dec.kind, MessageKind::SendLocalConfiguration);
    }

    #[test]
    fn heartbeat_envelope_roundtrip() {
        let env = Envelope::new(MessageKind::Heartbeat, vec![]);
        let bytes = encode(&env).unwrap();
        let dec: Envelope = decode(&bytes).unwrap();
        assert_eq!(dec.kind, MessageKind::Heartbeat);
        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
        let ack_bytes = encode(&ack).unwrap();
        let ack_dec: Envelope = decode(&ack_bytes).unwrap();
        assert_eq!(ack_dec.kind, MessageKind::HeartbeatAck);
    }

    #[test]
    fn datagram_session_roundtrip() {
        let reg = RegisterDatagramSession {
            session_id: 7,
            dst_ip: vec![127, 0, 0, 1],
            dst_port: 8080,
            close_after_idle_ms: 1000,
        };
        let bytes = encode(&reg).unwrap();
        let dec: RegisterDatagramSession = decode(&bytes).unwrap();
        assert_eq!(dec.session_id, 7);
        assert_eq!(dec.dst_port, 8080);
        let env = Envelope::new(MessageKind::RegisterDatagramSession, bytes);
        let env_bytes = encode(&env).unwrap();
        let env_dec: Envelope = decode(&env_bytes).unwrap();
        assert_eq!(env_dec.kind, MessageKind::RegisterDatagramSession);
    }
}
