use std::net::IpAddr;
use tunneld_proto::packet::*;

#[test]
fn parse_ipv4_icmp_echo() {
    // Build an ICMP echo request inside IPv4 manually.
    let mut ip = IpPacket::V4 {
        header: Ipv4Header {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_len: 0,
            id: 1,
            flags: 0,
            frag_offset: 0,
            ttl: 64,
            protocol: IPPROTO_ICMP,
            checksum: 0,
            src: "192.168.1.5".parse().unwrap(),
            dst: "8.8.8.8".parse().unwrap(),
            options: vec![],
        },
        payload: vec![],
    };
    let mut icmp = IcmpMessage {
        icmp_type: ICMP4_ECHO_REQUEST,
        code: 0,
        checksum: 0,
        rest: [0; 4],
        payload: b"ping".to_vec(),
    };
    icmp.set_echo_id_seq(42, 7);
    icmp.compute_checksum_ipv4();
    ip = IpPacket::V4 {
        header: match ip {
            IpPacket::V4 { header, .. } => header,
            _ => unreachable!(),
        },
        payload: icmp.to_bytes(),
    };
    let bytes = ip.to_bytes();
    let parsed = IpPacket::parse(&bytes).unwrap();
    assert_eq!(parsed.protocol(), IPPROTO_ICMP);
    assert_eq!(parsed.ttl(), 64);
    let icmp_parsed = IcmpMessage::parse(parsed.payload().as_slice()).unwrap();
    // helper to get payload
    assert!(is_echo_request(&icmp_parsed, true));
    assert_eq!(icmp_parsed.echo_id(), 42);
    assert_eq!(icmp_parsed.echo_seq(), 7);
    assert_eq!(icmp_parsed.payload, b"ping");
}

// helper trait
trait Payload {
    fn payload(&self) -> Vec<u8>;
}
impl Payload for IpPacket {
    fn payload(&self) -> Vec<u8> {
        match self {
            IpPacket::V4 { payload, .. } => payload.clone(),
            IpPacket::V6 { payload, .. } => payload.clone(),
        }
    }
}

#[test]
fn ttl_decrement_and_exceed() {
    let pkt = IpPacket::V4 {
        header: Ipv4Header {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_len: 0,
            id: 2,
            flags: 0,
            frag_offset: 0,
            ttl: 1,
            protocol: IPPROTO_ICMP,
            checksum: 0,
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            options: vec![],
        },
        payload: vec![0; 8],
    };
    let router: IpAddr = "10.0.0.254".parse().unwrap();
    let exceeded = make_ttl_exceeded(&pkt, router);
    assert_eq!(exceeded.src(), router);
    assert_eq!(exceeded.dst(), pkt.src());
    // serializes
    let _ = exceeded.to_bytes();
}

#[test]
fn l3_wire_roundtrip() {
    use tunneld_proto::{decode, encode, L3Packet, L3Register, L3RegisterAck};
    let reg = L3Register {
        client_ip: vec![10, 0, 0, 5],
        prefix_len: 24,
        mtu: 1500,
    };
    let b = encode(&reg).unwrap();
    let dec: L3Register = decode(&b).unwrap();
    assert_eq!(dec.prefix_len, 24);
    let ack = L3RegisterAck {
        ok: true,
        assigned_ip: vec![10, 0, 0, 5],
        gateway_ip: vec![10, 0, 0, 1],
        prefix_len: 24,
        error: None,
    };
    let b2 = encode(&ack).unwrap();
    let dec2: L3RegisterAck = decode(&b2).unwrap();
    assert!(dec2.ok);
    let pkt = L3Packet {
        bytes: vec![1, 2, 3],
    };
    let b3 = encode(&pkt).unwrap();
    let dec3: L3Packet = decode(&b3).unwrap();
    assert_eq!(dec3.bytes, vec![1, 2, 3]);
}
