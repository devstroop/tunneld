//! Minimal, dependency-free IPv4/IPv6 + ICMP packet parsing and construction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    Truncated,
    InvalidVersion(u8),
    InvalidIhl(u8),
    InvalidTotalLength,
    UnsupportedProtocol(u8),
}

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacketError::Truncated => write!(f, "packet truncated"),
            PacketError::InvalidVersion(v) => write!(f, "invalid IP version {v}"),
            PacketError::InvalidIhl(ihl) => write!(f, "invalid IHL {ihl}"),
            PacketError::InvalidTotalLength => write!(f, "invalid total length"),
            PacketError::UnsupportedProtocol(p) => write!(f, "unsupported protocol {p}"),
        }
    }
}

impl std::error::Error for PacketError {}

pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_len: u16,
    pub id: u16,
    pub flags: u8,
    pub frag_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub options: Vec<u8>,
}

impl Ipv4Header {
    pub fn header_len(&self) -> usize {
        self.ihl as usize * 4
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.len() < 20 {
            return Err(PacketError::Truncated);
        }
        let vi = bytes[0];
        let version = vi >> 4;
        let ihl = vi & 0x0f;
        if version != 4 {
            return Err(PacketError::InvalidVersion(version));
        }
        if ihl < 5 {
            return Err(PacketError::InvalidIhl(ihl));
        }
        let hl = ihl as usize * 4;
        if bytes.len() < hl {
            return Err(PacketError::Truncated);
        }
        let total_len = u16::from_be_bytes([bytes[2], bytes[3]]);
        if total_len < hl as u16 {
            return Err(PacketError::InvalidTotalLength);
        }
        let id = u16::from_be_bytes([bytes[4], bytes[5]]);
        let flags_frag = u16::from_be_bytes([bytes[6], bytes[7]]);
        let flags = ((flags_frag >> 13) & 0x07) as u8;
        let frag_offset = flags_frag & 0x1fff;
        let ttl = bytes[8];
        let protocol = bytes[9];
        let checksum = u16::from_be_bytes([bytes[10], bytes[11]]);
        let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        let options = bytes[20..hl].to_vec();
        Ok(Self {
            version,
            ihl,
            dscp_ecn: bytes[1],
            total_len,
            id,
            flags,
            frag_offset,
            ttl,
            protocol,
            checksum,
            src,
            dst,
            options,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len());
        out.push((self.version << 4) | self.ihl);
        out.push(self.dscp_ecn);
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.id.to_be_bytes());
        let ff = ((self.flags as u16) << 13) | (self.frag_offset & 0x1fff);
        out.extend_from_slice(&ff.to_be_bytes());
        out.push(self.ttl);
        out.push(self.protocol);
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        out.extend_from_slice(&self.options);
        out
    }

    pub fn verify_checksum(&self, bytes: &[u8]) -> bool {
        let hl = self.header_len();
        if bytes.len() < hl {
            return false;
        }
        ones_complement_checksum(&bytes[..hl]) == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

impl Ipv6Header {
    pub const HEADER_LEN: usize = 40;

    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(PacketError::Truncated);
        }
        let version = bytes[0] >> 4;
        if version != 6 {
            return Err(PacketError::InvalidVersion(version));
        }
        let traffic_class = ((bytes[0] & 0x0f) << 4) | (bytes[1] >> 4);
        let flow_label =
            (((bytes[1] & 0x0f) as u32) << 16) | ((bytes[2] as u32) << 8) | bytes[3] as u32;
        let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]);
        let next_header = bytes[6];
        let hop_limit = bytes[7];
        let mut src = [0u8; 16];
        src.copy_from_slice(&bytes[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&bytes[24..40]);
        Ok(Self {
            version,
            traffic_class,
            flow_label,
            payload_len,
            next_header,
            hop_limit,
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN);
        out.push((self.version << 4) | (self.traffic_class >> 4));
        out.push(((self.traffic_class & 0x0f) << 4) | ((self.flow_label >> 16) as u8));
        out.push(((self.flow_label >> 8) & 0xff) as u8);
        out.push((self.flow_label & 0xff) as u8);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.push(self.next_header);
        out.push(self.hop_limit);
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpPacket {
    V4 {
        header: Ipv4Header,
        payload: Vec<u8>,
    },
    V6 {
        header: Ipv6Header,
        payload: Vec<u8>,
    },
}

impl IpPacket {
    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.is_empty() {
            return Err(PacketError::Truncated);
        }
        match bytes[0] >> 4 {
            4 => {
                let header = Ipv4Header::parse(bytes)?;
                let hl = header.header_len();
                if bytes.len() < hl {
                    return Err(PacketError::Truncated);
                }
                let payload = bytes[hl..].to_vec();
                Ok(IpPacket::V4 { header, payload })
            }
            6 => {
                let header = Ipv6Header::parse(bytes)?;
                let hl = Ipv6Header::HEADER_LEN;
                let payload = if bytes.len() >= hl {
                    bytes[hl..].to_vec()
                } else {
                    Vec::new()
                };
                Ok(IpPacket::V6 { header, payload })
            }
            v => Err(PacketError::InvalidVersion(v)),
        }
    }

    pub fn src(&self) -> IpAddr {
        match self {
            IpPacket::V4 { header, .. } => IpAddr::V4(header.src),
            IpPacket::V6 { header, .. } => IpAddr::V6(header.src),
        }
    }

    pub fn dst(&self) -> IpAddr {
        match self {
            IpPacket::V4 { header, .. } => IpAddr::V4(header.dst),
            IpPacket::V6 { header, .. } => IpAddr::V6(header.dst),
        }
    }

    pub fn protocol(&self) -> u8 {
        match self {
            IpPacket::V4 { header, .. } => header.protocol,
            IpPacket::V6 { header, .. } => header.next_header,
        }
    }

    pub fn ttl(&self) -> u8 {
        match self {
            IpPacket::V4 { header, .. } => header.ttl,
            IpPacket::V6 { header, .. } => header.hop_limit,
        }
    }

    pub fn set_ttl(&mut self, ttl: u8) {
        match self {
            IpPacket::V4 { header, .. } => header.ttl = ttl,
            IpPacket::V6 { header, .. } => header.hop_limit = ttl,
        }
    }

    pub fn is_ipv4(&self) -> bool {
        matches!(self, IpPacket::V4 { .. })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            IpPacket::V4 { header, payload } => {
                let mut h = header.clone();
                h.total_len = (h.header_len() + payload.len()) as u16;
                let mut hb = h.to_bytes();
                hb[10] = 0;
                hb[11] = 0;
                let cs = ones_complement_checksum(&hb[..h.header_len()]);
                h.checksum = cs;
                let mut out = h.to_bytes();
                out[10] = (cs >> 8) as u8;
                out[11] = (cs & 0xff) as u8;
                out.extend_from_slice(payload);
                out
            }
            IpPacket::V6 { header, payload } => {
                let mut h = header.clone();
                h.payload_len = payload.len() as u16;
                let mut out = h.to_bytes();
                out.extend_from_slice(payload);
                out
            }
        }
    }
}

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_ICMPV6: u8 = 58;

pub const ICMP4_ECHO_REPLY: u8 = 0;
pub const ICMP4_DEST_UNREACHABLE: u8 = 3;
pub const ICMP4_ECHO_REQUEST: u8 = 8;
pub const ICMP4_TIME_EXCEEDED: u8 = 11;

pub const ICMP6_ECHO_REQUEST: u8 = 128;
pub const ICMP6_ECHO_REPLY: u8 = 129;
pub const ICMP6_TIME_EXCEEDED: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpMessage {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub rest: [u8; 4],
    pub payload: Vec<u8>,
}

impl IcmpMessage {
    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.len() < 8 {
            return Err(PacketError::Truncated);
        }
        let mut rest = [0u8; 4];
        rest.copy_from_slice(&bytes[4..8]);
        Ok(Self {
            icmp_type: bytes[0],
            code: bytes[1],
            checksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            rest,
            payload: bytes[8..].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.payload.len());
        out.push(self.icmp_type);
        out.push(self.code);
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.rest);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn compute_checksum_ipv4(&mut self) {
        self.checksum = 0;
        let bytes = self.to_bytes();
        self.checksum = ones_complement_checksum(&bytes);
    }

    pub fn compute_checksum_ipv6(&mut self, src: Ipv6Addr, dst: Ipv6Addr) {
        self.checksum = 0;
        let icmp_bytes = self.to_bytes();
        let mut pseudo = Vec::with_capacity(40 + icmp_bytes.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(icmp_bytes.len() as u32).to_be_bytes());
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(IPPROTO_ICMPV6);
        pseudo.extend_from_slice(&icmp_bytes);
        self.checksum = ones_complement_checksum(&pseudo);
    }

    pub fn echo_id(&self) -> u16 {
        u16::from_be_bytes([self.rest[0], self.rest[1]])
    }

    pub fn echo_seq(&self) -> u16 {
        u16::from_be_bytes([self.rest[2], self.rest[3]])
    }

    pub fn set_echo_id_seq(&mut self, id: u16, seq: u16) {
        self.rest[0..2].copy_from_slice(&id.to_be_bytes());
        self.rest[2..4].copy_from_slice(&seq.to_be_bytes());
    }
}

pub fn is_echo_request(msg: &IcmpMessage, ipv4: bool) -> bool {
    if ipv4 {
        msg.icmp_type == ICMP4_ECHO_REQUEST
    } else {
        msg.icmp_type == ICMP6_ECHO_REQUEST
    }
}

pub fn is_echo_reply(msg: &IcmpMessage, ipv4: bool) -> bool {
    if ipv4 {
        msg.icmp_type == ICMP4_ECHO_REPLY
    } else {
        msg.icmp_type == ICMP6_ECHO_REPLY
    }
}

pub fn make_echo_reply(req: &IcmpMessage, ipv4: bool) -> IcmpMessage {
    let mut reply = req.clone();
    reply.icmp_type = if ipv4 {
        ICMP4_ECHO_REPLY
    } else {
        ICMP6_ECHO_REPLY
    };
    reply.code = 0;
    reply.checksum = 0;
    // ICMPv4 checksum covers only the ICMP message. ICMPv6 requires a
    // pseudo-header built from the IPv6 addresses, which this helper does not
    // have access to, so callers must compute it for IPv6 packets (see
    // `make_echo_reply_ipv6`).
    if ipv4 {
        reply.compute_checksum_ipv4();
    }
    reply
}

/// IPv6 variant of [`make_echo_reply`] that computes the ICMPv6 checksum
/// using the supplied reply source/destination addresses (typically the
/// request's destination and source, respectively).
pub fn make_echo_reply_ipv6(req: &IcmpMessage, src: Ipv6Addr, dst: Ipv6Addr) -> IcmpMessage {
    let mut reply = req.clone();
    reply.icmp_type = ICMP6_ECHO_REPLY;
    reply.code = 0;
    reply.checksum = 0;
    reply.compute_checksum_ipv6(src, dst);
    reply
}

pub fn make_ttl_exceeded(original: &IpPacket, router_ip: IpAddr) -> IpPacket {
    let is_v4 = original.is_ipv4();
    let (protocol, icmp_type) = if is_v4 {
        (IPPROTO_ICMP, ICMP4_TIME_EXCEEDED)
    } else {
        (IPPROTO_ICMPV6, ICMP6_TIME_EXCEEDED)
    };

    let orig_bytes = original.to_bytes();
    let limit = if is_v4 {
        576usize - 20 - 8
    } else {
        1280usize - 40 - 8
    };
    let mut data = orig_bytes;
    if data.len() > limit {
        data.truncate(limit);
    }

    let mut msg = IcmpMessage {
        icmp_type,
        code: 0,
        checksum: 0,
        rest: [0, 0, 0, 0],
        payload: data,
    };

    if is_v4 {
        let src = match router_ip {
            IpAddr::V4(v) => v,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let dst = match original.src() {
            IpAddr::V4(v) => v,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        msg.compute_checksum_ipv4();
        let header = Ipv4Header {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_len: 0,
            id: 0,
            flags: 0,
            frag_offset: 0,
            ttl: 255,
            protocol,
            checksum: 0,
            src,
            dst,
            options: vec![],
        };
        IpPacket::V4 {
            header,
            payload: msg.to_bytes(),
        }
    } else {
        let src = match router_ip {
            IpAddr::V6(v) => v,
            _ => Ipv6Addr::UNSPECIFIED,
        };
        let dst = match original.src() {
            IpAddr::V6(v) => v,
            _ => Ipv6Addr::UNSPECIFIED,
        };
        msg.compute_checksum_ipv6(src, dst);
        let header = Ipv6Header {
            version: 6,
            traffic_class: 0,
            flow_label: 0,
            payload_len: 0,
            next_header: protocol,
            hop_limit: 255,
            src,
            dst,
        };
        IpPacket::V6 {
            header,
            payload: msg.to_bytes(),
        }
    }
}

/// Handle an incoming IP packet for ICMP: reply to echo requests and emit
/// TTL-exceeded messages when the TTL has expired. Returns `None` when no ICMP
/// response is required.
pub fn handle_icmp(packet: &IpPacket, router_ip: IpAddr) -> Option<IpPacket> {
    let payload = match packet {
        IpPacket::V4 { payload, .. } => payload.clone(),
        IpPacket::V6 { payload, .. } => payload.clone(),
    };

    // Expired TTL for packets that would be forwarded (not addressed to the
    // router itself) takes precedence over echo handling, so a TTL-exhausted
    // echo request yields a time-exceeded rather than an echo reply.
    if packet.dst() != router_ip && packet.ttl() <= 1 {
        return Some(make_ttl_exceeded(packet, router_ip));
    }

    // Echo request -> echo reply.
    if (packet.is_ipv4() && packet.protocol() == IPPROTO_ICMP)
        || (!packet.is_ipv4() && packet.protocol() == IPPROTO_ICMPV6)
    {
        if let Ok(icmp) = IcmpMessage::parse(&payload) {
            if is_echo_request(&icmp, packet.is_ipv4()) {
                if packet.is_ipv4() {
                    let src = match packet.dst() {
                        IpAddr::V4(v) => v,
                        _ => Ipv4Addr::UNSPECIFIED,
                    };
                    let dst = match packet.src() {
                        IpAddr::V4(v) => v,
                        _ => Ipv4Addr::UNSPECIFIED,
                    };
                    let reply_icmp = make_echo_reply(&icmp, true);
                    let header = Ipv4Header {
                        version: 4,
                        ihl: 5,
                        dscp_ecn: 0,
                        total_len: 0,
                        id: 0,
                        flags: 0,
                        frag_offset: 0,
                        ttl: 64,
                        protocol: IPPROTO_ICMP,
                        checksum: 0,
                        src,
                        dst,
                        options: vec![],
                    };
                    return Some(IpPacket::V4 {
                        header,
                        payload: reply_icmp.to_bytes(),
                    });
                } else {
                    let src = match packet.dst() {
                        IpAddr::V6(v) => v,
                        _ => Ipv6Addr::UNSPECIFIED,
                    };
                    let dst = match packet.src() {
                        IpAddr::V6(v) => v,
                        _ => Ipv6Addr::UNSPECIFIED,
                    };
                    let reply_icmp = make_echo_reply_ipv6(&icmp, src, dst);
                    let header = Ipv6Header {
                        version: 6,
                        traffic_class: 0,
                        flow_label: 0,
                        payload_len: 0,
                        next_header: IPPROTO_ICMPV6,
                        hop_limit: 64,
                        src,
                        dst,
                    };
                    return Some(IpPacket::V6 {
                        header,
                        payload: reply_icmp.to_bytes(),
                    });
                }
            }
        }
    }

    None
}

/// Alias for [`handle_icmp`].
pub fn handle_icmp_packet(packet: &IpPacket, router_ip: IpAddr) -> Option<IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn process_icmp(packet: &IpPacket, router_ip: IpAddr) -> Option<IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn icmp_handle(packet: &IpPacket, router_ip: IpAddr) -> Option<IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn handle_packet(packet: &IpPacket, router_ip: IpAddr) -> Option<IpPacket> {
    handle_icmp(packet, router_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v4() -> IpPacket {
        IpPacket::V4 {
            header: Ipv4Header {
                version: 4,
                ihl: 5,
                dscp_ecn: 0,
                total_len: 0,
                id: 1234,
                flags: 0,
                frag_offset: 0,
                ttl: 64,
                protocol: IPPROTO_ICMP,
                checksum: 0,
                src: Ipv4Addr::new(192, 168, 1, 10),
                dst: Ipv4Addr::new(10, 0, 0, 1),
                options: vec![],
            },
            payload: vec![0u8; 8],
        }
    }

    #[test]
    fn ipv4_roundtrip() {
        let pkt = sample_v4();
        let bytes = pkt.to_bytes();
        let parsed = IpPacket::parse(&bytes).unwrap();
        assert_eq!(parsed.src(), pkt.src());
        assert_eq!(parsed.dst(), pkt.dst());
        assert_eq!(parsed.ttl(), 64);
        assert_eq!(parsed.protocol(), IPPROTO_ICMP);
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn ipv4_checksum_validates() {
        let pkt = sample_v4();
        let bytes = pkt.to_bytes();
        let parsed = IpPacket::parse(&bytes).unwrap();
        if let IpPacket::V4 { header, .. } = parsed {
            assert!(header.verify_checksum(&bytes));
        } else {
            panic!("not v4");
        }
    }

    #[test]
    fn ipv6_roundtrip() {
        let pkt = IpPacket::V6 {
            header: Ipv6Header {
                version: 6,
                traffic_class: 0,
                flow_label: 0x12345,
                payload_len: 0,
                next_header: IPPROTO_ICMPV6,
                hop_limit: 64,
                src: Ipv6Addr::LOCALHOST,
                dst: "2001:db8::1".parse().unwrap(),
            },
            payload: vec![1, 2, 3, 4],
        };
        let bytes = pkt.to_bytes();
        let parsed = IpPacket::parse(&bytes).unwrap();
        assert_eq!(parsed.src(), pkt.src());
        assert_eq!(parsed.dst(), pkt.dst());
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn icmp_echo_roundtrip() {
        let mut msg = IcmpMessage {
            icmp_type: ICMP4_ECHO_REQUEST,
            code: 0,
            checksum: 0,
            rest: [0; 4],
            payload: b"hello".to_vec(),
        };
        msg.set_echo_id_seq(0x1234, 0x5678);
        msg.compute_checksum_ipv4();
        let bytes = msg.to_bytes();
        let parsed = IcmpMessage::parse(&bytes).unwrap();
        assert_eq!(parsed.icmp_type, ICMP4_ECHO_REQUEST);
        assert_eq!(parsed.echo_id(), 0x1234);
        assert_eq!(parsed.echo_seq(), 0x5678);
        assert_eq!(parsed.payload, b"hello");
        assert_eq!(parsed.checksum, msg.checksum);
    }

    #[test]
    fn icmp_echo_reply() {
        let mut req = IcmpMessage {
            icmp_type: ICMP4_ECHO_REQUEST,
            code: 0,
            checksum: 0,
            rest: [0; 4],
            payload: b"data".to_vec(),
        };
        req.set_echo_id_seq(1, 2);
        let reply = make_echo_reply(&req, true);
        assert_eq!(reply.icmp_type, ICMP4_ECHO_REPLY);
        assert_eq!(reply.echo_id(), 1);
        assert_eq!(reply.echo_seq(), 2);
    }

    #[test]
    fn ttl_exceeded_builds() {
        let pkt = sample_v4();
        let router: IpAddr = "10.0.0.254".parse().unwrap();
        let out = make_ttl_exceeded(&pkt, router);
        assert!(out.is_ipv4());
        assert_eq!(out.protocol(), IPPROTO_ICMP);
        assert_eq!(out.dst(), pkt.src());
        assert_eq!(out.src(), router);
        let _ = out.to_bytes();
    }

    #[test]
    fn parse_rejects_bad_version() {
        let bytes = vec![0x70; 20];
        assert!(matches!(
            IpPacket::parse(&bytes),
            Err(PacketError::InvalidVersion(7))
        ));
    }

    #[test]
    fn parse_truncated() {
        assert!(matches!(
            IpPacket::parse(&[0x40u8]),
            Err(PacketError::Truncated)
        ));
    }
}
