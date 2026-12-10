//! High-level L3/ICMP helpers: configuration and client IP allocation.

use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone)]
pub struct L3Config {
    pub enabled: bool,
    pub cidr: String,
    pub mtu: u16,
    pub origin_ip: Option<IpAddr>,
    /// CIDRs to route through the tunnel (split tunnel include). Empty = all.
    pub include_routes: Vec<String>,
    /// CIDRs to exclude from the tunnel (split tunnel exclude).
    pub exclude_routes: Vec<String>,
}

impl Default for L3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            cidr: "10.0.0.0/24".into(),
            mtu: 1500,
            origin_ip: None,
            include_routes: Vec::new(),
            exclude_routes: Vec::new(),
        }
    }
}

/// Sequential allocator for client IPs inside an IPv4 subnet.
#[derive(Debug, Clone)]
pub struct ClientIpAllocator {
    network: Ipv4Addr,
    prefix: u8,
    broadcast: u32,
    next: u32,
}

impl ClientIpAllocator {
    /// `prefix` is expected to be validated by the caller (1..=30). More
    /// specific prefixes such as `/31` and `/32` (longer than `/30`) cannot
    /// yield client addresses; `from_cidr` rejects those. `new` does not
    /// validate and assumes a previously validated prefix.
    pub fn new(network: Ipv4Addr, prefix: u8) -> Self {
        let host_bits = if prefix == 0 || prefix > 32 {
            32
        } else {
            32 - prefix as u32
        };
        let mask = if host_bits >= 32 {
            u32::MAX
        } else {
            (1u32 << host_bits) - 1
        };
        let base = if prefix == 0 || prefix > 32 {
            u32::from(network)
        } else {
            u32::from(network) & !mask
        };
        let broadcast = base | mask;
        // Start after the network address and the gateway (base + 1).
        let next = if prefix == 0 || prefix > 32 {
            broadcast // exhausted
        } else {
            base.saturating_add(2).min(broadcast)
        };
        Self {
            network: Ipv4Addr::from(base),
            prefix,
            broadcast,
            next,
        }
    }

    pub fn from_cidr(cidr: &str) -> Option<Self> {
        let (ip, plen) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        let plen: u8 = plen.parse().ok()?;
        if plen == 0 || plen > 30 {
            return None;
        }
        Some(Self::new(ip, plen))
    }

    pub fn allocate(&mut self) -> Option<IpAddr> {
        if self.prefix == 0 || self.prefix > 32 {
            return None;
        }
        loop {
            if self.next >= self.broadcast {
                return None;
            }
            let candidate = self.next;
            self.next = self.next.saturating_add(1);
            // Skip the network/gateway addresses defensively.
            let base = u32::from(self.network);
            if candidate == base || candidate == base.saturating_add(1) {
                continue;
            }
            return Some(IpAddr::V4(Ipv4Addr::from(candidate)));
        }
    }

    pub fn gateway(&self) -> IpAddr {
        let base = u32::from(self.network);
        IpAddr::V4(Ipv4Addr::from(base.saturating_add(1)))
    }
}

/// Split-tunnel decision: returns true if `ip` should be routed through the
/// tunnel given include/exclude CIDR lists.
pub fn split_tunnel_allowed(ip: IpAddr, includes: &[String], excludes: &[String]) -> bool {
    // Excludes take precedence.
    for e in excludes {
        if cidr_contains(e, ip) {
            return false;
        }
    }
    if includes.is_empty() {
        return true;
    }
    includes.iter().any(|i| cidr_contains(i, ip))
}

/// Handle ICMP for an IP packet, delegating to the proto packet helpers.
pub fn handle_icmp(
    packet: &tunneld_proto::packet::IpPacket,
    router_ip: IpAddr,
) -> Option<tunneld_proto::packet::IpPacket> {
    tunneld_proto::packet::handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn handle_icmp_packet(
    packet: &tunneld_proto::packet::IpPacket,
    router_ip: IpAddr,
) -> Option<tunneld_proto::packet::IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn process_icmp(
    packet: &tunneld_proto::packet::IpPacket,
    router_ip: IpAddr,
) -> Option<tunneld_proto::packet::IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn icmp_handle(
    packet: &tunneld_proto::packet::IpPacket,
    router_ip: IpAddr,
) -> Option<tunneld_proto::packet::IpPacket> {
    handle_icmp(packet, router_ip)
}

/// Alias for [`handle_icmp`].
pub fn handle_packet(
    packet: &tunneld_proto::packet::IpPacket,
    router_ip: IpAddr,
) -> Option<tunneld_proto::packet::IpPacket> {
    handle_icmp(packet, router_ip)
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    // Normalize/validate up front and delegate to the shared route parser so
    // split-tunnel decisions agree with the route table on malformed/boundary
    // inputs instead of reimplementing prefix matching here.
    let cidr = cidr.trim();
    if cidr.is_empty() {
        return false;
    }
    match crate::route::parse_cidr(cidr) {
        Some((net, plen)) => crate::route::contains(net, plen, ip),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_sequential() {
        let mut a = ClientIpAllocator::new("10.0.0.0".parse().unwrap(), 24);
        assert_eq!(a.allocate().unwrap().to_string(), "10.0.0.2");
        assert_eq!(a.allocate().unwrap().to_string(), "10.0.0.3");
        assert_eq!(a.gateway().to_string(), "10.0.0.1");
    }

    #[test]
    fn from_cidr() {
        let a = ClientIpAllocator::from_cidr("192.168.5.0/24").unwrap();
        assert_eq!(a.gateway().to_string(), "192.168.5.1");
    }

    #[test]
    fn split_tunnel_basic() {
        use std::net::IpAddr;
        let includes = vec!["10.0.0.0/8".to_string()];
        let excludes = vec!["10.1.2.3/32".to_string()];
        assert!(!split_tunnel_allowed(
            "10.1.2.3".parse::<IpAddr>().unwrap(),
            &includes,
            &excludes
        ));
        assert!(split_tunnel_allowed(
            "10.5.0.1".parse::<IpAddr>().unwrap(),
            &includes,
            &excludes
        ));
        assert!(!split_tunnel_allowed(
            "192.168.1.1".parse::<IpAddr>().unwrap(),
            &includes,
            &excludes
        ));
        // empty includes => all allowed (subject to excludes)
        assert!(split_tunnel_allowed(
            "192.168.1.1".parse::<IpAddr>().unwrap(),
            &[],
            &[]
        ));
    }

    #[test]
    fn from_cidr_rejects_bad_prefix() {
        assert!(ClientIpAllocator::from_cidr("10.0.0.0/0").is_none());
        assert!(ClientIpAllocator::from_cidr("10.0.0.0/33").is_none());
        assert!(ClientIpAllocator::from_cidr("10.0.0.0/abc").is_none());
    }

    #[test]
    fn allocator_general_prefix() {
        let mut a = ClientIpAllocator::from_cidr("10.0.0.0/30").unwrap();
        // /30: usable hosts .1 (gateway) and .2; client gets .2 only
        assert_eq!(a.allocate().unwrap().to_string(), "10.0.0.2");
        assert!(a.allocate().is_none());
    }
}
