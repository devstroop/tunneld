//! Simple in-memory IP route table with longest-prefix lookup.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub destination: String,
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub metric: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    routes: Vec<Route>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

    pub fn add_route(&mut self, route: Route) {
        self.routes.push(route);
    }

    pub fn remove_route(&mut self, destination: &str) {
        self.routes.retain(|r| r.destination != destination);
    }

    /// Add a route that targets a mesh peer (origin) identified by `gateway`.
    /// Stored with `interface = Some("mesh")` so callers can distinguish mesh
    /// routes from directly attached ones.
    pub fn add_mesh_route(&mut self, destination: impl Into<String>, gateway: IpAddr, metric: u32) {
        self.add_route(Route {
            destination: destination.into(),
            gateway: Some(gateway),
            interface: Some("mesh".into()),
            metric,
        });
    }

    /// Returns the routes that target mesh peers.
    pub fn mesh_routes(&self) -> Vec<&Route> {
        self.routes
            .iter()
            .filter(|r| r.interface.as_deref() == Some("mesh"))
            .collect()
    }

    /// Returns true if any mesh route covers `ip`.
    pub fn is_mesh_destination(&self, ip: IpAddr) -> bool {
        self.lookup(ip)
            .map(|r| r.interface.as_deref() == Some("mesh"))
            .unwrap_or(false)
    }

    pub fn list(&self) -> &[Route] {
        &self.routes
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&Route> {
        // Longest prefix wins; ties are broken by lower metric, then earlier
        // insertion order (stable). This lets mesh routes with equal prefix
        // lengths coexist deterministically.
        let mut best: Option<(u8, u32, usize)> = None; // (prefix_len, metric, index)
        for (idx, r) in self.routes.iter().enumerate() {
            if let Some((net, plen)) = parse_cidr(&r.destination) {
                if same_family(net, ip) && contains(net, plen, ip) {
                    match best {
                        Some((best_plen, best_metric, _)) => {
                            if plen > best_plen || (plen == best_plen && r.metric < best_metric) {
                                best = Some((plen, r.metric, idx));
                            }
                        }
                        None => best = Some((plen, r.metric, idx)),
                    }
                }
            }
        }
        best.map(|(_, _, idx)| &self.routes[idx])
    }
}

fn same_family(a: IpAddr, b: IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

/// Mask an IP address down to its network base for the given prefix length.
pub fn mask_address(ip: IpAddr, plen: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            if plen > 32 {
                // Invalid prefix: align with prefix_to_netmask, which returns
                // 0.0.0.0 for out-of-range lengths. contains() rejects these.
                let _ = v4;
                return IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0));
            }
            if plen == 0 {
                return IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0));
            }
            if plen >= 32 {
                return IpAddr::V4(v4);
            }
            let mask = !((1u32 << (32 - plen)) - 1);
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            if plen > 128 {
                let _ = v6;
                return IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
            }
            if plen == 0 {
                return IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
            }
            if plen >= 128 {
                return IpAddr::V6(v6);
            }
            let segs = v6.segments();
            let full = (plen / 16) as usize;
            let rem = plen % 16;
            let mut out = [0u16; 8];
            for k in 0..full {
                out[k] = segs[k];
            }
            if full < 8 && rem > 0 {
                let m = !((1u16 << (16 - rem)) - 1);
                out[full] = segs[full] & m;
            }
            IpAddr::V6(std::net::Ipv6Addr::from(out))
        }
    }
}

pub fn contains(net: IpAddr, plen: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            if plen > 32 {
                return false;
            }
            if plen == 0 {
                return true;
            }
            let mask = if plen >= 32 {
                u32::MAX
            } else {
                !((1u32 << (32 - plen)) - 1)
            };
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            if plen > 128 {
                return false;
            }
            if plen == 0 {
                return true;
            }
            let n = n.segments();
            let i = i.segments();
            let full = (plen / 16) as usize;
            let rem = plen % 16;
            for k in 0..full {
                if n[k] != i[k] {
                    return false;
                }
            }
            if rem > 0 && full < 8 {
                let mask = !((1u16 << (16 - rem)) - 1);
                if (n[full] & mask) != (i[full] & mask) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip, plen)) = s.split_once('/') {
        let ip: IpAddr = ip.parse().ok()?;
        let plen: u8 = plen.parse().ok()?;
        if ip.is_ipv4() {
            if plen > 32 {
                return None;
            }
        } else if plen > 128 {
            return None;
        }
        Some((ip, plen))
    } else {
        // Treat bare IP as host route.
        let ip: IpAddr = s.parse().ok()?;
        let plen = if ip.is_ipv4() { 32 } else { 128 };
        Some((ip, plen))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_longest_prefix() {
        let mut t = RouteTable::new();
        t.add_route(Route {
            destination: "10.0.0.0/8".into(),
            gateway: None,
            interface: Some("tun0".into()),
            metric: 100,
        });
        t.add_route(Route {
            destination: "10.1.2.0/24".into(),
            gateway: Some("10.0.0.1".parse().unwrap()),
            interface: None,
            metric: 10,
        });
        let r = t.lookup("10.1.2.3".parse().unwrap()).unwrap();
        assert_eq!(r.destination, "10.1.2.0/24");
        let r = t.lookup("10.5.5.5".parse().unwrap()).unwrap();
        assert_eq!(r.destination, "10.0.0.0/8");
    }

    #[test]
    fn remove_route() {
        let mut t = RouteTable::new();
        t.add_route(Route {
            destination: "192.168.0.0/16".into(),
            gateway: None,
            interface: None,
            metric: 0,
        });
        t.remove_route("192.168.0.0/16");
        assert!(t.lookup("192.168.1.1".parse().unwrap()).is_none());
    }

    #[test]
    fn ipv6_lookup() {
        let mut t = RouteTable::new();
        t.add_route(Route {
            destination: "2001:db8::/32".into(),
            gateway: None,
            interface: Some("tun0".into()),
            metric: 0,
        });
        assert!(t.lookup("2001:db8::1234".parse().unwrap()).is_some());
        assert!(t.lookup("2001:db9::1".parse().unwrap()).is_none());
    }
}
