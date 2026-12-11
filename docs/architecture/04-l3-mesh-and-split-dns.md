# 04 — L3 Private Routing, Split-DNS & Quick Tunnels

![L3 & Private Routing](./diagrams/04-l3-private-routing.svg)

## 1. L3 Private Routing & Mesh (`crates/core/src/{l3,route,tun}.rs`, `crates/proto/src/packet.rs`)

- **TUN Encapsulation (`sid = 0`)**: IP packets (`IPv4`, `IPv6`, `ICMP`) share the datagram frame format `[session_id: u64 BE][payload]` with `session_id = 0` reserved for L3 packets.
- **IP Allocation & Split-Tunnel ACLs**: `ClientIpAllocator` allocates virtual IPs from a CIDR range; `split_tunnel_allowed(ip, includes, excludes)` enforces include/exclude CIDRs.
- **Longest-Prefix Routing**: `route.rs` performs IPv4/IPv6 longest-prefix CIDR matching with multi-origin mesh route support.
- **ICMP Handling**: `proto/src/packet.rs` parses and builds ICMP echo replies and TTL-exceeded packets without requiring raw sockets on unprivileged origins.
- **Platform TUN (`tun.rs`)**: Linux `TUN` and macOS `utun` are implemented (gated by privilege checks / `TUNNELD_L3_ENABLED=1`); Windows `Wintun` is tracked in [#9](https://github.com/devstroop/tunneld/issues/9).

```mermaid
flowchart LR
  App["Private IP Traffic (10.x / fc00::)"] --> Tun["TunDevice (Linux TUN / macOS utun)"]
  Tun --> Client["tunneld-client (split_tunnel_allowed)"]
  Client -->|"datagram sid=0"| Edge["tunneld-edge (RouteTable longest-prefix)"]
  Edge -->|"datagram sid=0"| Origin["tunneld-origin"]
  Origin --> Target["Private CIDR / ICMP Echo"]
```

## 2. Split-DNS & Ephemeral Quick Tunnels (`crates/core/src/{dns,quick_tunnel}.rs`)
- **Split-DNS (`dns.rs`)**: `run_dns_proxy` intercepts DNS queries matching configured private domain suffixes and forwards others upstream.
- **Quick Tunnels (`quick_tunnel.rs`, `tunneld-origin --url`)**: Generates ephemeral 16-byte tunnel IDs and public URLs without pre-provisioned credentials.

## Related Open Issues
- [#9](https://github.com/devstroop/tunneld/issues/9) — Windows `Wintun` TUN support
- [#25](https://github.com/devstroop/tunneld/issues/25) — Granular per-app `tunneld-client` target ACLs
