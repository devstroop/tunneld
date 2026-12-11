# 07 — Ecosystem Architecture Comparison (`tunneld` vs `cloudflared` vs `Pangolin`)

![Ecosystem Comparison](./diagrams/07-ecosystem-comparison.svg)

## Side-by-Side Comparison

| Dimension | `tunneld` (Rust) | `cloudflared` (Go) | `Pangolin / fosrl` (Go/TS) |
| :--- | :--- | :--- | :--- |
| **Tunnel Transport** | QUIC + HTTP/2 + Yamux + WS (`transport/racing.rs`) | QUIC v3 + HTTP/2 + WS | WireGuard UDP (`Gerbil` ↔ `Newt` `netstack`) |
| **Firewall Traversal** | Multi-protocol fallback down to H2/WS | Multi-protocol fallback down to WS | UDP hole punching (`Gerbil` / `Olm`) |
| **Control RPC** | `postcard` `Envelope` (`FrameCodec`) | Cap'n Proto (`tunnelrpc/`) | HTTP REST / Traefik dynamic config |
| **Edge L7/L4 Proxy** | Built-in `hyper`/`axum` + `router.rs` + `tcp_edge` | External Cloudflare Anycast Edge | External Traefik + `Gerbil` SNI Proxy |
| **Zero-Trust Auth** | Built-in Argon2id + JWT `policy.rs` + mTLS | External Cloudflare Access / mTLS | `Badger` forward-auth + IdP/OIDC + RBAC |
| **L3 / Private Mesh** | TUN (`sid=0`), `ClientIpAllocator`, split-DNS | WARP TUN + split-DNS + CIDR routes | WireGuard overlay + `Olm` per-app VPN |
| **Multi-PoP & K8s** | Embedded `mesh.rs` + `tunneld-k8s` | External Anycast + DNS SRV `edgediscovery` | Single/VPS `Gerbil` + Traefik deployment |
| **Diagnostics** | Admin Control API, `AuditLog`, Prometheus | `diagnostic/` bundle + `overwatch/` + Prom | Pangolin Dashboard + `Gerbil` bandwidth API |

## Architectural Synthesis & Adoption Candidates
1. **Core `tunneld` Differentiators**: Single-stack Rust workspace owning edge, origin, client, and K8s controller; multi-protocol racing works where WireGuard-only UDP is blocked.
2. **Patterns from `cloudflared`**: `edgediscovery` DNS SRV PoP selection ([#22](https://github.com/devstroop/tunneld/issues/22)), `diagnostic` runtime bundle + `overwatch` watchdog ([#26](https://github.com/devstroop/tunneld/issues/26)), 1-shot stream headers ([#21](https://github.com/devstroop/tunneld/issues/21)).
3. **Patterns from `Pangolin (fosrl)`**: `Badger`-style OIDC/IdP login & per-resource RBAC ([#24](https://github.com/devstroop/tunneld/issues/24)), automated ACME certs & SNI passthrough ([#23](https://github.com/devstroop/tunneld/issues/23)), and `Olm`-style per-app client ACLs ([#25](https://github.com/devstroop/tunneld/issues/25)).
