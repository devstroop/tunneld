# tunneld System Architecture

`tunneld` is an outbound-only, zero-trust reverse tunnel, L4/L7 proxy, and L3 private routing platform written in Rust. This directory mirrors the multi-page architecture design (`board.jam`) into **text-first Markdown + Mermaid diagrams + exported SVGs** so both human contributors and text-only developer agents can understand, navigate, and extend the codebase.

## Architecture Book (Pages 01–07)

| Page | Document | SVG Diagram | Scope |
| :--- | :--- | :--- | :--- |
| **01** | [Overview & Transports](./architecture/01-overview-and-transports.md) | [01-overview-topology.svg](./architecture/diagrams/01-overview-topology.svg) | Thin Edge / Control Plane split, outbound-only topology, `TunnelTransport` fallback ladder |
| **02** | [Control Plane & HA](./architecture/02-control-plane-and-ha.md) | [02-control-plane-ha.svg](./architecture/diagrams/02-control-plane-ha.svg) | `tunneld-control` vs thin `tunneld-edge`, `OriginSupervisor`, `ConnTracker`, `Envelope` RPC, Wire v2 |
| **03** | [Data Plane & L7 Ingress](./architecture/03-data-plane-and-ingress.md) | [03-data-plane-protocols.svg](./architecture/diagrams/03-data-plane-protocols.svg) | 6 traffic modes, `router.rs`, `IngressTable`, L7 middleware, upstream targets |
| **04** | [L3 Mesh, Split-DNS & Quick Tunnels](./architecture/04-l3-mesh-and-split-dns.md) | [04-l3-private-routing.svg](./architecture/diagrams/04-l3-private-routing.svg) | TUN (`sid=0`), CIDR routing, ICMP, `dns.rs` split-DNS, `quick_tunnel.rs` |
| **05** | [Multi-PoP Mesh & Kubernetes](./architecture/05-multipop-and-k8s.md) | [05-multipop-k8s.svg](./architecture/diagrams/05-multipop-k8s.svg) | Centralized `tunneld-control`, thin VPS PoPs, `mesh.rs`, `tunneld-k8s` |
| **06** | [Security, Resilience & Observability](./architecture/06-security-resilience-observability.md) | [06-security-resilience-ops.svg](./architecture/diagrams/06-security-resilience-ops.svg) | ML-KEM PQ TLS, mTLS, Argon2id, local JWT enforcer, Control Admin API & `AuditLog` |
| **07** | [Ecosystem Comparison](./architecture/07-ecosystem-comparison.md) | [07-ecosystem-comparison.svg](./architecture/diagrams/07-ecosystem-comparison.svg) | `tunneld` (`control` + thin `edge`) vs `cloudflared` vs `Pangolin (fosrl)` |

## Workspace Crate Map (Current & Target Control/Data Split)

```mermaid
flowchart LR
  k8s["tunneld-k8s<br/>K8s Ingress Sync Controller"] -->|"current: syncs EdgeState<br/>target: syncs tunneld-control"| control["tunneld-control (Target Crate)<br/>Admin API, IdP/OIDC, RBAC, ACME, AuditLog"]
  control -.->|"Target: mTLS ControlSync<br/>(Signed EdgeSnapshot)"| edge
  edge["tunneld-edge (Thin Data Plane)<br/>Eyeball, Router, TCP/SOCKS/Bastion, ArcSwap Policy Cache"] --> core
  origin["tunneld-origin<br/>OriginSupervisor, Connection, IngressTable, Proxy, Mgmt"] --> core
  client["tunneld-client<br/>TCP/WS/L3 TUN Client"] --> core
  control -.-> core
  core["tunneld-core<br/>Transport, TLS, Auth, JWT, Audit, Mesh, L3, Metrics"] --> proto["tunneld-proto<br/>Envelope, MessageKind, FrameCodec, IP/ICMP"]
```

## Non-Negotiable Architectural Invariants
1. **Outbound-only origins**: `tunneld-origin` dials `tunneld-edge`; origins never expose inbound firewall ports.
2. **Fail-closed auth & tenant isolation**: Empty allowlists admit nothing; hostname ownership is scoped per tenant (`EdgeState`); poisoned locks fail closed (`401`).
3. **Bounded memory & backpressure**: `MAX_FRAME_SIZE` (16 MiB) on `FrameCodec`; `StreamLimiter` + `BackpressureGuard` on hot stream paths; `MAX_DATAGRAM` (1200 B) on UDP/L3 datagrams.
4. **Lock-free read hot paths**: `ArcSwap<IngressTable>` and `SharedConfig<T>` (`arc-swap`) allow zero-downtime config reloads without blocking active requests.
