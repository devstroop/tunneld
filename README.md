# tunneld

A self-hosted Rust reverse-tunnel, L4/L7 proxy, and L3 private networking stack: **QUIC** (with **HTTP/2**, **Yamux/TLS**, and **WebSocket** fallback racing) connecting private **origin** daemons (`tunneld-origin`), **edge** PoPs (`tunneld-edge`), and access **clients** (`tunneld-client`) without opening inbound firewall ports.

```mermaid
flowchart LR
  Eyeball["Public Eyeballs (HTTP/WS/TLS)"] --> Edge["Thin tunneld-edge<br/>Router · Policy Enforcer · /healthz /readyz /metrics"]
  Client["tunneld-client<br/>TCP · WebSocket · L3 TUN"] --> Edge
  Control["tunneld-control<br/>Admin API · OIDC/RBAC · ACME · K8s Sync · AuditLog"] <-.->|"Outbound mTLS ControlSync<br/>(Signed EdgeSnapshot ↔ Telemetry)"| Edge
  Edge <-->|"Outbound Tunnel<br/>QUIC · H2 · Yamux · WS"| FW["Firewall / NAT<br/>Inbound Ports: NONE"]
  FW <--> Origin["tunneld-origin<br/>HA Supervisor · Ingress · Proxy"]
  Origin --> Upstream["Private Services<br/>http:// · tcp:// · udp://"]
```

> Full visual overview: [01-overview-topology.svg](docs/architecture/diagrams/01-overview-topology.svg) · Complete guide: [Architecture Book](docs/architecture.md)

## Features

- **Multi-Transport Fallback Racing**: QUIC (`quinn`), HTTP/2 (`h2`), Yamux over TLS-over-TCP, and WebSocket (`transport/racing.rs`)
- **L4/L7 Proxy Modes**: HTTP/HTTPS edge termination, WebSocket, raw TCP, HTTP CONNECT, SOCKS5, Bastion, and UDP datagrams
- **L7 Ingress & Middleware**: `ArcSwap<IngressTable>` with host/wildcard/path/method matching, weighted tiers, active health checks, rate limiting, header rewrites, CORS, and JWT checks
- **L3 Private Routing & DNS**: Linux TUN / macOS `utun` (`sid=0`), `ClientIpAllocator`, longest-prefix IPv4/IPv6 CIDR routing, ICMP echo/TTL, split-DNS proxy, and Quick Tunnels (`--url`)
- **Zero-Trust Security**: Post-quantum ML-KEM TLS (`TUNNELD_POST_QUANTUM`), rotatable mTLS, Argon2id auth, JWT policy engine (`policy.rs`), and multi-tenant isolation
- **Resilience & Operations**: Dynamic HA `ConnTracker`, `CircuitBreaker`, `StreamLimiter` backpressure, Prometheus metrics, and Kubernetes `Ingress` sync (`tunneld-k8s`)
- **Control Plane**: Separate `tunneld-control` binary owns the Admin Control API (`/admin/tunnels`, `/drain`, `/cordon`, `/audit`), tenant/token authority, OIDC/RBAC/ACME, centralized `AuditLog`, and K8s sync; thin `tunneld-edge` keeps only `/healthz`, `/readyz`, and `/metrics`

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `tunneld-proto` | `FrameCodec`, `postcard` `Envelope`, `MessageKind`, datagram & IP/ICMP packet codecs |
| `tunneld-core` | Transports (`quinn`, `h2`, `yamux`, `racing`), TLS/PQ, auth, JWT, audit log, mesh, L3/TUN, metrics |
| `tunneld-control` | Admin Control API, tenant/token authority, OIDC/RBAC/ACME, centralized `AuditLog`, K8s sync target, air-gappable management plane |
| `tunneld-edge` | Thin data-plane forwarder: eyeball HTTP/WS listener, hostname `router`, TCP/SOCKS5/Bastion proxies, read-only policy enforcer, ControlSync client, `/healthz` `/readyz` `/metrics` |
| `tunneld-origin` | `OriginSupervisor`, `OriginConnection`, `IngressTable` + L7 middleware, HTTP/TCP/UDP proxy, management API |
| `tunneld-client` | Client CLI/library for TCP, WebSocket, and L3 TUN access |
| `tunneld-k8s` | Standalone Kubernetes `Ingress` controller syncing routes to `tunneld-control` |

## Documentation & Architecture Book

- [Architecture Index](docs/architecture.md)
  - [01 — System Overview & Transports](docs/architecture/01-overview-and-transports.md)
  - [02 — Control Plane, HA & Wire Protocol](docs/architecture/02-control-plane-and-ha.md)
  - [03 — Data Plane, Routing & L7 Ingress](docs/architecture/03-data-plane-and-ingress.md)
  - [04 — L3 Mesh, Split-DNS & Quick Tunnels](docs/architecture/04-l3-mesh-and-split-dns.md)
  - [05 — Multi-PoP Mesh & Kubernetes](docs/architecture/05-multipop-and-k8s.md)
  - [06 — Security, Resilience & Observability](docs/architecture/06-security-resilience-observability.md)
  - [07 — Ecosystem Comparison (`tunneld` vs `cloudflared` vs `Pangolin`)](docs/architecture/07-ecosystem-comparison.md)
- [Configuration reference](docs/configuration.md)
- [Kubernetes deployment](docs/kubernetes.md)
- [Examples](examples/README.md)

## Build & Test

```sh
cargo build --workspace
cargo test --workspace
```

## Run (Dev Mode)

```sh
# Edge
cargo run --bin tunneld-edge -- --listen 0.0.0.0:4433 --dev-mode

# Origin
cargo run --bin tunneld-origin -- --edge 127.0.0.1:4433 --dev-mode

# Client
cargo run --bin tunneld-client -- --edge 127.0.0.1:4433 --target 127.0.0.1:8080
```

## Packaging

- Docker: `deploy/docker/`
- systemd: `deploy/systemd/`
- Install script: `scripts/install.sh`
- Kubernetes: `deploy/k8s/`

## License

Apache-2.0
