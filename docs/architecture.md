# tunneld architecture

tunneld is a self-hosted Rust workspace that provides a QUIC (and TCP/TLS
fallback) tunnel between an **origin** daemon, an **edge** server, and an access
**client**. It also exposes HTTP/SOCKS5 proxy modes, UDP datagram forwarding,
WebSocket access, ICMP/L3 routing, management/observability endpoints, and
multi-HA origin connections.

## Workspace layout

| Crate | Role |
|---|---|
| `proto` (`tunneld-proto`) | Wire envelope + framing (postcard, length-delimited), protocol messages, packet parsing, datagram helpers. |
| `core` (`tunneld-core`) | TLS, `TunnelTransport` trait (QUIC + yamux/TCP + HTTP/2), shutdown, config/auth, metrics, routing/L3/TUN, DNS proxy. |
| `origin` (`tunneld-origin`) | Connector daemon. Registers with the edge, serves control streams, UDP datagram sessions, optional L3/TUN forwarding, management HTTP/WS server, multi-HA supervisor, ingress engine. |
| `edge` (`tunneld-edge`) | Edge server. QUIC + TCP/TLS listeners, origin registry, client open handling, TCP/HTTP/SOCKS5 proxy modes, UDP datagram relay, L3 forwarding, admin HTTP API, metrics, Zero Trust access, multi-tenant. |
| `client` (`tunneld-client`) | Access client. QUIC or WebSocket to the edge, local UDP listener, optional L3/TUN forwarding. |
| `k8s` (`tunneld-k8s`) | Kubernetes ingress controller that syncs Ingress hostnames to edge tunnel allowlists. |

## Transport

- Primary transport is QUIC (`quinn`) with TLS.
- Fallback paths: TCP/TLS + yamux, and HTTP/2 (via `http2://`/`h2://`).
- `TunnelTransport` abstracts bidirectional streams so the control plane can run
  over either transport.

## Control plane

- Origins dial the edge and send `RegisterConnection` (with `TunnelAuth`).
- The edge stores origin connections keyed by account tag and tunnel id, with
  hostname ownership and tenant scoping.
- Clients (or eyeball proxies) trigger `ClientOpen`; the edge selects a healthy
  origin connection, opens a bi-stream to it, and bridges bytes.
- `TcpOpen`/`TcpAck` ask an origin to connect to a target host/port.

## Data plane modes

1. **Direct TCP proxy** (`tcp_proxy`): edge listens on a TCP port and bridges to
   an origin-selected target (bastion mode).
2. **HTTP proxy** (`http_proxy`): supports `CONNECT` tunneling and plain HTTP
   request forwarding to the origin, with ingress routing.
3. **SOCKS5 proxy** (`socks_proxy`): standard SOCKS5 CONNECT bridged to the origin.
4. **UDP datagrams**: QUIC datagrams carry `[session_id:u64][payload]` frames.
5. **WebSocket access**: edge accepts WebSocket clients and treats them like
   QUIC clients for datagram forwarding.
6. **ICMP/L3 routing**: when `TUNNELD_L3_ENABLED=1` and privileges permit,
   origins/clients open a TUN device; raw IP packets are forwarded as datagrams
   with session id `0`. Includes split tunneling and a DNS proxy.
7. **Ingress engine**: hostname/path/method matching with weighted load
   balancing and active health checks.

## Multi-HA origins

`OriginSupervisor` maintains `ha_connections` concurrent registrations to the
edge and hot-reloads config from disk via `notify`.

## Management & observability

- Origin: axum HTTP/WS server (`/ping`, `/host_details`, `/metrics`, `/logs`).
- Edge: admin HTTP API (`/health`, `/ready`, `/version`, `/metrics`,
  connection/tenant listing).
- Prometheus metrics, tracing spans, structured JSON logs, request IDs.

## Security

- Production TLS: SNI-based cert store, CA/pinned verification, TLS min version,
  optional post-quantum provider via `TUNNELD_POST_QUANTUM=1`.
- Argon2id secret hashing, constant-time verification, rotation, rate limiting.
- Input validation, hostname ownership enforcement, fuzzing.
- Zero Trust access tokens for eyeball HTTP access.
- Multi-tenant isolation and per-tenant quotas.

## Configuration & runtime gates

- Configuration is TOML, hot-reloadable for origins.
- L3/TUN activation is runtime-gated by `TUNNELD_L3_ENABLED=1`.
- Dev mode flags are loopback-only.

## Testing

- Unit tests in crates (`cargo test --workspace`).
- Integration tests: proxy modes, UDP echo, HTTP proxy e2e, fallback transport,
  L3 packet parsing, tenant isolation.
- Fuzz smoke targets for protocol and packet parsing.
EOF
echo done