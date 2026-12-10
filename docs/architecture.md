# tunneld architecture

tunneld is a Rust workspace that provides a QUIC (and TCP/TLS fallback) tunnel
between an **origin** daemon, a **edge** edge, and an **access client**. It
also exposes HTTP/SOCKS5 proxy modes, UDP datagram forwarding, WebSocket access,
ICMP/L3 routing, management/observability endpoints, and multi-HA origin
connections.

## Workspace layout

| Crate | Role |
|---|---|
| `proto` (`tunneld-proto`) | Wire envelope + framing (postcard, length-delimited), protocol messages, packet parsing, datagram helpers. |
| `core` (`tunneld-core`) | TLS (dev) config, `TunnelTransport` trait (QUIC + yamux/TCP), shutdown token, config/auth helpers, metrics, routing/L3/TUN helpers. |
| `origin` (`tunneld-origin`) | Connector daemon. Registers with the edge, serves control streams, UDP datagram sessions, optional L3/TUN forwarding, management HTTP/WS server, multi-HA supervisor. |
| `edge` (`tunneld-edge`) | Edge server. QUIC + TCP/TLS listeners, origin registry, client open handling, TCP/HTTP/SOCKS5 proxy modes, UDP datagram edge, L3 forwarding, admin HTTP API, metrics. |
| `client` (`tunneld-client`) | Access client. QUIC or WebSocket to the edge, local UDP listener, optional L3/TUN forwarding. |
| `k8s` (`tunneld-k8s`) | Minimal Kubernetes ingress controller. Watches `Ingress` resources and syncs hostname->tunnel mappings into `EdgeState`. |

## Transport

- Primary transport is QUIC (`quinn`) with TLS.
- A TCP/TLS + yamux fallback path exists for environments where QUIC/UDP is
  blocked (`tcp://`, `tls://`, `yamux://`, `http://`, `https://` schemes).
- An HTTP/2 CONNECT-tunnel fallback is available (`http2://`, `h2://`) for
  restricted networks, sharing the TLS listener via ALPN.
- `TunnelTransport` abstracts bidirectional streams so the control plane can run
  over either transport.

## Control plane

- Origins dial the edge and send `RegisterConnection` (with `TunnelAuth`).
- The edge stores origin connections keyed by account tag and tunnel id.
- Clients (or eyeball proxies) trigger `ClientOpen`; the edge selects a healthy
  origin connection, opens a bi-stream to it, and bridges bytes.
- `TcpOpen`/`TcpAck` are used to ask an origin to connect to a target host/port.

## Data plane modes

1. **Direct TCP proxy** (`tcp_proxy`): edge listens on a TCP port and bridges to
   an origin-selected target (bastion mode).
2. **HTTP proxy** (`http_proxy`): supports `CONNECT` tunneling and plain HTTP
   request forwarding to the origin.
3. **SOCKS5 proxy** (`socks_proxy`): standard SOCKS5 CONNECT (no auth or
   username/password-less in dev) bridged to the origin.
4. **UDP datagrams**: QUIC datagrams carry `[session_id:u64][payload]` frames;
   the edge allocates edge session ids and registers them with the origin,
   which opens a connected UDP socket to the destination.
5. **WebSocket access**: edge accepts WebSocket clients and treats them like
   QUIC clients for datagram forwarding.
6. **ICMP/L3 routing (v2, feature-gated)**: when `TUNNELD_L3_ENABLED=1` and
   privileges permit, origins/clients open a TUN device; raw IP packets are
   forwarded as datagrams with session id `0`. Edge broadcasts L3 packets to
   connected clients/origin.

## Multi-HA origins

`OriginSupervisor` (used by `tunneld-origin` in config-managed mode) maintains
`ha_connections` concurrent registrations to the edge and hot-reloads config
from disk via `notify`.

## Management & observability

- Origin: axum HTTP/WS server (`/ping`, `/host_details`, `/metrics`,
  `/logs`, optional pprof). Token auth via query/header or loopback allow.
- Edge: admin HTTP API (`/metrics`, connection listing, etc.) on
  `admin_listen`.
- Prometheus metrics installed when available; build info recorded at startup.
- Structured tracing via `tracing-subscriber` (env filter).

## Security

- Dev TLS config uses rcgen-generated certificates (development only).
- Service tokens are hashed (SHA-256) and compared in constant time; dev mode
  disables auth but is restricted to loopback.
- Non-loopback management/admin binds without a token deny requests.

## Configuration & runtime gates

- Configuration is TOML, hot-reloadable for origins.
- L3/TUN activation is runtime-gated by `TUNNELD_L3_ENABLED=1` and
  `TUNNELD_PRIVILEGED_E2E=1` for privileged tests.
- Dev mode flags are loopback-only.

## Testing

- Unit tests in crates (`cargo test --workspace`).
- Integration tests: proxy modes, UDP echo, HTTP proxy e2e, fallback transport,
  L3 packet parsing.
- Fuzz smoke target for protocol packet parsing (see `fuzz/`).