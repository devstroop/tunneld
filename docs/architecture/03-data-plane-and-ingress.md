# 03 — Data Plane, Routing & L7 Ingress Pipeline

![Data Plane & Protocols](./diagrams/03-data-plane-protocols.svg)

## 1. Edge Ingress Modes & Routing (`crates/edge`)

`tunneld-edge` exposes **6** data-plane proxy/ingress modes:

| Mode | Entrypoint | Routing / Selection |
| :--- | :--- | :--- |
| **HTTP / WebSocket** | `eyeball.rs` (`run_eyeball_listener`) | `router::resolve_transport_for_host` (strips `:port`, exact case-insensitive → single-label `*.domain` wildcard) |
| **Raw TCP** | `tcp_edge.rs` (`spawn_edge`) | `TcpOpen` over tunnel transport |
| **Bastion** | `tcp_edge.rs` (`spawn_edge`) | `TcpOpen` for SSH/RDP/DB bastion sessions |
| **HTTP CONNECT** | `tcp_edge.rs` (`handle_http_proxy`) | `TcpOpen` to requested `host:port` |
| **SOCKS5** | `tcp_edge.rs` (`handle_socks_proxy`) | `TcpOpen` to requested `host:port` |
| **UDP Datagrams** | `lib.rs` (`RegisterDatagramSession`) | `[session_id: u64 BE][payload]` (`MAX_DATAGRAM = 1200`) |

## 2. L7 Ingress Rule & Middleware Pipeline (`crates/origin/src/{ingress,proxy}.rs`)

`IngressTable` is stored in `SharedIngress = Arc<ArcSwap<IngressTable>>` for lock-free reads and atomic reloads (`replace_ingress_table` preserves accumulated counters).

```mermaid
flowchart LR
  Head["Envelope(HttpRequestHead)"] --> Match["IngressTable::match_request<br/>host (exact/wildcard) + path + methods + healthy + weight"]
  Match -->|No match| R404["404 Not Found"]
  Match -->|Matched| RL["Rate Limit Check"]
  RL -->|Exceeded| R429["429 Too Many Requests"]
  RL --> CORS["CORS / OPTIONS Preflight"]
  CORS --> JWT["Origin JWT Verification (if configured)"]
  JWT --> Hdr["Request Header Rewrites"]
  Hdr --> Up["shared_http_client() → http://upstream"]
  Up --> RespHdr["Response Header Rewrites → HttpResponseHead"]
```

## 3. Supported Origin Targets & Methods
- **HTTP Methods**: `IngressRule.methods` (empty or `["*"]` allows all; otherwise case-insensitive allowlist).
- **Target Schemes**:
  - `http://host:port` — supported via `shared_http_client()` (30s timeout).
  - `tcp://host:port` & `udp://host:port` — supported via `TcpOpen` and `RegisterDatagramSession`.
  - `https://host:port` — currently returns `502` (`"https upstream not supported"`, tracked in [#27](https://github.com/devstroop/tunneld/issues/27)).
  - `unix://`, `ws://`/`wss://` in `proxy.rs`, `http_status:<code>`, `hello_world` — tracked in [#28](https://github.com/devstroop/tunneld/issues/28).

## Related Open Issues
- [#1](https://github.com/devstroop/tunneld/issues/1), [#27](https://github.com/devstroop/tunneld/issues/27), [#28](https://github.com/devstroop/tunneld/issues/28)
