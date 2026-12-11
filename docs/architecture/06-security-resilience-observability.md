# 06 — Security, Resilience & Observability

![Security, Resilience & Ops](./diagrams/06-security-resilience-ops.svg)

## 1. Security, TLS & Zero-Trust Policy (`core/src/{tls,auth,jwt}.rs`, `edge/src/policy.rs`)
- **Transport TLS (`tls.rs`)**: `rustls` with `TUNNELD_POST_QUANTUM` (`aws-lc-rs` ML-KEM), CA pinning, `CertResolver` disk hot-reload, and rotatable mTLS client cert resolver.
- **Registration Auth (`auth.rs`, `server.rs`)**: Argon2id PHC / constant-time verification (`verify_secret_auto`), empty allowlist fails closed, and per-tenant hostname ownership isolation (`EdgeState`).
- **Eyeball Zero-Trust (`jwt.rs`, `policy.rs`, `eyeball.rs`)**: `PolicyEngine` runs `JwtPolicy` (`HS256`/RSA/EC/EdDSA) + `PolicyHook`s (`ScopeHook`) and logs `policy_allow` / `policy_deny` to `AuditLog`.

## 2. Resilience, Backpressure & Drain (`core/src/{circuit_breaker,backpressure,reconnect,drain}.rs`)
- **Circuit Breaker & Backoff**: `CircuitBreaker` + jittered `Backoff` on `OriginConnection`.
- **Backpressure**: `StreamLimiter` + `BackpressureGuard` enforced on `edge` (`eyeball.rs`, `tcp_edge.rs`) and `origin` (`ingress.rs`, `proxy.rs`), returning `503` when saturated.
- **Drain & Cordon**: Graceful `CancellationToken` drain plus edge cordon (`POST /admin/cordon`) and per-tunnel drain (`POST /admin/tunnels/{id}/drain`).

## 3. Observability, Admin & Management APIs (`edge/src/admin.rs`, `origin/src/management.rs`, `core/src/{audit,metrics}.rs`)

| Surface | Key Endpoints | Backing Store / Notes |
| :--- | :--- | :--- |
| **Control Plane Admin API** (current `edge/src/admin.rs`; target `crates/control`) | `GET /admin/tunnels`, `/tenants`, `/usage`, `/admin/audit`, `/admin/ws`; `POST /admin/tunnels/{id}/drain`, `/admin/cordon` | Isolated target in `tunneld-control`; Bearer / `x-admin-token` constant-time auth + `RateLimiter` + centralized `core/audit.rs` |
| **Thin Edge Local Surface** (`tunneld-edge`) | `GET /health`, `/ready`, `/metrics` | Read-only local probes + Prometheus; mutations & audit storage trimmed out in target split |
| **Origin Management API** (`management.rs`) | `GET /ping`, `/health`, `/ready`, `/host_details`, `/config`, `/connections`, `/reload`, `/metrics`, `/logs` (WS), `/debug/pprof/*` | Exposes live `IngressTable`, `ConnTracker`, and reload status |
| **Prometheus Metrics** (`metrics.rs`) | `tunneld_connections_total`, `tunneld_connections_active`, `tunneld_streams_total`, `tunneld_streams_active`, `tunneld_request_duration_seconds`, `tunneld_datagram_drops_total` | `metrics-exporter-prometheus` |

## Related Open Issues
- [#8](https://github.com/devstroop/tunneld/issues/8) — OTLP distributed tracing
- [#23](https://github.com/devstroop/tunneld/issues/23) — ACME cert provisioning & SNI TLS passthrough
- [#24](https://github.com/devstroop/tunneld/issues/24) — OIDC/JWKS login flow & per-resource RBAC
- [#26](https://github.com/devstroop/tunneld/issues/26) — Diagnostic bundle exporter & watchdog
