# 02 — Control Plane, HA Lifecycle & Wire Protocol

![Control Plane & HA](./diagrams/02-control-plane-ha.svg)

## 1. Origin HA Supervisor & `ConnTracker`

`OriginSupervisor` (`crates/origin/src/supervisor.rs`) manages `N = ha_connections.max(1)` outbound `OriginConnection` tasks (`crates/origin/src/connection.rs`).
- `compute_reconcile_actions(current, target_ha)` computes `(to_spawn, to_drain)` indices dynamically on config changes.
- `ConnTracker` tracks per-`conn_index` state accurately: `Connecting` (attempt started) → `Connected` (only after `RegisterConnectionResponse` succeeds) → `Draining` → `Disconnected`.
- On reconnect failure, `CircuitBreaker` + `Backoff` with jitter prevent thundering herds.

```mermaid
stateDiagram-v2
  [*] --> Connecting: spawn_conn / connect_once
  Connecting --> Connected: RegisterConnectionResponse OK
  Connecting --> Disconnected: connect_once Err / circuit open
  Connected --> Draining: CancellationToken / scale-down
  Connected --> Disconnected: stream closed
  Draining --> Disconnected: graceful unregister
```

## 2. Wire Protocol Sequence Flows (`crates/proto/src/lib.rs`)

```mermaid
sequenceDiagram
  participant E as tunneld-edge
  participant O as tunneld-origin

  O->>E: Envelope(RegisterConnection: auth, tunnel_id, conn_index, config_hash)
  E-->>O: Envelope(RegisterConnectionResponse: conn_uuid, location, remotely_managed)
  E->>O: Envelope(UpdateConfiguration: version, config_bytes)
  O-->>E: Envelope(UpdateConfigurationResponse: latest_applied_version, err)
  E->>O: Envelope(Heartbeat)
  O-->>E: Envelope(HeartbeatAck)
```

## 3. Tokio Concurrency & Shutdown Tree
- Root `CancellationToken` propagates to `OriginSupervisor` / `Edge` listeners, management/admin HTTP servers, config watcher (`watch_config`), and per-connection child tokens.
- Both `tunneld-edge.rs` and `tunneld-origin.rs` track spawned `JoinHandle`s via `Option` in `tokio::select!` to avoid polling completed handles during shutdown.

## 4. Wire Protocol Evolution & Hot-Path Framing (Proposal)

```mermaid
flowchart LR
  subgraph Control["Control RPC Stream (Keep Envelope)"]
    C1["RegisterConnection + capabilities: u64"] --> C2["RegisterConnectionResponse + negotiated_caps"]
    C2 --> C3["UpdateConfiguration / Heartbeat / ProtoErrorPayload"]
  end
  subgraph DataV2["Data Bi-Stream v2 (Zero-Copy Hot Path)"]
    V2A["1-Shot Envelope Header + traceparent"] --> V2B["Ack"]
    V2B --> V2C["Raw Byte Stream (copy_bidirectional)"]
  end
```

- **Current (`v1`)**: `Envelope { version, kind, payload }` wraps every `BodyChunk` slice.
- **Proposed (`v2`)**: Negotiate `capabilities: u64` + `min_protocol_version` on registration ([#20](https://github.com/devstroop/tunneld/issues/20)), switch data streams after a 1-shot header + `traceparent` to raw zero-copy streaming ([#21](https://github.com/devstroop/tunneld/issues/21)), and use typed `ProtoErrorPayload`.

## Related Open Issues
- [#2](https://github.com/devstroop/tunneld/issues/2), [#15](https://github.com/devstroop/tunneld/issues/15), [#20](https://github.com/devstroop/tunneld/issues/20), [#21](https://github.com/devstroop/tunneld/issues/21)
