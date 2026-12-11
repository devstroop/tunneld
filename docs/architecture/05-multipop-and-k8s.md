# 05 — Multi-PoP Mesh, Kubernetes & Deployment

![Multi-PoP Mesh & Deployment](./diagrams/05-multipop-k8s.svg)

## 1. Centralized Control & Multi-PoP Edge Mesh (`crates/control`, `core/mesh.rs`, `edge/mesh.rs`)

- **Control-Plane Consistency (Target)**: A centralized `tunneld-control` instance signs and fans out one authoritative `EdgeSnapshot` (routes, JWT/RBAC policy, revocations, cordon/drain) across all connected thin edges via outbound mTLS `ControlSync`, eliminating multi-edge admin split-brain.
- **Data-Plane Cross-PoP Mesh**: Each thin `tunneld-edge` PoP maintains local connected `origin` registrations alongside a peer PoP directory. When an eyeball arrives at **PoP A** for a tunnel registered only on **PoP B**, PoP A forwards the stream across edge-to-edge mesh transport with loop/hop protection.

```mermaid
flowchart LR
  K8s["tunneld-k8s<br/>Ingress Controller"] -->|"Target: Ingress Sync"| Ctrl["tunneld-control<br/>Single Source of Truth"]
  Ctrl -.->|"mTLS ControlSync"| PopA["Thin Edge PoP A<br/>(mesh.rs peer lookup)"]
  Ctrl -.->|"mTLS ControlSync"| PopB["Thin Edge PoP B<br/>(Local EdgeState)"]
  Client["Eyeball Client"] --> PopA
  PopA -->|"Cross-PoP Forward<br/>(hop/loop guard)"| PopB
  PopB --> Origin["tunneld-origin"]
```

## 2. Kubernetes Ingress Sync (`crates/k8s`, `crates/edge/src/k8s.rs` current / `crates/control` target)
- `K8sController` watches Kubernetes `Ingress` resources filtered by `ingress_class` and the `tunneld.io/tunnel-id` annotation.
- Extracts hostnames, reconciles mappings into `EdgeState` today (and into `tunneld-control` under the target split so `kube`/`k8s-openapi` dependencies are removed from thin `tunneld-edge`), and removes stale hostnames on `Ingress` deletion.

## 3. Production Deployment Topologies
- **Control Plane (`tunneld-control`)**: Standalone management service runnable in a private VPC or internal network; edges dial outbound mTLS to pull snapshots and stream audit/telemetry batches.
- **Thin Edge PoPs (`tunneld-edge`)**: Lightweight, fate-isolated data-plane nodes sized for tiny VPS servers behind Anycast / DNS / L4 load balancers.
- **Origin Connectors & Clients**: HA fleets of `tunneld-origin` (zero inbound ports) + `tunneld-client` CLI / L3 TUN daemon.
