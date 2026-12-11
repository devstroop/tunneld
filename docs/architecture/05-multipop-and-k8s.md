# 05 — Multi-PoP Mesh, Kubernetes & Deployment

![Multi-PoP Mesh & Deployment](./diagrams/05-multipop-k8s.svg)

## 1. Multi-PoP Edge Mesh (`crates/core/src/mesh.rs`, `crates/edge/src/mesh.rs`)

Each `tunneld-edge` PoP maintains local tunnel registrations alongside a peer PoP directory (`EdgeConfig` multi-PoP fields). When an eyeball arrives at **PoP A** for a tunnel registered only on **PoP B**, PoP A forwards the stream across edge-to-edge mesh transport with loop/hop protection.

```mermaid
flowchart LR
  Client["Eyeball Client"] --> PopA["Edge PoP A<br/>(mesh.rs peer lookup)"]
  PopA -->|"Cross-PoP Forward<br/>(hop/loop guard)"| PopB["Edge PoP B<br/>(Local EdgeState)"]
  PopB --> Origin["tunneld-origin"]
```

## 2. Kubernetes Ingress Sync (`crates/k8s`, `crates/edge/src/k8s.rs`)
- `K8sController` watches Kubernetes `Ingress` resources filtered by `ingress_class` and the `tunneld.io/tunnel-id` annotation.
- Extracts hostnames, reconciles mappings into `EdgeState`, and removes stale hostnames on `Ingress` deletion.

## 3. Production Deployment Topologies
- **Edge PoPs**: Stateless `tunneld-edge` instances behind Anycast / DNS / L4 load balancers.
- **Origin Connectors**: HA pairs/fleets of `tunneld-origin` running as systemd services, containers, or Kubernetes Deployments/sidecars with zero inbound ports.
- **Clients**: `tunneld-client` CLI / L3 TUN daemon for private CIDR, TCP, SOCKS5, and Bastion access.
