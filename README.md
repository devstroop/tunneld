# tunneld

A self-hosted Rust tunnel stack: QUIC (with TCP/TLS and HTTP/2 fallback)
between an **origin** daemon, an **edge** server, and an access **client**.

Features:
- HTTP/HTTPS proxy modes, SOCKS5, TCP proxy, bastion
- UDP datagram forwarding and WebSocket access
- ICMP/L3 routing with split tunneling and DNS proxy
- Multi-HA origin connections and multi-PoP mesh
- Ingress engine with weighted routing and health checks
- Zero Trust access tokens and multi-tenant isolation
- Management/observability endpoints, Prometheus metrics, tracing
- Production TLS (SNI), Argon2id auth, fuzzing, CI/CD

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration reference](docs/configuration.md)
- [Examples](examples/README.md)
- [Kubernetes deployment](docs/kubernetes.md)

## Build

```sh
cargo build --workspace
cargo test --workspace
```

## Run

```sh
# Edge
tunneld-edge --listen 0.0.0.0:4433 --dev-mode

# Origin
tunneld-origin --edge 127.0.0.1:4433 --dev-mode

# Client
tunneld-client --edge 127.0.0.1:4433 --target 127.0.0.1:8080
```

## Packaging

- Docker: `deploy/docker/`
- systemd: `deploy/systemd/`
- Install script: `scripts/install.sh`
- Kubernetes: `deploy/k8s/`

## License

Apache-2.0