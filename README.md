# tunneld

A Rust tunnel: QUIC (with TCP/TLS fallback) between an origin daemon, a relay
edge, and an access client. Includes HTTP/SOCKS5 proxy modes, UDP datagrams,
WebSocket access, ICMP/L3 routing, and management/observability endpoints.

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration reference](docs/configuration.md)
- [Examples](examples/README.md)

## Build

```
cargo build --workspace
cargo test --workspace
```

## Packaging

- Docker: `deploy/docker/`
- systemd: `deploy/systemd/`
- Install script: `scripts/install.sh`