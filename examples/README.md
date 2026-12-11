# Examples

Minimal configurations for a local dev run. All use `dev_mode = true` so no
real secrets are required; dev mode is loopback-only.

## Run

Terminal 1 (edge):

```
cargo run -p tunneld-edge -- --config examples/edge.toml
```

Terminal 2 (origin):

```
cargo run -p tunneld-origin -- --config examples/origin.toml
```

Terminal 3 (client):

```
cargo run -p tunneld-client -- --config examples/client.toml
```

Then send UDP packets to `127.0.0.1:8080`; they are forwarded through the
tunnel to the origin's configured target.

Proxy modes (SOCKS5/HTTP CONNECT/TCP bastion) are enabled via `spawn_edge` in
tests and the edge binary flags; see `docs/configuration.md`.