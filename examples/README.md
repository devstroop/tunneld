# Examples

Minimal configurations for a local dev run. All use `dev_mode = true` so no
real secrets are required; dev mode is loopback-only.

## Run

Terminal 1 (relay):

```
cargo run -p tunneld-relay -- --config examples/relay.toml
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

Proxy modes (SOCKS5/HTTP CONNECT/TCP bastion) are enabled via `spawn_relay` in
tests and the relay binary flags; see `docs/configuration.md`.