# Configuration reference

tunneld uses TOML configuration files. Each binary also accepts CLI flags that
override or supplement the file (see each binary's `--help`).

## Origin (`tunneld-origin`)

File example: `examples/origin.toml`. Schema (`OriginConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `relay_url` | string | `""` | Relay address/URL to connect to (e.g. `127.0.0.1:4433`, `quic://host:4433`). |
| `tunnel_id` | string | `""` | Optional tunnel id (hex). Zero id is not registered as a routing key. |
| `account_tag` | string | `""` | Account tag used for registration/auth. |
| `tunnel_secret` | string | `""` | Shared secret (sent raw; relay compares hashed). |
| `ha_connections` | integer (u8) | `4` | Number of concurrent HA connections in config-managed mode. |
| `config_path` | string | `null` | Path to config file for hot-reload tracking. |
| `applied_version` | integer | `0` | Remote-applied config version (managed internally). |
| `remotely_managed` | bool | `false` | Whether config is remotely managed. |
| `local_target` | string | `null` | Local target for client-access bridge mode. |
| `route` | string | `null` | Route label registered with the relay. |
| `l3_enabled` | bool | `false` | Reserved for L3 activation (aliases: `icmp_l3`, `l3`, `enable_l3`, ...). Runtime gate `TUNNELD_L3_ENABLED=1` still required. |
| `l3_cidr` | string | `null` | CIDR for the L3 interface (alias `l3_cidr`, `icmp_l3_cidr`). |
| `l3_mtu` | integer (u16) | `null` | MTU for the L3 interface. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). Aliases: `dev`, `dev-mode`, `insecure`, `allow_unauthenticated`. |

CLI flags (origin): `--relay`, `--config`, `--account-tag`, `--tunnel-secret`,
`--ha-connections`, `--target`, `--account`, `--service-token`, `--dev-mode`,
`--management-listen`, `--management-label`, `--management-service-ip`,
`--management-diagnostics`, `--management-token`.

## Relay (`tunneld-relay`)

File example: `examples/relay.toml`. Schema (`RelayConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `listen` | string | `""` | Listen address (overrides `--listen`). |
| `domain` | string | `""` | Domain/SNI hint. |
| `service_token` | string | `null` | Service token (hashed for client auth). |
| `service_token_hash` | string | `null` | Pre-hashed service token (hex, 32 bytes). |
| `l3_enabled` | bool | `false` | Reserved L3 flag (same aliases as origin). |
| `l3_cidr` | string | `null` | L3 CIDR. |
| `l3_mtu` | integer (u16) | `null` | L3 MTU. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). |

CLI flags (relay): `--listen`, `--config`, `--service-token`,
`--service-token-hash`, `--dev-mode`, `--admin-listen`, `--admin-token`.

## Client (`tunneld-client`)

File example: `examples/client.toml`. Schema (`ClientConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `relay_url` | string | `""` | Relay address to connect to. |
| `service_token` | string | `""` | Service token presented to relay. |
| `local_listen` | string | `""` | Local UDP listen address. |
| `target` | string | `""` | Target label resolved by the relay. |
| `l3_enabled` | bool | `false` | Reserved L3 flag. |
| `l3_cidr` | string | `null` | L3 CIDR. |
| `l3_mtu` | integer (u16) | `null` | L3 MTU. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). |

CLI flags (client): `--config`, `--relay`, `--service-token`,
`--local-listen`, `--target`, `--dev-mode`.

## Environment variables

| Variable | Effect |
|---|---|
| `TUNNELD_L3_ENABLED=1` | Activate L3/TUN forwarding at runtime. |
| `TUNNELD_L3_IFACE` | TUN interface name (default `tun-tunneld`). |
| `TUNNELD_L3_IP` | TUN IP address (origin default `10.0.0.1`, client default `10.0.0.2`). |
| `TUNNELD_PRIVILEGED_E2E=1` | Enable privileged TUN integration tests. |
| `RUST_LOG` | Tracing filter (e.g. `info`, `tunneld_relay=debug`). |

## Hot reload

Origins in config-managed mode watch their config file (via `notify`) and
hot-reload on change. `applied_version` and `remotely_managed` are preserved
across reloads. Other binaries read config once at startup.