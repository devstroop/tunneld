# Configuration reference

tunneld uses TOML configuration files. Each binary also accepts CLI flags that
override or supplement the file (see each binary's `--help`).

## Origin (`tunneld-origin`)

File example: `examples/origin.toml`. Schema (`OriginConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `edge_url` | string | `""` | Edge address/URL to connect to (e.g. `127.0.0.1:4433`, `quic://host:4433`). |
| `tunnel_id` | string | `""` | Optional tunnel id (hex). Zero id is not registered as a routing key. |
| `account_tag` | string | `""` | Account tag used for registration/auth. |
| `tunnel_secret` | string | `""` | Shared secret (sent raw; edge compares hashed). |
| `ha_connections` | integer (u8) | `4` | Number of concurrent HA connections in config-managed mode. |
| `config_path` | string | `null` | Path to config file for hot-reload tracking. |
| `applied_version` | integer | `0` | Remote-applied config version (managed internally). |
| `remotely_managed` | bool | `false` | Whether config is remotely managed. |
| `local_target` | string | `null` | Local target for client-access bridge mode. |
| `route` | string | `null` | Route label registered with the edge. |
| `l3_enabled` | bool | `false` | Reserved for L3 activation. Runtime gate `TUNNELD_L3_ENABLED=1` still required. |
| `l3_cidr` | string | `null` | CIDR for the L3 interface. |
| `l3_mtu` | integer (u16) | `null` | MTU for the L3 interface. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). |
| `cert_path` | string | `null` | TLS client certificate path (aliases: `cert`, `tls_cert`). |
| `key_path` | string | `null` | TLS client key path. |
| `certs_dir` | string | `null` | Directory of TLS certificates. |
| `ca_path` | string | `null` | CA bundle for verifying the edge. |
| `pinned_cert` | string | `null` | Pinned edge certificate. |
| `tls_min_version` | string | `null` | Minimum TLS version (`1.2` or `1.3`). |
| `post_quantum` | bool | `false` | Use post-quantum crypto provider. |

CLI flags (origin): `--edge`, `--config`, `--account-tag`, `--tunnel-secret`,
`--ha-connections`, `--target`, `--account`, `--service-token`, `--dev-mode`,
`--management-listen`, `--management-label`, `--management-service-ip`,
`--management-diagnostics`, `--management-token`,
`--cert`, `--key`, `--certs-dir`, `--ca`, `--pinned-cert`, `--tls-min`.

## Edge (`tunneld-edge`)

File example: `examples/edge.toml`. Schema (`EdgeConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `listen` | string | `""` | Listen address (overrides `--listen`). |
| `domain` | string | `""` | Domain/SNI hint. |
| `service_token` | string | `null` | Service token (hashed for client auth). |
| `service_token_hash` | string | `null` | Pre-hashed service token (Argon2id PHC or hex). |
| `access_token` | string | `null` | Zero Trust access token (hashed). |
| `access_token_hash` | string | `null` | Pre-hashed access token. |
| `max_connections` | integer | `null` | Maximum concurrent edge connections. |
| `max_connections_per_tenant` | integer | `null` | Default per-tenant connection limit. |
| `default_tenant_max_connections` | integer | `null` | Fallback per-tenant limit. |
| `default_tenant_quota` | object | `null` | Default tenant quota. |
| `tenant_quotas` | array | `[]` | Per-tenant quota overrides. |
| `tenants` | array | `[]` | Tenant definitions. |
| `tenant_limits` | array | `[]` | Per-tenant connection limits. |
| `l3_enabled` | bool | `false` | Reserved L3 flag. |
| `l3_cidr` | string | `null` | L3 CIDR. |
| `l3_mtu` | integer (u16) | `null` | L3 MTU. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). |
| `cert_path` | string | `null` | TLS server certificate. |
| `key_path` | string | `null` | TLS server key. |
| `certs_dir` | string | `null` | Directory of TLS certificates (SNI). |
| `ca_path` | string | `null` | CA bundle. |
| `pinned_cert` | string | `null` | Pinned certificate. |
| `tls_min_version` | string | `null` | Minimum TLS version. |
| `post_quantum` | bool | `false` | Use post-quantum crypto provider. |

CLI flags (edge): `--listen`, `--config`, `--service-token`,
`--service-token-hash`, `--access-token`, `--access-token-hash`,
`--max-connections`, `--dev-mode`, `--admin-listen`, `--admin-token`,
`--cert`, `--key`, `--certs-dir`, `--ca`, `--pinned-cert`, `--tls-min`.

## Client (`tunneld-client`)

File example: `examples/client.toml`. Schema (`ClientConfig`):

| Key | Type | Default | Description |
|---|---|---|---|
| `edge_url` | string | `""` | Edge address to connect to. |
| `service_token` | string | `""` | Service token presented to edge. |
| `local_listen` | string | `""` | Local UDP listen address. |
| `target` | string | `""` | Target label resolved by the edge. |
| `l3_enabled` | bool | `false` | Reserved L3 flag. |
| `l3_cidr` | string | `null` | L3 CIDR. |
| `l3_mtu` | integer (u16) | `null` | L3 MTU. |
| `dev_mode` | bool | `false` | Disable auth (loopback only). |
| `ca_path` | string | `null` | CA bundle for verifying the edge. |
| `pinned_cert` | string | `null` | Pinned edge certificate. |
| `tls_min_version` | string | `null` | Minimum TLS version. |
| `post_quantum` | bool | `false` | Use post-quantum crypto provider. |

CLI flags (client): `--config`, `--edge`, `--service-token`,
`--local-listen`, `--target`, `--dev-mode`.

## L3 / split tunnel

`L3Config` fields: `enabled`, `cidr`, `mtu`, `origin_ip`,
`include_routes` (CIDRs routed through the tunnel; empty = all),
`exclude_routes` (CIDRs excluded from the tunnel).

## Environment variables

| Variable | Effect |
|---|---|
| `TUNNELD_L3_ENABLED=1` | Activate L3/TUN forwarding at runtime. |
| `TUNNELD_L3_IFACE` | TUN interface name (default `tun-tunneld`). |
| `TUNNELD_L3_IP` | TUN IP address (origin default `10.0.0.1`, client default `10.0.0.2`). |
| `TUNNELD_PRIVILEGED_E2E=1` | Enable privileged TUN integration tests. |
| `TUNNELD_POST_QUANTUM=1` | Use post-quantum crypto provider. |
| `TUNNELD_TUNNEL_SECRET` | Hashed into edge service token at startup. |
| `TUNNELD_ACCESS_TOKEN` | Hashed into edge access token at startup. |
| `TUNNELD_ACCESS_TOKEN_HASH` | Pre-hashed edge access token. |
| `RUST_LOG` | Tracing filter (e.g. `info`, `tunneld_edge=debug`). |

## Hot reload

Origins in config-managed mode watch their config file (via `notify`) and
hot-reload on change. `applied_version` and `remotely_managed` are preserved
across reloads. Other binaries read config once at startup. Ingress tables can
be swapped at runtime via `replace_ingress_table` while preserving health state.


### Multi-PoP mesh (edge)

| Key | Type | Default | Description |
|---|---|---|---|
| `peers` | array of strings | `[]` | Peer edge instance addresses/URLs for gossip mesh. |
| `anycast_address` | string | `null` | Anycast address for this edge PoP. |
| `pop_id` | string | `null` | Identifier for this PoP. |
| `region` | string | `null` | Region label for this PoP. |
