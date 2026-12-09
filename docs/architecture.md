# tunneld architecture (v1)

See approved plan in plannotator. Crates:
- `proto`: wire envelope + framing (postcard, length-delimited).
- `core`: TLS dev config, `TunnelTransport` trait (QUIC impl), shutdown token, config/auth helpers.
- `origin`: connector daemon (QUIC client, registers with relay).
- `relay`: edge server (QUIC listener, registry, registration RPC).
- `client`: access client (scaffold).

P1 end-to-end verified: origin dials relay over QUIC, sends RegisterConnection, receives RegisterConnectionResponse.

## v2 ICMP/L3 packet routing (feature-gated)

- Packet parsing: `tunneld_proto::packet` (IPv4/IPv6/ICMP, checksums, TTL handling).
- Route table + client IP allocator: `tunneld_core::route`, `tunneld_core::l3`.
- TUN device helpers (Linux, requires CAP_NET_ADMIN): `tunneld_core::tun` (runtime-gated).
- Config fields: `l3_enabled` (aliases `icmp_l3`, `l3`, ...), `l3_cidr`, `l3_mtu` on origin/relay/client configs.
- Runtime env gate: set `TUNNELD_L3_ENABLED=1` to activate TUN forwarding; privileged TUN e2e test gated by `TUNNELD_PRIVILEGED_E2E=1`.
