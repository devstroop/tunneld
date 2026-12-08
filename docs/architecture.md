# tunneld architecture (v1)

See approved plan in plannotator. Crates:
- `proto`: wire envelope + framing (postcard, length-delimited).
- `core`: TLS dev config, `TunnelTransport` trait (QUIC impl), shutdown token, config/auth helpers.
- `origin`: connector daemon (QUIC client, registers with relay).
- `relay`: edge server (QUIC listener, registry, registration RPC).
- `client`: access client (scaffold).

P1 end-to-end verified: origin dials relay over QUIC, sends RegisterConnection, receives RegisterConnectionResponse.
