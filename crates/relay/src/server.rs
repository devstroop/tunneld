use crate::registry::{ActiveConn, RelayRegistry};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tunneld_proto::{self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse, UnregisterConnection, UpdateConfiguration, UpdateConfigurationResponse};

pub struct RelayServer {
    pub listen: SocketAddr,
    pub registry: Arc<RelayRegistry>,
}

impl RelayServer {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            registry: Arc::new(RelayRegistry::new()),
        }
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let server_config = tunneld_core::tls::dev_server_config();
        let quic_server_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config.as_ref().clone())?;
        let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
        let endpoint = quinn::Endpoint::server(server_config, self.listen)?;
        tracing::info!(%self.listen, "relay listening (QUIC)");
        while let Some(conn) = endpoint.accept().await {
            let conn = match conn.await {
                Ok(c) => c,
                Err(e) => { tracing::warn!(%e); continue; }
            };
            let registry = self.registry.clone();
            tokio::spawn(async move {
                handle_origin_conn(conn, registry).await;
            });
        }
        Ok(())
    }
}

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    let env: Envelope = tunneld_proto::decode(&payload)?;
    Ok(env)
}

async fn write_frame(send: &mut quinn::SendStream, env: &Envelope) -> anyhow::Result<()> {
    let bytes = tunneld_proto::encode(env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

async fn handle_origin_conn(conn: quinn::Connection, registry: Arc<RelayRegistry>) {
    let (mut send, mut recv) = match conn.accept_bi().await {
        Ok(s) => s,
        Err(e) => { tracing::warn!(%e, "accept_bi"); return; }
    };
    let env: Envelope = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(e) => { tracing::warn!(%e, "read reg"); return; }
    };
    if env.kind != MessageKind::RegisterConnection {
        tracing::warn!("unexpected first message");
        return;
    }
    let reg: RegisterConnection = match tunneld_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(e) => { tracing::warn!(%e, "decode reg"); return; }
    };
    let uuid = reg.tunnel_id;
    // preserve the full derived tunnel id; do not overwrite bytes with conn_index
    let active = ActiveConn::new(uuid, reg.conn_index).with_connection(conn.clone());
    registry.register(active);
    tracing::info!(conn_index = reg.conn_index, "registered origin");

    // All origins registered with this relay are remotely managed by it.
    let resp = RegisterConnectionResponse {
        conn_uuid: uuid,
        location: "local".into(),
        remotely_managed: true,
        sync_config: true,
    };
    if let Ok(bytes) = tunneld_proto::encode(&resp) {
        let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, bytes);
        let _ = write_frame(&mut send, &resp_env).await;
    }

    // keep handling streams until connection closes
    loop {
        match conn.accept_bi().await {
            Ok((mut s, mut r)) => {
                let env = match read_frame(&mut r).await {
                    Ok(e) => e,
                    Err(_) => { let _ = s.finish(); continue; }
                };
                match env.kind {
                    MessageKind::UnregisterConnection => {
                        let uuid = if let Ok(u) = tunneld_proto::decode::<UnregisterConnection>(&env.payload) {
                            u.conn_uuid
                        } else {
                            uuid
                        };
                        registry.unregister_connection(uuid, "remote");
                        registry.remove_drained();
                        let _ = s.finish();
                    }
                    MessageKind::Heartbeat => {
                        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                        let _ = write_frame(&mut s, &ack).await;
                    }
                    _ => {
                        let _ = s.finish();
                    }
                }
            }
            Err(_) => break,
        }
    }

    registry.mark_draining(uuid);
    registry.remove_drained();
}

// push config helper
pub async fn push_config(conn: &quinn::Connection, cfg: &UpdateConfiguration) -> anyhow::Result<UpdateConfigurationResponse> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let env = Envelope::new(MessageKind::UpdateConfiguration, tunneld_proto::encode(cfg)?);
    write_frame(&mut send, &env).await?;
    // read response
    let resp_env = read_frame_quinn_recv(&mut recv).await?;
    if resp_env.kind == MessageKind::UpdateConfigurationResponse {
        let r: UpdateConfigurationResponse = tunneld_proto::decode(&resp_env.payload)?;
        Ok(r)
    } else {
        Ok(UpdateConfigurationResponse { latest_applied_version: 0, err: Some("unexpected".into()) })
    }
}

async fn read_frame_quinn_recv(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    read_frame(recv).await
}
