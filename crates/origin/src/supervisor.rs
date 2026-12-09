use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tunneld_core::config::{OriginConfig, SharedConfig};

pub struct OriginSupervisor {
    pub config: SharedConfig<OriginConfig>,
    pub config_path: Option<PathBuf>,
    pub relay_addr: String,
    pub server_name: String,
    pub token: CancellationToken,
}

impl OriginSupervisor {
    pub fn new(
        config: SharedConfig<OriginConfig>,
        relay_addr: String,
        token: CancellationToken,
    ) -> Self {
        Self {
            config,
            config_path: None,
            relay_addr,
            server_name: "localhost".into(),
            token,
        }
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        // spawn config watcher if path provided (CLI arg takes precedence, then loaded config)
        let watch_path = self.config_path.clone().or_else(|| {
            self.config
                .load()
                .config_path
                .clone()
                .map(std::path::PathBuf::from)
        });
        if let Some(path) = watch_path {
            let store = self.config.clone();
            let token = self.token.clone();
            let p = path.clone();
            tokio::spawn(async move {
                tunneld_core::config::watch_config_file::<OriginConfig>(p, store, token).await;
            });
        }

        // validate the effective relay address (config overrides CLI) up front.
        let cfg = self.config.load();
        let effective = if cfg.relay_url.is_empty() {
            self.relay_addr.clone()
        } else {
            cfg.relay_url.clone()
        };
        let _ = crate::connection::resolve_relay_addr(&effective).await?;

        // NOTE: ha_connections is evaluated once at startup; changing it via
        // hot-reload requires a process restart to reconcile the connection set.
        // initial connection count
        let mut handles = Vec::new();
        let n = self.config.load().ha_connections as usize;
        for i in 0..n {
            let cfg = self.config.clone();
            let token = self.token.clone();
            let relay_addr = self.relay_addr.clone();
            let server_name = self.server_name.clone();
            let idx = i as u8;
            let handle = tokio::spawn(async move {
                let conn = crate::connection::OriginConnection {
                    relay_addr,
                    server_name,
                    conn_index: idx,
                    config: cfg,
                    token: token.clone(),
                };
                conn.run().await;
            });
            handles.push(handle);
            // stagger
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if self.token.is_cancelled() {
                break;
            }
        }

        // wait for shutdown
        self.token.cancelled().await;

        // drain: wait for connection tasks to finish (they observe token), with timeout
        let drain = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for h in handles {
                let _ = h.await;
            }
        })
        .await;
        if drain.is_err() {
            tracing::warn!("origin supervisor drain timed out");
        }
        tracing::info!("origin supervisor drained");
        Ok(())
    }
}

// Convenience free function for spawning N connections.
pub async fn spawn_connections(
    config: SharedConfig<OriginConfig>,
    relay_addr: String,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let sup = OriginSupervisor::new(config, relay_addr, token);
    sup.run().await
}
