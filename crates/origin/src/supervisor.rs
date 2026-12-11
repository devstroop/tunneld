use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

use tokio::sync::mpsc;
use tokio::sync::Notify;
use tunneld_core::config::{watch_config_with_notify, OriginConfig, SharedConfig};

use crate::connection::OriginConnection;
use crate::ingress::SharedIngress;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConnState {
    Connecting,
    Connected,
    Draining,
    Disconnected,
}

#[derive(Debug, Clone, Default)]
pub struct ConnTracker {
    inner: Arc<Mutex<BTreeMap<u8, ConnState>>>,
}

impl ConnTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_state(&self, conn_index: u8, state: ConnState) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(conn_index, state);
    }

    pub fn get_state(&self, conn_index: u8) -> Option<ConnState> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&conn_index).copied()
    }

    pub fn remove(&self, conn_index: u8) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&conn_index);
    }

    pub fn snapshot(&self) -> BTreeMap<u8, ConnState> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    }

    pub fn connected_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.values()
            .filter(|s| matches!(s, ConnState::Connected | ConnState::Connecting))
            .count()
    }
}

impl serde::Serialize for ConnTracker {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map: std::collections::BTreeMap<String, ConnState> = self
            .snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        map.serialize(serializer)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReloadStatus {
    pub applied_version: i32,
    pub remotely_managed: bool,
    pub last_error: Option<String>,
    pub reload_count: u64,
}

/// Compute `(to_spawn, to_drain)` connection indices to reconcile `current`
/// active indices toward `target_ha` (clamped to at least 1).
pub fn compute_reconcile_actions(current: &[u8], target_ha: u8) -> (Vec<u8>, Vec<u8>) {
    let target = target_ha.max(1);
    let mut to_spawn = Vec::new();
    for idx in 0..target {
        if !current.contains(&idx) {
            to_spawn.push(idx);
        }
    }
    let mut to_drain: Vec<u8> = current
        .iter()
        .copied()
        .filter(|&idx| idx >= target)
        .collect();
    to_drain.sort_unstable();
    (to_spawn, to_drain)
}

pub struct OriginSupervisor {
    pub config: SharedConfig<OriginConfig>,
    pub config_path: Option<PathBuf>,
    pub edge_addr: String,
    pub server_name: String,
    pub token: CancellationToken,
    pub tracker: ConnTracker,
    pub ingress: Option<SharedIngress>,
    pub http_upstream: Option<std::net::SocketAddr>,
    pub config_notify: Arc<Notify>,
    pub reload_status: Option<Arc<Mutex<ReloadStatus>>>,
    /// PoP candidates discovered via DNS SRV (issue #22). When non-empty these
    /// take precedence over the static `edge_addr` for connection establishment.
    pub pop_candidates: Vec<tunneld_core::edgediscovery::PopCandidate>,
}

impl OriginSupervisor {
    pub fn new(
        config: SharedConfig<OriginConfig>,
        edge_addr: String,
        token: CancellationToken,
    ) -> Self {
        Self {
            config,
            config_path: None,
            edge_addr,
            server_name: "localhost".to_string(),
            token,
            tracker: ConnTracker::new(),
            ingress: None,
            http_upstream: None,
            config_notify: Arc::new(Notify::new()),
            reload_status: None,
            pop_candidates: Vec::new(),
        }
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    pub fn with_tracker(mut self, tracker: ConnTracker) -> Self {
        self.tracker = tracker;
        self
    }

    pub fn with_ingress(mut self, ingress: SharedIngress) -> Self {
        self.ingress = Some(ingress);
        self
    }

    pub fn with_http_upstream(mut self, upstream: std::net::SocketAddr) -> Self {
        self.http_upstream = Some(upstream);
        self
    }

    pub fn with_reload_status(mut self, status: Arc<Mutex<ReloadStatus>>) -> Self {
        self.reload_status = Some(status);
        self
    }

    fn spawn_conn(
        &self,
        conn_index: u8,
        tracker: &ConnTracker,
        done_tx: mpsc::UnboundedSender<u8>,
    ) -> (CancellationToken, JoinHandle<()>) {
        let cfg = Arc::clone(&self.config);
        let addr = if self.pop_candidates.is_empty() {
            self.edge_addr.clone()
        } else {
            // Prefer healthy candidates that actually resolved to addresses.
            let healthy: Vec<tunneld_core::edgediscovery::PopCandidate> = self
                .pop_candidates
                .iter()
                .filter(|c| c.effective_health() && !c.addresses.is_empty())
                .cloned()
                .collect();
            if healthy.is_empty() {
                self.edge_addr.clone()
            } else if let Some(c) = tunneld_core::edgediscovery::best_candidate(&healthy) {
                let url = c.edge_url();
                info!(candidate = %url, "selected discovered PoP candidate");
                url
            } else {
                self.edge_addr.clone()
            }
        };
        let sname = self.server_name.clone();
        let child_tok = self.token.child_token();
        let tok_run = child_tok.clone();
        let tracker = tracker.clone();
        let http_upstream = self.http_upstream;
        let ingress = self.ingress.clone();
        let reload_status = self.reload_status.clone();
        let config_notify = self.config_notify.clone();
        tracker.set_state(conn_index, ConnState::Connecting);
        let handle = tokio::spawn(async move {
            let conn = OriginConnection {
                edge_addr: addr,
                server_name: sname,
                conn_index,
                config: cfg,
                token: tok_run,
                http_upstream,
                ingress,
                reload_status,
                config_notify: Some(config_notify),
            };
            conn.run_with_tracker(Some(tracker.clone())).await;
            tracker.set_state(conn_index, ConnState::Disconnected);
            let _ = done_tx.send(conn_index);
        });
        (child_tok, handle)
    }

    async fn reconcile_active(
        &self,
        active: &mut HashMap<u8, (CancellationToken, JoinHandle<()>)>,
        tracker: &ConnTracker,
        done_tx: &mpsc::UnboundedSender<u8>,
    ) {
        // Prune finished tasks.
        let finished: Vec<u8> = active
            .iter()
            .filter_map(|(&idx, (_, h))| if h.is_finished() { Some(idx) } else { None })
            .collect();
        for idx in finished {
            if let Some((_, h)) = active.remove(&idx) {
                let _ = h.await;
            }
            tracker.remove(idx);
        }

        let current: Vec<u8> = active.keys().copied().collect();
        let target = self.config.load().ha_connections;
        let (to_spawn, to_drain) = compute_reconcile_actions(&current, target);

        for idx in to_spawn {
            info!(
                conn_index = idx,
                target_ha = target.max(1),
                "spawning HA origin connection"
            );
            let entry = self.spawn_conn(idx, tracker, done_tx.clone());
            active.insert(idx, entry);
        }
        for idx in to_drain {
            info!(
                conn_index = idx,
                target_ha = target.max(1),
                "draining excess HA origin connection"
            );
            tracker.set_state(idx, ConnState::Draining);
            if let Some((tok, h)) = active.remove(&idx) {
                tok.cancel();
                let _ = h.await;
            }
            tracker.remove(idx);
        }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        if let Some(ref path) = self.config_path {
            let cfg_clone = Arc::clone(&self.config);
            let tok = self.token.clone();
            let path = path.clone();
            let notify = self.config_notify.clone();
            tokio::spawn(async move {
                watch_config_with_notify(path, cfg_clone, tok, notify).await;
            });
        }

        let tracker = self.tracker.clone();
        let notify = self.config_notify.clone();
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u8>();

        let mut active: HashMap<u8, (CancellationToken, JoinHandle<()>)> = HashMap::new();

        // Initial reconciliation (spawns connections immediately).
        self.reconcile_active(&mut active, &tracker, &done_tx).await;

        let mut safety = tokio::time::interval(std::time::Duration::from_secs(5));
        safety.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Keep a single notified future alive and registered as a waiter
        // across loop iterations. `Notify::notified()` only resolves for
        // notifications issued after the future is polled/enabled, so creating
        // it fresh inside the select arm (as `_ = notify.notified()`) can drop
        // a wakeup that fires while no arm is being polled. We enable the
        // waiter up front and recreate it only after it resolves.
        let mut notified = Box::pin(notify.notified());
        notified.as_mut().enable();

        loop {
            tokio::select! {
                _ = self.token.cancelled() => {
                    break;
                }
                _ = notified.as_mut() => {
                    // Re-arm a fresh waiter before reconciling so notifications
                    // arriving during reconcile are not lost.
                    notified = Box::pin(notify.notified());
                    notified.as_mut().enable();
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
                Some(idx) = done_rx.recv() => {
                    // Guard against stale indices: a connection may have already
                    // been pruned by reconcile_active (or drained) by the time
                    // its done message is delivered. Only cancel/await/remove
                    // when the entry is still present to avoid double work.
                    if let Some((tok, h)) = active.remove(&idx) {
                        tok.cancel();
                        let _ = h.await;
                        tracker.remove(idx);
                    }
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
                _ = safety.tick() => {
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
            }
        }

        for (idx, (tok, h)) in active {
            tracker.set_state(idx, ConnState::Draining);
            tok.cancel();
            let _ = h.await;
            tracker.set_state(idx, ConnState::Disconnected);
        }
        Ok(())
    }
}

impl Default for OriginSupervisor {
    fn default() -> Self {
        Self {
            config: tunneld_core::config::shared_config(OriginConfig::default()),
            config_path: None,
            edge_addr: String::new(),
            server_name: "localhost".to_string(),
            token: tokio_util::sync::CancellationToken::new(),
            tracker: ConnTracker::new(),
            ingress: None,
            http_upstream: None,
            config_notify: Arc::new(Notify::new()),
            reload_status: None,
            pop_candidates: Vec::new(),
        }
    }
}
// Convenience free function for spawning N connections.
pub async fn spawn_connections(
    config: SharedConfig<OriginConfig>,
    edge_addr: String,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let sup = OriginSupervisor::new(config, edge_addr, token);
    sup.run().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_tracker_lifecycle_and_counts() {
        let tracker = ConnTracker::new();
        tracker.set_state(0, ConnState::Connecting);
        tracker.set_state(1, ConnState::Connected);
        assert_eq!(tracker.connected_count(), 2);
        assert_eq!(tracker.get_state(0), Some(ConnState::Connecting));

        tracker.set_state(0, ConnState::Draining);
        assert_eq!(tracker.connected_count(), 1);

        tracker.set_state(1, ConnState::Disconnected);
        assert_eq!(tracker.connected_count(), 0);
        assert_eq!(tracker.snapshot().len(), 2);
    }

    #[test]
    fn reconcile_actions_scale_up_down_and_clamp_zero() {
        // Initial 0 -> target 3 spawns 0,1,2
        let (spawn, drain) = compute_reconcile_actions(&[], 3);
        assert_eq!(spawn, vec![0, 1, 2]);
        assert!(drain.is_empty());

        // Scale up 2 -> 4 spawns 2,3
        let (spawn, drain) = compute_reconcile_actions(&[0, 1], 4);
        assert_eq!(spawn, vec![2, 3]);
        assert!(drain.is_empty());

        // Scale down 4 -> 1 drains 1,2,3
        let (spawn, drain) = compute_reconcile_actions(&[0, 1, 2, 3], 1);
        assert!(spawn.is_empty());
        assert_eq!(drain, vec![1, 2, 3]);

        // Clamp 0 -> 1 keeps index 0
        let (spawn, drain) = compute_reconcile_actions(&[0], 0);
        assert!(spawn.is_empty());
        assert!(drain.is_empty());
    }
}
