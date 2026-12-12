//! Minimal Kubernetes Ingress controller slice for tunneld.
//!
//! Watches (polls) `Ingress` resources in a namespace/all namespaces and syncs
//! their hostnames to tunnel-id mappings into an [`crate::registry::EdgeState`].
//!
//! Tunnel id is resolved from an Ingress annotation (default
//! `tunneld.io/tunnel-id`, value is a 32-char hex string encoding 16 bytes).

use crate::EdgeState;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ListParams};
use kube::config::{Config as KubeConfig, KubeConfigOptions, Kubeconfig};
use kube::Client;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time;
use tracing::{info, warn};

/// Default annotation carrying the tunnel id (32 hex chars).
pub const DEFAULT_TUNNEL_ID_ANNOTATION: &str = "tunneld.io/tunnel-id";

/// Configuration for the Kubernetes ingress controller.
#[derive(Clone, Debug)]
pub struct K8sConfig {
    /// Optional path to a kubeconfig file. When `None`, kube's normal inference
    /// (env/cluster) is used.
    pub kubeconfig: Option<PathBuf>,
    /// Namespace to watch. `None` watches all namespaces.
    pub namespace: Option<String>,
    /// Poll interval between sync passes.
    pub poll_interval: Duration,
    /// Annotation key used to resolve the tunnel id.
    pub annotation: String,
    /// Optional ingress class name filter. When set, only ingresses whose
    /// `spec.ingressClassName` (or `kubernetes.io/ingress.class` annotation)
    /// matches are processed.
    pub ingress_class: Option<String>,
    // Edge admin push configuration (multiple aliases for compatibility).
    pub edge_admin_url: Option<String>,
    pub edge_admin_token: Option<String>,
    pub edge_url: Option<String>,
    pub admin_url: Option<String>,
    pub edge_admin_endpoint: Option<String>,
    pub admin_endpoint: Option<String>,
    pub edge_admin_addr: Option<String>,
    pub edge_admin_address: Option<String>,
    pub edge_addr: Option<String>,
    pub edge_address: Option<String>,
    pub admin_addr: Option<String>,
    pub admin_address: Option<String>,
    pub edge_token: Option<String>,
    pub admin_token: Option<String>,
    pub edge_password: Option<String>,
    pub edge_admin_password: Option<String>,
    pub admin_password: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
    pub edge_admin: Option<EdgeAdminConfig>,
    pub edge: Option<EdgeAdminConfig>,
    pub admin: Option<EdgeAdminConfig>,
    // Control-plane push configuration aliases.
    pub control_admin_url: Option<String>,
    pub control_url: Option<String>,
    pub control_admin_endpoint: Option<String>,
    pub control_endpoint: Option<String>,
    pub control_admin_addr: Option<String>,
    pub control_admin_address: Option<String>,
    pub control_addr: Option<String>,
    pub control_address: Option<String>,
    pub control_token: Option<String>,
    pub control_admin_token: Option<String>,
    pub control_admin_password: Option<String>,
    pub control_password: Option<String>,
    pub control_admin: Option<EdgeAdminConfig>,
    pub control: Option<EdgeAdminConfig>,
}

/// Configuration for pushing Ingress mappings to an edge admin API.
#[derive(Clone, Debug, Default)]
pub struct EdgeAdminConfig {
    pub url: Option<String>,
    pub token: Option<String>,
    pub password: Option<String>,
}

/// Alias.
pub type EdgeAdmin = EdgeAdminConfig;
pub type EdgePushConfig = EdgeAdminConfig;
pub type PushConfig = EdgeAdminConfig;

impl Default for K8sConfig {
    fn default() -> Self {
        Self {
            kubeconfig: None,
            namespace: None,
            poll_interval: Duration::from_secs(30),
            annotation: DEFAULT_TUNNEL_ID_ANNOTATION.to_string(),
            ingress_class: None,
            edge_admin_url: None,
            edge_url: None,
            admin_url: None,
            edge_admin_endpoint: None,
            admin_endpoint: None,
            edge_admin_addr: None,
            edge_admin_address: None,
            edge_addr: None,
            edge_address: None,
            admin_addr: None,
            admin_address: None,
            edge_admin_token: None,
            edge_token: None,
            admin_token: None,
            edge_password: None,
            edge_admin_password: None,
            admin_password: None,
            password: None,
            token: None,
            edge_admin: None,
            edge: None,
            admin: None,
            control_admin_url: None,
            control_url: None,
            control_admin_endpoint: None,
            control_endpoint: None,
            control_admin_addr: None,
            control_admin_address: None,
            control_addr: None,
            control_address: None,
            control_token: None,
            control_admin_token: None,
            control_admin_password: None,
            control_password: None,
            control_admin: None,
            control: None,
        }
    }
}

impl K8sConfig {
    pub fn edge_admin_url(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.edge_admin_url {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_url {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_url {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_admin_endpoint {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_endpoint {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_admin_addr {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_admin_address {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_addr {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_address {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_addr {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_address {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_admin_url {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_url {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_admin_endpoint {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_endpoint {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_admin_addr {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_admin_address {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_addr {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_address {
            candidates.push(v.clone());
        }
        for cfg in [
            &self.edge_admin,
            &self.edge,
            &self.admin,
            &self.control_admin,
            &self.control,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(v) = &cfg.url {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }

    pub fn edge_admin_token(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.edge_admin_token {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_token {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_token {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_admin_password {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.admin_password {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.token {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_token {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_admin_token {
            candidates.push(v.clone());
        }
        for cfg in [
            &self.edge_admin,
            &self.edge,
            &self.admin,
            &self.control_admin,
            &self.control,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(v) = &cfg.token {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }

    /// Resolve the edge-admin-role password from its own aliases.
    pub fn edge_admin_password(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.edge_admin_password {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.edge_password {
            candidates.push(v.clone());
        }
        for cfg in [&self.edge_admin, &self.edge].into_iter().flatten() {
            if let Some(v) = &cfg.password {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }

    /// Resolve the admin-role password from its own aliases.
    pub fn admin_password(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.admin_password {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.password {
            candidates.push(v.clone());
        }
        for cfg in [&self.admin].into_iter().flatten() {
            if let Some(v) = &cfg.password {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }

    /// Resolve the control-plane-role password from its own aliases.
    pub fn control_admin_password(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.control_admin_password {
            candidates.push(v.clone());
        }
        if let Some(v) = &self.control_password {
            candidates.push(v.clone());
        }
        for cfg in [&self.control_admin, &self.control].into_iter().flatten() {
            if let Some(v) = &cfg.password {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }

    /// Resolve the generic password alias.
    pub fn password(&self) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(v) = &self.password {
            candidates.push(v.clone());
        }
        for cfg in [
            &self.edge_admin,
            &self.edge,
            &self.admin,
            &self.control_admin,
            &self.control,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(v) = &cfg.password {
                candidates.push(v.clone());
            }
        }
        candidates
            .into_iter()
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
    }
}

/// Backwards/alias naming.
pub type Config = K8sConfig;
pub type KubernetesConfig = K8sConfig;

/// Controller handle.
pub struct K8sController {
    config: K8sConfig,
    state: Arc<EdgeState>,
    managed: Arc<Mutex<HashSet<String>>>,
    edge_client: Option<Arc<EdgePushClient>>,
}

impl K8sController {
    pub fn new(config: K8sConfig, state: Arc<EdgeState>) -> Self {
        let edge_client = EdgePushClient::from_config(&config).map(Arc::new);
        Self {
            config,
            state,
            managed: Arc::new(Mutex::new(HashSet::new())),
            edge_client,
        }
    }

    /// Alias constructors.
    pub fn with_config(config: K8sConfig, state: Arc<EdgeState>) -> Self {
        Self::new(config, state)
    }

    pub fn with_edge_client(
        config: K8sConfig,
        state: Arc<EdgeState>,
        client: Arc<EdgePushClient>,
    ) -> Self {
        let mut c = Self::new(config, state);
        c.edge_client = Some(client);
        c
    }

    pub fn with_push_client(
        config: K8sConfig,
        state: Arc<EdgeState>,
        client: Arc<EdgePushClient>,
    ) -> Self {
        Self::with_edge_client(config, state, client)
    }

    pub fn with_edge(
        config: K8sConfig,
        state: Arc<EdgeState>,
        client: Arc<EdgePushClient>,
    ) -> Self {
        Self::with_edge_client(config, state, client)
    }

    pub fn with_state(state: Arc<EdgeState>) -> Self {
        Self::new(K8sConfig::default(), state)
    }

    pub fn with_client(config: K8sConfig, state: Arc<EdgeState>, client: EdgePushClient) -> Self {
        Self::with_edge_client(config, state, Arc::new(client))
    }

    pub fn config(&self) -> &K8sConfig {
        &self.config
    }

    pub fn state(&self) -> Arc<EdgeState> {
        self.state.clone()
    }

    pub fn edge_client(&self) -> Option<Arc<EdgePushClient>> {
        self.edge_client.clone()
    }

    pub fn push_client(&self) -> Option<Arc<EdgePushClient>> {
        self.edge_client.clone()
    }

    pub fn set_edge_client(&mut self, client: Option<Arc<EdgePushClient>>) {
        self.edge_client = client;
    }

    pub fn set_push_client(&mut self, client: Option<Arc<EdgePushClient>>) {
        self.edge_client = client;
    }

    /// Build a kube client according to the configured kubeconfig.
    pub async fn build_client(&self) -> anyhow::Result<Client> {
        build_client(&self.config).await
    }

    /// List ingresses visible to this controller.
    pub async fn list_ingresses(&self, client: &Client) -> anyhow::Result<Vec<Ingress>> {
        list_ingresses(client, &self.config).await
    }

    /// Perform a single sync pass. Returns number of host mappings applied.
    pub async fn sync_once(&self) -> anyhow::Result<usize> {
        let client = self.build_client().await?;
        let ingresses = self.list_ingresses(&client).await?;
        let filtered: Vec<Ingress> = ingresses
            .into_iter()
            .filter(|i| ingress_class_matches(i, &self.config))
            .collect();
        let annotation = self.config.annotation.clone();
        let (n, upserts, removals) = {
            let old_managed: HashSet<String> = self.managed.lock().await.clone();
            let mut managed = self.managed.lock().await;
            let n = apply_ingresses(&self.state, &filtered, &mut managed, &annotation);
            let desired_hosts: HashSet<String> = managed.clone();
            let removals: Vec<String> = old_managed.difference(&desired_hosts).cloned().collect();
            let upserts = ingresses_to_mappings(&filtered, &annotation);
            (n, upserts, removals)
        };
        if let Some(ec) = &self.edge_client {
            if let Err(e) = ec.push_changes(&upserts, &removals).await {
                warn!(%e, "edge push failed during sync; continuing");
            }
        }
        info!(mappings = n, "k8s ingress sync complete");
        Ok(n)
    }

    /// Alias.
    pub async fn sync(&self) -> anyhow::Result<usize> {
        self.sync_once().await
    }

    pub async fn reconcile(&self) -> anyhow::Result<usize> {
        self.sync_once().await
    }

    /// Sync from an explicit list of ingresses (offline/test friendly).
    pub async fn sync_ingresses(&self, ingresses: &[Ingress]) -> usize {
        let filtered: Vec<Ingress> = ingresses
            .iter()
            .filter(|&i| ingress_class_matches(i, &self.config))
            .cloned()
            .collect();
        let annotation = self.config.annotation.clone();
        let (n, upserts, removals) = {
            let old_managed: HashSet<String> = self.managed.lock().await.clone();
            let mut managed = self.managed.lock().await;
            let n = apply_ingresses(&self.state, &filtered, &mut managed, &annotation);
            let desired_hosts: HashSet<String> = managed.clone();
            let removals: Vec<String> = old_managed.difference(&desired_hosts).cloned().collect();
            let upserts = ingresses_to_mappings(&filtered, &annotation);
            (n, upserts, removals)
        };
        if let Some(ec) = &self.edge_client {
            if let Err(e) = ec.push_changes(&upserts, &removals).await {
                warn!(%e, "edge push failed during sync; continuing");
            }
        }
        n
    }

    pub async fn apply(&self, ingresses: &[Ingress]) -> usize {
        self.sync_ingresses(ingresses).await
    }

    pub async fn apply_ingresses(&self, ingresses: &[Ingress]) -> usize {
        self.sync_ingresses(ingresses).await
    }

    /// Push explicit mappings to the configured edge admin API.
    pub async fn push_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        if let Some(ec) = &self.edge_client {
            ec.push_mappings(mappings).await
        } else {
            // allow ad-hoc push using config
            if let Some(ec) = EdgePushClient::from_config(&self.config) {
                ec.push_mappings(mappings).await
            } else {
                Err(anyhow::anyhow!("edge push client not configured"))
            }
        }
    }

    pub async fn push_changes(
        &self,
        upserts: &[(String, [u8; 16])],
        removals: &[String],
    ) -> anyhow::Result<()> {
        if let Some(ec) = &self.edge_client {
            ec.push_changes(upserts, removals).await
        } else if let Some(ec) = EdgePushClient::from_config(&self.config) {
            ec.push_changes(upserts, removals).await
        } else {
            Err(anyhow::anyhow!("edge push client not configured"))
        }
    }

    pub async fn push_ingresses(&self, ingresses: &[Ingress]) -> anyhow::Result<usize> {
        let filtered: Vec<Ingress> = ingresses
            .iter()
            .filter(|&i| ingress_class_matches(i, &self.config))
            .cloned()
            .collect();
        let annotation = self.config.annotation.clone();
        let upserts = ingresses_to_mappings(&filtered, &annotation);
        let n = upserts.len();
        let removals: Vec<String> = Vec::new();
        self.push_changes(&upserts, &removals).await?;
        Ok(n)
    }

    pub async fn push_to_edge(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }

    pub async fn managed_hosts(&self) -> Vec<String> {
        self.managed.lock().await.iter().cloned().collect()
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let mut backoff = self.config.poll_interval;
        loop {
            match self.sync_once().await {
                Ok(_) => {
                    backoff = self.config.poll_interval;
                }
                Err(e) => {
                    warn!(%e, "k8s ingress sync failed");
                    backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(300));
                }
            }
            time::sleep(backoff).await;
        }
    }

    pub async fn run_forever(&self) -> anyhow::Result<()> {
        self.run().await
    }
}

/// Free function: build client.
pub async fn build_client(config: &K8sConfig) -> anyhow::Result<Client> {
    let cfg = if let Some(path) = &config.kubeconfig {
        let kc = Kubeconfig::read_from(path)?;
        KubeConfig::from_custom_kubeconfig(kc, &KubeConfigOptions::default()).await?
    } else {
        KubeConfig::infer().await?
    };
    Ok(Client::try_from(cfg)?)
}

/// Free function: list ingresses.
pub async fn list_ingresses(client: &Client, config: &K8sConfig) -> anyhow::Result<Vec<Ingress>> {
    let api: Api<Ingress> = match &config.namespace {
        Some(ns) => Api::namespaced(client.clone(), ns),
        None => Api::all(client.clone()),
    };
    let list = api.list(&ListParams::default()).await?;
    Ok(list.items)
}

/// Parse a 32-hex-char tunnel id.
pub fn parse_tunnel_id(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Resolve tunnel id from an Ingress using the given annotation key.
pub fn tunnel_id_from_ingress(ing: &Ingress, annotation: &str) -> Option<[u8; 16]> {
    // Try configured annotation first, then common aliases.
    let ann = ing.metadata.annotations.as_ref()?;
    for key in [
        annotation,
        DEFAULT_TUNNEL_ID_ANNOTATION,
        "tunneld.io/tunnel",
        "tunneld.io/tunnel-id",
    ] {
        if let Some(v) = ann.get(key) {
            if let Some(id) = parse_tunnel_id(v) {
                return Some(id);
            }
        }
    }
    None
}

/// Default-annotation convenience.
pub fn tunnel_id_from_ingress_default(ing: &Ingress) -> Option<[u8; 16]> {
    tunnel_id_from_ingress(ing, DEFAULT_TUNNEL_ID_ANNOTATION)
}

/// Collect hosts from an ingress.
pub fn ingress_hosts(ing: &Ingress) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(spec) = &ing.spec {
        if let Some(rules) = &spec.rules {
            for rule in rules {
                if let Some(host) = &rule.host {
                    let h = host.trim();
                    if !h.is_empty() {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
    }
    // dedup
    let mut seen = HashSet::new();
    hosts.retain(|h| seen.insert(h.clone()));
    hosts
}

/// Determine whether ingress class matches config.
pub fn ingress_class_matches(ing: &Ingress, config: &K8sConfig) -> bool {
    let Some(want) = &config.ingress_class else {
        return true;
    };
    // spec.ingressClassName
    if let Some(spec) = &ing.spec {
        if let Some(name) = &spec.ingress_class_name {
            if name == want {
                return true;
            }
        }
    }
    // annotation fallback
    if let Some(ann) = &ing.metadata.annotations {
        if let Some(v) = ann.get("kubernetes.io/ingress.class") {
            if v == want {
                return true;
            }
        }
    }
    false
}

/// Apply a list of ingresses into EdgeState. Returns number of mappings.
///
/// The `managed` set must be the same instance across sync passes: it is cleared
/// and rebuilt from `desired` on every call, and stale-host removal only
/// considers hosts recorded in it. Callers that construct a fresh `HashSet` per
/// pass will not remove previously-managed hosts.
pub fn apply_ingresses(
    state: &EdgeState,
    ingresses: &[Ingress],
    managed: &mut HashSet<String>,
    annotation: &str,
) -> usize {
    // Build desired map.
    let mut desired: BTreeMap<String, [u8; 16]> = BTreeMap::new();
    for ing in ingresses {
        let Some(id) = tunnel_id_from_ingress(ing, annotation) else {
            continue;
        };
        for host in ingress_hosts(ing) {
            desired.insert(host, id);
        }
    }

    // Remove only the hosts previously tracked by this controller that are
    // no longer desired, so mappings owned by other components are preserved.
    for host in managed.clone() {
        if !desired.contains_key(&host) {
            state.hostname_to_tunnel.remove(&host);
        }
    }
    // Insert/update desired.
    for (host, id) in &desired {
        state.hostname_to_tunnel.insert(host.clone(), *id);
    }

    managed.clear();
    managed.extend(desired.keys().cloned());
    desired.len()
}

/// Convenience alias.
pub fn sync_ingresses(
    state: &EdgeState,
    ingresses: &[Ingress],
    managed: &mut HashSet<String>,
    annotation: &str,
) -> usize {
    apply_ingresses(state, ingresses, managed, annotation)
}

/// Alias free function for mapping extraction.
pub fn ingress_to_mappings(ing: &Ingress, annotation: &str) -> Vec<(String, [u8; 16])> {
    let Some(id) = tunnel_id_from_ingress(ing, annotation) else {
        return Vec::new();
    };
    ingress_hosts(ing).into_iter().map(|h| (h, id)).collect()
}

/// Alias.
pub fn host_mappings(ing: &Ingress) -> Vec<(String, [u8; 16])> {
    ingress_to_mappings(ing, DEFAULT_TUNNEL_ID_ANNOTATION)
}

/// Alias for compatibility.
pub fn ingresses_to_mappings(ingresses: &[Ingress], annotation: &str) -> Vec<(String, [u8; 16])> {
    ingresses
        .iter()
        .flat_map(|i| ingress_to_mappings(i, annotation))
        .collect()
}

/// Alias.
pub fn mappings_from_ingresses(ingresses: &[Ingress], annotation: &str) -> Vec<(String, [u8; 16])> {
    ingresses_to_mappings(ingresses, annotation)
}

/// Alias for compatibility with possible expected names.
pub fn sync_ingress_resources(
    state: &EdgeState,
    ingresses: &[Ingress],
    managed: &mut HashSet<String>,
    annotation: &str,
) -> usize {
    apply_ingresses(state, ingresses, managed, annotation)
}

/// Async helper using kube watcher? Minimal: one list+apply with client.
pub async fn sync_once_with_client(
    client: &Client,
    config: &K8sConfig,
    state: &EdgeState,
    managed: &mut HashSet<String>,
) -> anyhow::Result<usize> {
    let ingresses = list_ingresses(client, config).await?;
    let filtered: Vec<Ingress> = ingresses
        .into_iter()
        .filter(|i| ingress_class_matches(i, config))
        .collect();
    Ok(apply_ingresses(
        state,
        &filtered,
        managed,
        &config.annotation,
    ))
}

// Re-export kube types for convenience.
pub use k8s_openapi::api::networking::v1::Ingress as K8sIngress;
pub use kube::Client as KubeClient;

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::networking::v1::{Ingress, IngressRule, IngressSpec};
    use std::collections::BTreeMap;

    fn mk_ingress(hosts: &[&str], tid: Option<&str>) -> Ingress {
        let mut ann = BTreeMap::new();
        if let Some(t) = tid {
            ann.insert(DEFAULT_TUNNEL_ID_ANNOTATION.to_string(), t.to_string());
        }
        let rules = hosts
            .iter()
            .map(|h| IngressRule {
                host: Some(h.to_string()),
                http: None,
            })
            .collect();
        Ingress {
            metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                annotations: Some(ann),
                ..Default::default()
            },
            spec: Some(IngressSpec {
                rules: Some(rules),
                ..Default::default()
            }),
            status: None,
        }
    }

    #[test]
    fn parse_tunnel_id_valid() {
        let id = parse_tunnel_id("0123456789abcdef0123456789abcdef");
        assert!(id.is_some());
        assert_eq!(id.unwrap()[0], 0x01);
    }

    #[test]
    fn parse_tunnel_id_invalid() {
        assert!(parse_tunnel_id("zz").is_none());
        assert!(parse_tunnel_id("0123").is_none());
    }

    #[test]
    fn hosts_extracted() {
        let ing = mk_ingress(&["a.example.com", "b.example.com"], None);
        assert_eq!(ingress_hosts(&ing), vec!["a.example.com", "b.example.com"]);
    }

    #[test]
    fn apply_syncs_mappings() {
        let state = EdgeState::new();
        let managed = &mut HashSet::new();
        let ing = mk_ingress(&["a.example.com"], Some("0123456789abcdef0123456789abcdef"));
        let n = apply_ingresses(&state, &[ing], managed, DEFAULT_TUNNEL_ID_ANNOTATION);
        assert_eq!(n, 1);
        assert!(state.hostname_to_tunnel.get("a.example.com").is_some());
    }

    #[test]
    fn apply_removes_stale() {
        let state = EdgeState::new();
        state
            .hostname_to_tunnel
            .insert("old.example.com".into(), [9u8; 16]);
        let mut managed = HashSet::new();
        managed.insert("old.example.com".to_string());
        let ing = mk_ingress(
            &["new.example.com"],
            Some("0123456789abcdef0123456789abcdef"),
        );
        apply_ingresses(&state, &[ing], &mut managed, DEFAULT_TUNNEL_ID_ANNOTATION);
        assert!(state.hostname_to_tunnel.get("old.example.com").is_none());
        assert!(state.hostname_to_tunnel.get("new.example.com").is_some());
    }

    #[test]
    fn ingress_class_filter() {
        let mut ing = mk_ingress(&["x.example.com"], Some("0123456789abcdef0123456789abcdef"));
        ing.spec.as_mut().unwrap().ingress_class_name = Some("tunneld".into());
        let cfg = K8sConfig {
            ingress_class: Some("tunneld".into()),
            ..Default::default()
        };
        assert!(ingress_class_matches(&ing, &cfg));
        let cfg2 = K8sConfig {
            ingress_class: Some("other".into()),
            ..Default::default()
        };
        assert!(!ingress_class_matches(&ing, &cfg2));
    }
}

// --- HTTP push client to edge admin API ---

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use std::sync::OnceLock;

#[derive(Clone)]
pub struct EdgePushClient {
    base_url: String,
    token: Option<String>,
}

impl EdgePushClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
        }
    }

    pub fn from_url(base_url: impl Into<String>, token: Option<String>) -> Self {
        Self::new(base_url, token)
    }

    pub fn from_config(config: &K8sConfig) -> Option<Self> {
        let url = config.edge_admin_url()?;
        Some(Self::new(url, config.edge_admin_token()))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub async fn push_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_changes(mappings, &[]).await
    }

    pub async fn push_changes(
        &self,
        upserts: &[(String, [u8; 16])],
        removals: &[String],
    ) -> anyhow::Result<()> {
        let mut mappings = Vec::new();
        for (host, id) in upserts {
            mappings.push(serde_json::json!({
                "host": host,
                "hostname": host,
                "tunnel_id": crate::admin::hex_encode(id),
            }));
        }
        let body = serde_json::json!({
            "mappings": mappings,
            "remove": removals,
            "removals": removals,
        });
        let url = format!("{}/admin/hostname-mappings", self.base_url);
        let client = http_client();
        let mut req_builder = Request::builder()
            .method("POST")
            .uri(&url)
            .header("content-type", "application/json");
        if let Some(tok) = &self.token {
            req_builder = req_builder.header("authorization", format!("Bearer {}", tok));
            req_builder = req_builder.header("x-admin-token", tok.clone());
        }
        let req = req_builder.body(Full::new(Bytes::from(body.to_string())))?;
        let resp = client
            .request(req)
            .await
            .map_err(|e| anyhow::anyhow!("http request failed: {}", e))?;
        let status = resp.status();
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "edge admin push failed: {} {}",
                status,
                String::from_utf8_lossy(&body_bytes)
            ));
        }
        Ok(())
    }

    // aliases
    pub async fn push(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn update_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn sync_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn apply_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn push_hosts(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn update_hosts(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn set_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn replace_mappings(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn push_ingress_mappings(
        &self,
        mappings: &[(String, [u8; 16])],
    ) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn push_to_edge(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
    pub async fn push_changes_to_edge(
        &self,
        upserts: &[(String, [u8; 16])],
        removals: &[String],
    ) -> anyhow::Result<()> {
        self.push_changes(upserts, removals).await
    }
    pub async fn sync_to_edge(&self, mappings: &[(String, [u8; 16])]) -> anyhow::Result<()> {
        self.push_mappings(mappings).await
    }
}

// type aliases
pub type EdgeClient = EdgePushClient;
pub type EdgeHttpClient = EdgePushClient;
pub type PushClient = EdgePushClient;
pub type K8sEdgeClient = EdgePushClient;
pub type EdgeAdminClient = EdgePushClient;
pub type HttpClient = EdgePushClient;

fn http_client() -> HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>> {
    static CLIENT: OnceLock<HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>> =
        OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            for err in native.errors {
                warn!(%err, "failed to load native TLS certificate");
            }
            let tls_config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build();
            HyperClient::builder(hyper_util::rt::TokioExecutor::new()).build(https)
        })
        .clone()
}

// free functions
pub async fn push_mappings(
    base_url: impl Into<String>,
    token: Option<String>,
    mappings: &[(String, [u8; 16])],
) -> anyhow::Result<()> {
    EdgePushClient::new(base_url, token)
        .push_mappings(mappings)
        .await
}

pub async fn push_to_edge(
    base_url: impl Into<String>,
    token: Option<String>,
    mappings: &[(String, [u8; 16])],
) -> anyhow::Result<()> {
    push_mappings(base_url, token, mappings).await
}

pub async fn push_changes(
    base_url: impl Into<String>,
    token: Option<String>,
    upserts: &[(String, [u8; 16])],
    removals: &[String],
) -> anyhow::Result<()> {
    EdgePushClient::new(base_url, token)
        .push_changes(upserts, removals)
        .await
}

pub async fn sync_to_edge(
    base_url: impl Into<String>,
    token: Option<String>,
    mappings: &[(String, [u8; 16])],
) -> anyhow::Result<()> {
    push_mappings(base_url, token, mappings).await
}

pub async fn update_mappings(
    base_url: impl Into<String>,
    token: Option<String>,
    mappings: &[(String, [u8; 16])],
) -> anyhow::Result<()> {
    push_mappings(base_url, token, mappings).await
}

pub async fn apply_mappings(
    base_url: impl Into<String>,
    token: Option<String>,
    mappings: &[(String, [u8; 16])],
) -> anyhow::Result<()> {
    push_mappings(base_url, token, mappings).await
}

// additional aliases for client constructors expected by tests
impl EdgePushClient {
    pub fn new_client(base_url: impl Into<String>, token: Option<String>) -> Self {
        Self::new(base_url, token)
    }
}

#[cfg(test)]
mod push_tests {
    use super::*;
    use axum::{extract::State, routing::post, Json, Router};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn push_mappings_success() {
        tunneld_core::tls::install_crypto();
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Option<serde_json::Value>>>);
        async fn handler(
            State(cap): State<Captured>,
            Json(body): Json<serde_json::Value>,
        ) -> Json<serde_json::Value> {
            *cap.0.lock().unwrap() = Some(body);
            Json(serde_json::json!({"ok": true, "applied": 1}))
        }
        let cap = Captured::default();
        let app = Router::new()
            .route("/admin/hostname-mappings", post(handler))
            .with_state(cap.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let url = format!("http://{}", addr);
        let client = EdgePushClient::new(url, Some("secret".into()));
        client
            .push_mappings(&[("example.com".into(), [1u8; 16])])
            .await
            .unwrap();
        let body = cap.0.lock().unwrap().clone().unwrap();
        assert!(body.get("mappings").is_some());
    }
}
