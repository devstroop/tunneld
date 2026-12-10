//! Minimal Kubernetes Ingress controller slice for tunneld.
//!
//! Watches (polls) `Ingress` resources in a namespace/all namespaces and syncs
//! their hostnames to tunnel-id mappings into an [`crate::registry::EdgeState`].
//!
//! Tunnel id is resolved from an Ingress annotation (default
//! `tunneld.io/tunnel-id`, value is a 32-char hex string encoding 16 bytes).

use crate::registry::EdgeState;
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
}

impl Default for K8sConfig {
    fn default() -> Self {
        Self {
            kubeconfig: None,
            namespace: None,
            poll_interval: Duration::from_secs(30),
            annotation: DEFAULT_TUNNEL_ID_ANNOTATION.to_string(),
            ingress_class: None,
        }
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
}

impl K8sController {
    pub fn new(config: K8sConfig, state: Arc<EdgeState>) -> Self {
        Self {
            config,
            state,
            managed: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Alias constructors.
    pub fn with_config(config: K8sConfig, state: Arc<EdgeState>) -> Self {
        Self::new(config, state)
    }

    pub fn with_state(state: Arc<EdgeState>) -> Self {
        Self::new(K8sConfig::default(), state)
    }

    pub fn config(&self) -> &K8sConfig {
        &self.config
    }

    pub fn state(&self) -> Arc<EdgeState> {
        self.state.clone()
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
        let mut managed = self.managed.lock().await;
        let n = apply_ingresses(
            &self.state,
            &filtered,
            &mut managed,
            &self.config.annotation,
        );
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
        let mut managed = self.managed.lock().await;
        apply_ingresses(
            &self.state,
            &filtered,
            &mut managed,
            &self.config.annotation,
        )
    }

    pub async fn apply(&self, ingresses: &[Ingress]) -> usize {
        self.sync_ingresses(ingresses).await
    }

    pub async fn apply_ingresses(&self, ingresses: &[Ingress]) -> usize {
        self.sync_ingresses(ingresses).await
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
