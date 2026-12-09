use arc_swap::ArcSwap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct IngressRule {
    pub hostname: String,    // exact, wildcard "*" or "*.example.com"
    pub path: String,        // path prefix or "*" catch-all
    pub service_url: String, // e.g. http://127.0.0.1:8080
    /// Allowed HTTP methods. Empty or contains "*" means all methods.
    pub methods: Vec<String>,
    /// Relative weight for load balancing among equally-specific rules.
    /// A value of 0 is treated as 1.
    pub weight: u32,
    /// Optional HTTP path used for active health checks.
    pub health_check_path: Option<String>,
    /// Shared health flag updated by the background health checker.
    pub healthy: Arc<std::sync::atomic::AtomicBool>,
}

impl Default for IngressRule {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            path: String::new(),
            service_url: String::new(),
            methods: Vec::new(),
            weight: 1,
            health_check_path: None,
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }
}

impl IngressRule {
    pub fn new(hostname: &str, path: &str, service_url: &str) -> Self {
        Self {
            hostname: hostname.into(),
            path: path.into(),
            service_url: service_url.into(),
            methods: Vec::new(),
            weight: 1,
            health_check_path: None,
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    pub fn method_allowed(&self, method: &str) -> bool {
        if self.methods.is_empty() {
            return true;
        }
        self.methods
            .iter()
            .any(|m| m == "*" || m.eq_ignore_ascii_case(method))
    }
}

#[derive(Debug, Clone, Default)]
pub struct IngressTable {
    pub rules: Vec<IngressRule>,
    /// Per-table counter driving weighted load balancing among equally-specific
    /// rules. Scoped to this table (rather than a process-global) so that
    /// selection is reproducible and isolated from unrelated traffic.
    ///
    /// A single counter is shared across all host/path specificity tiers, so
    /// load-balancing rotation is coupled across unrelated selections under
    /// mixed traffic. Use a per-tier counter if precise per-tier balancing
    /// matters.
    ///
    /// This is an `Arc<AtomicU64>`, so cloning an `IngressTable` shares the
    /// same counter (clones coordinate their load balancing). Use
    /// `IngressTable::new`/`Default` to obtain an independent counter.
    pub counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

// Counter is now scoped to each IngressTable (see `IngressTable::counter`).

impl IngressTable {
    pub fn match_rule(&self, host: &str, path: &str) -> Option<IngressRule> {
        self.match_rule_with_method(host, path, None)
    }

    /// Match a rule, optionally filtering by HTTP method.
    ///
    /// Among rules with equal host/path specificity, selection is weighted by
    /// each rule's `weight` (a value of 0 is treated as 1) and rotates across
    /// calls using this table's own counter, so equally-specific rules are
    /// load-balanced rather than always resolving to the first declared rule.
    pub fn match_rule_with_method(
        &self,
        host: &str,
        path: &str,
        method: Option<&str>,
    ) -> Option<IngressRule> {
        let host = tunneld_core::strip_port(host).to_ascii_lowercase();
        // Collect all matching rules.
        let mut candidates: Vec<(usize, usize, IngressRule)> = Vec::new(); // (host_spec, path_len, rule)
        for r in &self.rules {
            if !host_matches(&r.hostname, &host) {
                continue;
            }
            if !path_matches(&r.path, path) {
                continue;
            }
            if let Some(m) = method {
                if !r.method_allowed(m) {
                    continue;
                }
            }
            let host_spec = if r.hostname == "*" {
                0
            } else if r.hostname.starts_with("*.") {
                1
            } else {
                2
            };
            let path_len = if r.path.ends_with('*') {
                r.path.len().saturating_sub(1)
            } else {
                r.path.len()
            };
            candidates.push((host_spec, path_len, r.clone()));
        }
        if candidates.is_empty() {
            return None;
        }
        // Recompute the best specificity tier from healthy candidates first, so
        // a fully-unhealthy higher-specificity tier can be abandoned in favor of
        // a healthy lower-specificity backend; fall back to all candidates when
        // no healthy backend exists.
        let healthy_candidates: Vec<_> = candidates
            .iter()
            .filter(|(_, _, r)| r.healthy.load(std::sync::atomic::Ordering::Acquire))
            .cloned()
            .collect();
        let pool = if healthy_candidates.is_empty() {
            &candidates
        } else {
            &healthy_candidates
        };
        let best_key = pool.iter().map(|(hs, pl, _)| (*hs, *pl)).max().unwrap();
        let tier: Vec<IngressRule> = pool
            .iter()
            .filter(|(hs, pl, _)| (*hs, *pl) == best_key)
            .map(|(_, _, r)| r.clone())
            .collect();
        // Prefer healthy backends within the chosen tier; fall back to all
        // (including unhealthy) if none in the tier are healthy.
        let healthy: Vec<IngressRule> = tier
            .iter()
            .filter(|r| r.healthy.load(std::sync::atomic::Ordering::Acquire))
            .cloned()
            .collect();
        let tier = if healthy.is_empty() { tier } else { healthy };
        if tier.is_empty() {
            return None;
        }
        if tier.len() == 1 {
            return tier.into_iter().next();
        }
        // Weighted selection among the tied tier.
        let total: u64 = tier.iter().map(|r| r.weight.max(1) as u64).sum();
        let idx = self.counter.fetch_add(1, Ordering::Relaxed) % total;
        let mut acc = 0u64;
        for r in &tier {
            acc += r.weight.max(1) as u64;
            if idx < acc {
                return Some(r.clone());
            }
        }
        // Defensive fallback: should be unreachable for non-empty tiers. Log
        // rather than assert/panic, then degrade gracefully to the last entry.
        tracing::warn!("weighted selection did not resolve within the tier; using last entry");
        tier.last().cloned()
    }
}

/// Shared, atomically-swappable ingress table.
///
/// Replacing the table (e.g. on config reload) installs a fresh table; unless
/// the new table reuses a counter via `IngressTable::with_counter`, accumulated
/// load-balancing state resets with the old table.
pub type SharedIngress = Arc<ArcSwap<IngressTable>>;

impl IngressTable {
    /// Construct a table from a list of rules with a fresh load-balancing counter.
    pub fn new(rules: Vec<IngressRule>) -> Self {
        Self::with_counter(rules, std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)))
    }

    /// Construct a table from a list of rules, reusing an existing counter.
    ///
    /// Reusing a counter preserves load-balancing continuity across table
    /// replacements (for example, config reloads); `IngressTable::new` mints a
    /// fresh counter instead.
    pub fn with_counter(
        rules: Vec<IngressRule>,
        counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self { rules, counter }
    }
}

impl From<Vec<IngressRule>> for IngressTable {
    fn from(rules: Vec<IngressRule>) -> Self {
        Self::new(rules)
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case("*") {
        return true;
    }
    let pattern_lc = pattern.to_ascii_lowercase();
    if let Some(suffix) = pattern_lc.strip_prefix("*.") {
        let suffix = suffix.to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        let prefix = match host.strip_suffix(&format!(".{}", suffix)) {
            Some(p) => p,
            None => return false,
        };
        return !prefix.is_empty() && !prefix.contains('.');
    }
    pattern.eq_ignore_ascii_case(host)
}

fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" || pattern == "/*" {
        return true;
    }
    if pattern.is_empty() {
        return path == "/" || path.is_empty();
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return path.starts_with(prefix);
    }
    if path == pattern {
        return true;
    }
    if pattern.ends_with('/') {
        path.starts_with(pattern)
    } else {
        path.starts_with(&format!("{}/", pattern))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(h: &str, p: &str, url: &str) -> IngressRule {
        IngressRule::new(h, p, url)
    }

    #[test]
    fn wildcard_host_matching_is_case_insensitive() {
        let table = IngressTable {
            rules: vec![rule("*.Example.com", "*", "http://127.0.0.1:1")],
            ..Default::default()
        };
        assert!(table.match_rule("foo.example.com", "/").is_some());
        assert!(table.match_rule("FOO.EXAMPLE.COM", "/").is_some());
        assert!(table.match_rule("example.com", "/").is_none());
        assert!(table.match_rule("a.b.example.com", "/").is_none());
        assert!(table.match_rule("other.com", "/").is_none());
    }

    #[test]
    fn exact_host_matching_is_case_insensitive() {
        let table = IngressTable {
            rules: vec![rule("Example.com", "*", "http://127.0.0.1:1")],
            ..Default::default()
        };
        assert!(table.match_rule("example.com", "/").is_some());
    }

    #[test]
    fn method_filtering() {
        let mut r = rule("example.com", "*", "http://127.0.0.1:1");
        r.methods = vec!["GET".into()];
        let table = IngressTable {
            rules: vec![r],
            ..Default::default()
        };
        assert!(table
            .match_rule_with_method("example.com", "/", Some("GET"))
            .is_some());
        assert!(table
            .match_rule_with_method("example.com", "/", Some("POST"))
            .is_none());
        // no method specified => allowed
        assert!(table.match_rule("example.com", "/").is_some());
    }

    #[test]
    fn weighted_selection_stays_in_tier() {
        let mut a = rule("example.com", "/", "http://a");
        a.weight = 1;
        let mut b = rule("example.com", "/", "http://b");
        b.weight = 1;
        let table = IngressTable {
            rules: vec![a, b],
            ..Default::default()
        };
        for _ in 0..10 {
            let r = table.match_rule("example.com", "/").unwrap();
            assert!(r.service_url == "http://a" || r.service_url == "http://b");
        }
    }
}
