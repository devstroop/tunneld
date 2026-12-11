use arc_swap::ArcSwap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

// L7 middleware type aliases (re-exported from core config).
pub type RateLimitConfig = tunneld_core::config::OriginRateLimitConfig;
pub type RateLimit = RateLimitConfig;
pub type RateLimitMiddleware = RateLimitConfig;
pub type RateLimiterConfig = RateLimitConfig;
pub type HeaderRewriteConfig = tunneld_core::config::OriginHeaderRewriteConfig;
pub type HeaderRewrite = HeaderRewriteConfig;
pub type HeadersConfig = HeaderRewriteConfig;
pub type HeaderManipulation = HeaderRewriteConfig;
pub type CorsConfig = tunneld_core::config::OriginCorsConfig;
pub type CorsPolicy = CorsConfig;
pub type Cors = CorsConfig;
pub type JwtConfig = tunneld_core::config::OriginJwtConfig;
pub type JwtVerification = JwtConfig;
pub type JwtAuth = JwtConfig;
pub type JwtMiddleware = JwtConfig;
pub type Middleware = tunneld_core::config::OriginMiddleware;
pub type MiddlewareConfig = Middleware;
pub type MiddlewareRule = Middleware;
pub type IngressMiddleware = Middleware;
pub type L7Middleware = Middleware;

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
    // L7 middleware fields
    pub rate_limit: Option<RateLimitConfig>,
    pub rate_limiting: Option<RateLimitConfig>,
    pub rate_limiter: Option<RateLimitConfig>,
    pub ratelimit: Option<RateLimitConfig>,
    pub headers: Option<HeaderRewriteConfig>,
    pub header_rewrite: Option<HeaderRewriteConfig>,
    pub headers_rewrite: Option<HeaderRewriteConfig>,
    pub header_manipulation: Option<HeaderRewriteConfig>,
    pub cors: Option<CorsConfig>,
    pub cors_policy: Option<CorsConfig>,
    pub cors_config: Option<CorsConfig>,
    pub jwt: Option<JwtConfig>,
    pub jwt_verification: Option<JwtConfig>,
    pub jwt_auth: Option<JwtConfig>,
    pub jwt_config: Option<JwtConfig>,
    pub middleware: Vec<Middleware>,
    pub middlewares: Vec<Middleware>,
    pub middleware_chain: Vec<Middleware>,
    pub middleware_pipeline: Vec<Middleware>,
    pub chain: Vec<Middleware>,
    // TLS upstream options
    pub ca_pool: Option<String>,
    pub origin_server_name: Option<String>,
    pub no_tls_verify: bool,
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
            rate_limit: None,
            rate_limiting: None,
            rate_limiter: None,
            ratelimit: None,
            headers: None,
            header_rewrite: None,
            headers_rewrite: None,
            header_manipulation: None,
            cors: None,
            cors_policy: None,
            cors_config: None,
            jwt: None,
            jwt_verification: None,
            jwt_auth: None,
            jwt_config: None,
            middleware: Vec::new(),
            middlewares: Vec::new(),
            middleware_chain: Vec::new(),
            middleware_pipeline: Vec::new(),
            chain: Vec::new(),
            ca_pool: None,
            origin_server_name: None,
            no_tls_verify: false,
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
            rate_limit: None,
            rate_limiting: None,
            rate_limiter: None,
            ratelimit: None,
            headers: None,
            header_rewrite: None,
            headers_rewrite: None,
            header_manipulation: None,
            cors: None,
            cors_policy: None,
            cors_config: None,
            jwt: None,
            jwt_verification: None,
            jwt_auth: None,
            jwt_config: None,
            middleware: Vec::new(),
            middlewares: Vec::new(),
            middleware_chain: Vec::new(),
            middleware_pipeline: Vec::new(),
            chain: Vec::new(),
            ca_pool: None,
            origin_server_name: None,
            no_tls_verify: false,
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

#[derive(Debug, Clone)]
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
    /// Concurrent stream limiter for backpressure on this origin.
    pub stream_limiter: std::sync::Arc<tunneld_core::backpressure::StreamLimiter>,
    /// Stable identity for this table instance, used to deduplicate background
    /// tasks (such as health checks) across reloads without relying on pointer
    /// identity. Carried over by `replace_ingress_table`.
    pub id: u64,
}

impl Default for IngressTable {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            counter: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            stream_limiter: std::sync::Arc::new(tunneld_core::backpressure::StreamLimiter::new(
                4096,
            )),
            id: next_id(),
        }
    }
}

static NEXT_HEALTH_CHECK_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_id() -> u64 {
    NEXT_HEALTH_CHECK_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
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
/// load-balancing state resets with the old table. Prefer
/// `replace_ingress_table` when swapping tables so the previous counter is
/// carried over automatically.
pub type SharedIngress = Arc<ArcSwap<IngressTable>>;
/// Weak reference to a [`SharedIngress`], used by background tasks so they do
/// not keep the instance alive.
pub type WeakIngress = std::sync::Weak<ArcSwap<IngressTable>>;

/// Convert either a strong or weak ingress reference into a [`WeakIngress`].
///
/// Callers that hand a weak reference (or a temporary strong reference) to
/// [`run_health_checks`] must ensure a strong [`SharedIngress`] is retained for
/// the entire lifetime of the health-check task; otherwise the weak upgrade
/// fails on the first iteration and probing stops silently (apart from a
/// warning log).
pub trait IntoWeakIngress {
    fn into_weak_ingress(self) -> WeakIngress;
}
impl IntoWeakIngress for SharedIngress {
    fn into_weak_ingress(self) -> WeakIngress {
        Arc::downgrade(&self)
    }
}
impl IntoWeakIngress for WeakIngress {
    fn into_weak_ingress(self) -> WeakIngress {
        self
    }
}
impl IntoWeakIngress for &SharedIngress {
    fn into_weak_ingress(self) -> WeakIngress {
        Arc::downgrade(self)
    }
}

/// Replace the table stored in `shared` while preserving the previous table's
/// load-balancing counter.
///
/// Note: a fresh `StreamLimiter` is installed from the new table/config. In-flight
/// streams acquired against the previous limiter are not migrated, so a lowered
/// limit may be transiently exceeded until those streams complete.
///
/// Config reloads that build a new `IngressTable` (for example via
/// `IngressTable::new` or `From`) would otherwise reset accumulated
/// load-balancing state. This helper carries the previous counter over so
/// balancing continuity is preserved. Use `shared.store(...)` directly only when
/// a fresh counter is explicitly desired.
pub fn replace_ingress_table(shared: &SharedIngress, mut new_table: IngressTable) {
    let previous = shared.load();
    new_table.counter = previous.counter.clone();
    // Do not carry the previous stream limiter over: reloads must be able to
    // apply an updated configured stream limit. The new table's limiter (built
    // from the current config) takes effect.
    // Carry the stable health-check identity over so background tasks are not
    // duplicated or skipped across reloads.
    new_table.id = previous.id;
    // Carry over health state for matching backends so a reload does not
    // reset a known-bad backend to healthy. Matching is by service_url and
    // health_check_path.
    for new_rule in &mut new_table.rules {
        if let Some(prev) = previous.rules.iter().find(|p| {
            // Carry health state over for the same backend endpoint. Require the
            // routing host, path, and methods to match as well, so distinct
            // rules that merely share a service URL do not inherit each other's
            // health.
            p.hostname == new_rule.hostname
                && p.path == new_rule.path
                && p.service_url == new_rule.service_url
                && p.methods == new_rule.methods
                && p.health_check_path == new_rule.health_check_path
        }) {
            new_rule.healthy = prev.healthy.clone();
        }
    }
    shared.store(Arc::new(new_table));
}

/// Run background health checks against the backends referenced by `ingress`.
///
/// `ingress` is converted to a weak reference internally, so the caller MUST
/// keep at least one strong [`SharedIngress`] alive for as long as health
/// probing should continue; otherwise this task exits on the first iteration.
pub async fn run_health_checks<I: IntoWeakIngress>(ingress: I) {
    let weak = ingress.into_weak_ingress();
    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    // Hysteresis thresholds: a backend must fail/succeed this many times in a
    // row before its health flag flips, so a single transient probe result can
    // no longer flap the state.
    const FAILURE_THRESHOLD: u32 = 2;
    const SUCCESS_THRESHOLD: u32 = 2;

    // Per-backend consecutive-outcome counters, keyed by the health flag's Arc
    // pointer. Streaks are cleared whenever the set of flags changes (see
    // below), so a reused allocation cannot inherit stale state.
    let mut streaks: HashMap<usize, (u32, u32)> = HashMap::new();
    // Identity (routing metadata) last observed for each health flag, used to
    // reset streaks when a reused Arc now backs a different rule.
    let mut arc_identities: HashMap<usize, String> = HashMap::new();
    // Track the set of health flags seen last cycle; if it changes (backend
    // replacement/reload), drop all streaks so a reused URL cannot inherit
    // stale consecutive counts from a previous backend.
    let mut previous_arcs: HashSet<usize> = HashSet::new();

    loop {
        let shared = match weak.upgrade() {
            Some(s) => s,
            None => {
                tracing::warn!("ingress table dropped; stopping health checks");
                return;
            }
        };
        let table = shared.load();

        // Collect the probe targets up front so we can probe them concurrently
        // instead of serially.
        let targets: Vec<(Arc<std::sync::atomic::AtomicBool>, String, String)> = table
            .rules
            .iter()
            .filter_map(|rule| {
                rule.health_check_path.as_ref().and_then(|path| {
                    let normalized = if path.starts_with('/') {
                        path.clone()
                    } else {
                        format!("/{}", path)
                    };
                    let url = format!("{}{}", rule.service_url.trim_end_matches('/'), normalized);
                    if url.parse::<hyper::Uri>().is_err() {
                        tracing::warn!(%url, "invalid health-check URL; skipping probe");
                        return None;
                    }
                    let identity = format!(
                        "{}\x00{}\x00{}\x00{}\x00{}\x00{:?}",
                        rule.hostname,
                        rule.path,
                        rule.service_url,
                        rule.methods.join(","),
                        rule.weight,
                        rule.health_check_path
                    );
                    Some((rule.healthy.clone(), url, identity))
                })
            })
            .collect();

        let current_arcs: HashSet<usize> = targets
            .iter()
            .map(|(healthy, _, _)| Arc::as_ptr(healthy) as usize)
            .collect();
        if current_arcs != previous_arcs {
            streaks.clear();
            arc_identities.clear();
            previous_arcs = current_arcs;
        }
        // Reset streaks for any reused Arc whose rule identity changed.
        for (healthy, _, identity) in &targets {
            let key = Arc::as_ptr(healthy) as usize;
            if let Some(prev) = arc_identities.get(&key) {
                if prev != identity {
                    streaks.remove(&key);
                }
            }
            arc_identities.insert(key, identity.clone());
        }

        let futures = targets.iter().map(|(healthy, url, _)| {
            let healthy = healthy.clone();
            let url = url.clone();
            async move {
                let result = http_probe(&url).await;
                (healthy, url, result)
            }
        });
        let results = futures::future::join_all(futures).await;

        // Re-load the active table before applying results so that a reload
        // which swapped the table mid-cycle does not cause us to update
        // orphaned flags that the proxy no longer reads.
        let active_table = shared.load();
        let active_arcs: HashSet<usize> = active_table
            .rules
            .iter()
            .map(|r| Arc::as_ptr(&r.healthy) as usize)
            .collect();

        for (healthy, _url, ok) in results {
            let key = Arc::as_ptr(&healthy) as usize;
            // Skip results for backends that are no longer in the active table.
            if !active_arcs.contains(&key) {
                continue;
            }
            let entry = streaks.entry(key).or_insert((0, 0));
            if ok {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = 0;
                if entry.0 >= SUCCESS_THRESHOLD {
                    healthy.store(true, Ordering::Release);
                }
            } else {
                entry.1 = entry.1.saturating_add(1);
                entry.0 = 0;
                if entry.1 >= FAILURE_THRESHOLD {
                    healthy.store(false, Ordering::Release);
                }
            }
        }

        // Drop counters/identities for backends that are no longer present in
        // the active table to avoid unbounded growth across config reloads.
        streaks.retain(|key, _| active_arcs.contains(key));
        arc_identities.retain(|key, _| active_arcs.contains(key));

        drop(shared);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Spawn background health checks for `ingress` exactly once per live instance.
pub fn spawn_health_checks(ingress: SharedIngress) {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex, Weak};
    static STARTED: LazyLock<Mutex<HashMap<u64, Weak<arc_swap::ArcSwap<IngressTable>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = ingress.load().id;
    let newly_started = {
        let mut guard = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, w| w.strong_count() > 0);
        use std::collections::hash_map::Entry;
        match guard.entry(key) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(Arc::downgrade(&ingress));
                true
            }
        }
    };
    if newly_started {
        let weak = Arc::downgrade(&ingress);
        tokio::spawn(async move {
            run_health_checks(weak).await;
        });
    }
}

static HEALTH_HTTP_CLIENT: std::sync::OnceLock<
    std::sync::Arc<
        hyper_util::client::legacy::Client<
            hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
            http_body_util::Full<bytes::Bytes>,
        >,
    >,
> = std::sync::OnceLock::new();

pub fn health_http_client() -> std::sync::Arc<
    hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Full<bytes::Bytes>,
    >,
> {
    HEALTH_HTTP_CLIENT
        .get_or_init(|| {
            // Combine native system roots with the Mozilla webpki set so that
            // backends using either public or private/internal CAs can be
            // probed successfully.
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            let tls_config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build();
            std::sync::Arc::new(
                hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                    .build(https),
            )
        })
        .clone()
}

async fn http_probe(url: &str) -> bool {
    use std::time::Duration;
    let uri: hyper::Uri = match url.parse() {
        Ok(u) => u,
        Err(_) => return false,
    };
    let client = health_http_client();
    let req = match hyper::Request::builder()
        .uri(uri)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
    {
        Ok(r) => r,
        Err(_) => return false,
    };
    // Wrap the entire request + body collection in the timeout so a backend
    // that sends headers promptly but stalls the body cannot hang the probe.
    let res = tokio::time::timeout(Duration::from_secs(2), async {
        let resp = client.request(req).await?;
        let ok = resp.status().is_success();
        // Drain the body (bounded) so a misbehaving backend cannot exhaust
        // memory or hold the probe open.
        use http_body_util::BodyExt;
        let mut body = resp.into_body();
        let mut total = 0usize;
        const MAX_BODY: usize = 64 * 1024;
        while total < MAX_BODY {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        if total + data.len() > MAX_BODY {
                            break;
                        }
                        total += data.len();
                    }
                }
                _ => break,
            }
        }
        Ok::<bool, hyper_util::client::legacy::Error>(ok)
    })
    .await;
    match res {
        Ok(Ok(ok)) => ok,
        _ => false,
    }
}

impl IngressTable {
    /// Construct a table from a list of rules with a fresh load-balancing counter.
    pub fn new(rules: Vec<IngressRule>) -> Self {
        Self::with_counter(
            rules,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        )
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
        Self::with_counter_and_limit(rules, counter, 4096)
    }

    /// Construct a table from rules, reusing a counter and applying an explicit
    /// stream limit.
    pub fn with_counter_and_limit(
        rules: Vec<IngressRule>,
        counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
        max_streams: usize,
    ) -> Self {
        Self {
            rules,
            counter,
            stream_limiter: std::sync::Arc::new(tunneld_core::backpressure::StreamLimiter::new(
                max_streams,
            )),
            id: next_id(),
        }
    }

    /// Construct a table from rules with a fresh counter and an explicit stream
    /// limit.
    pub fn new_with_limit(rules: Vec<IngressRule>, max_streams: usize) -> Self {
        Self::with_counter_and_limit(
            rules,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            max_streams,
        )
    }

    /// Alias for [`IngressTable::new_with_limit`].
    pub fn with_limit(rules: Vec<IngressRule>, max_streams: usize) -> Self {
        Self::new_with_limit(rules, max_streams)
    }

    /// Build an [`IngressTable`] from an [`OriginConfig`], deriving rules and
    /// the stream limit from configuration.
    pub fn from_config(config: &tunneld_core::config::OriginConfig) -> Self {
        let cfg = config;
        let rules: Vec<IngressRule> = cfg
            .ingress
            .iter()
            .map(|r| {
                let mut rule = IngressRule::new(&r.hostname, &r.path, &r.service_url);
                rule.methods = r.methods.clone();
                rule.weight = if r.weight == 0 { 1 } else { r.weight };
                rule.health_check_path = r.health_check_path.clone();
                rule.rate_limit = r.rate_limit.clone();
                rule.rate_limiting = r.rate_limiting.clone();
                rule.rate_limiter = r.rate_limiter.clone();
                rule.ratelimit = r.ratelimit.clone();
                rule.headers = r.headers.clone();
                rule.header_rewrite = r.header_rewrite.clone();
                rule.headers_rewrite = r.headers_rewrite.clone();
                rule.header_manipulation = r.header_manipulation.clone();
                rule.cors = r.cors.clone();
                rule.cors_policy = r.cors_policy.clone();
                rule.cors_config = r.cors_config.clone();
                rule.jwt = r.jwt.clone();
                rule.jwt_verification = r.jwt_verification.clone();
                rule.jwt_auth = r.jwt_auth.clone();
                rule.jwt_config = r.jwt_config.clone();
                rule.middleware = r.middleware.clone();
                rule.middlewares = r.middlewares.clone();
                rule.middleware_chain = r.middleware_chain.clone();
                rule.middleware_pipeline = r.middleware_pipeline.clone();
                rule.chain = r.chain.clone();
                rule.ca_pool = r.ca_pool.clone();
                rule.origin_server_name = r.origin_server_name.clone();
                rule.no_tls_verify = r.no_tls_verify;
                // Validate TLS overrides at rule load time for early diagnostics.
                if let Some(ca) = &rule.ca_pool {
                    if !ca.contains("-----BEGIN CERTIFICATE-----") {
                        if let Err(e) = std::fs::read(ca) {
                            tracing::error!(ca, %e, "ca_pool file could not be read at rule load time");
                        }
                    }
                }
                if let Some(name) = &rule.origin_server_name {
                    if rustls::pki_types::ServerName::try_from(name.clone()).is_err() {
                        tracing::error!(sni = %name, "invalid origin_server_name at rule load time");
                    }
                }
                rule
            })
            .collect();
        let max_streams = cfg.stream_limit();
        Self::new_with_limit(rules, max_streams)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn from_origin_config(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn from_core_config(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn new_with_config(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn with_config(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn load_config(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Alias for [`IngressTable::from_config`].
    pub fn load(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
    }

    /// Derive the configured stream limit from an [`OriginConfig`].
    pub fn stream_limit_from_config(config: &tunneld_core::config::OriginConfig) -> usize {
        config.stream_limit()
    }
}

impl From<tunneld_core::config::OriginConfig> for IngressTable {
    fn from(config: tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(&config)
    }
}

impl From<&tunneld_core::config::OriginConfig> for IngressTable {
    fn from(config: &tunneld_core::config::OriginConfig) -> Self {
        Self::from_config(config)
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

impl serde::Serialize for IngressRule {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("IngressRule", 30)?;
        state.serialize_field("hostname", &self.hostname)?;
        state.serialize_field("path", &self.path)?;
        state.serialize_field("service_url", &self.service_url)?;
        state.serialize_field("methods", &self.methods)?;
        state.serialize_field("weight", &self.weight)?;
        state.serialize_field("health_check_path", &self.health_check_path)?;
        state.serialize_field(
            "healthy",
            &self.healthy.load(std::sync::atomic::Ordering::Relaxed),
        )?;
        state.serialize_field("rate_limit", &self.rate_limit)?;
        state.serialize_field("rate_limiting", &self.rate_limiting)?;
        state.serialize_field("rate_limiter", &self.rate_limiter)?;
        state.serialize_field("ratelimit", &self.ratelimit)?;
        state.serialize_field("headers", &self.headers)?;
        state.serialize_field("header_rewrite", &self.header_rewrite)?;
        state.serialize_field("headers_rewrite", &self.headers_rewrite)?;
        state.serialize_field("header_manipulation", &self.header_manipulation)?;
        state.serialize_field("cors", &self.cors)?;
        state.serialize_field("cors_policy", &self.cors_policy)?;
        state.serialize_field("cors_config", &self.cors_config)?;
        state.serialize_field("jwt", &self.jwt)?;
        state.serialize_field("jwt_verification", &self.jwt_verification)?;
        state.serialize_field("jwt_auth", &self.jwt_auth)?;
        state.serialize_field("jwt_config", &self.jwt_config)?;
        state.serialize_field("middleware", &self.middleware)?;
        state.serialize_field("middlewares", &self.middlewares)?;
        state.serialize_field("middleware_chain", &self.middleware_chain)?;
        state.serialize_field("middleware_pipeline", &self.middleware_pipeline)?;
        state.serialize_field("chain", &self.chain)?;
        state.serialize_field("ca_pool", &self.ca_pool)?;
        state.serialize_field("origin_server_name", &self.origin_server_name)?;
        state.serialize_field("no_tls_verify", &self.no_tls_verify)?;
        state.end()
    }
}

impl serde::Serialize for IngressTable {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("IngressTable", 3)?;
        state.serialize_field("rules", &self.rules)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field(
            "counter",
            &self.counter.load(std::sync::atomic::Ordering::Relaxed),
        )?;
        state.end()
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
    fn perf_many_rules() {
        use std::time::Instant;
        let mut rules = Vec::new();
        for i in 0..1_000 {
            let mut r =
                IngressRule::new(&format!("host{}.example.com", i), "/", "http://127.0.0.1:1");
            r.weight = (i as u32 % 5) + 1;
            rules.push(r);
        }
        let table = IngressTable {
            rules,
            counter: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            ..Default::default()
        };
        let start = Instant::now();
        for i in 0..100 {
            let _ = table.match_rule(&format!("host{}.example.com", i % 1_000), "/api");
        }
        assert!(start.elapsed().as_secs() < 5);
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
