//! DNS proxy/forwarder with split-DNS domain routing support.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

pub fn normalize_domain(name: &str) -> String {
    name.trim()
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase()
}

pub fn domain_matches(domain: &str, rule: &str) -> bool {
    let d = normalize_domain(domain);
    let mut r = normalize_domain(rule);
    if d.is_empty() || r.is_empty() {
        return false;
    }
    if let Some(rest) = r.strip_prefix("*.") {
        r = rest.to_string();
        return d == r || d.ends_with(&format!(".{}", r));
    }
    let subdomain_only = rule.trim().starts_with('.');
    if subdomain_only {
        let r = r.trim_start_matches('.').to_string();
        if r.is_empty() {
            return false;
        }
        return d != r && d.ends_with(&format!(".{}", r));
    }
    d == r || d.ends_with(&format!(".{}", r))
}

pub fn matches_domain(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}

pub fn suffix_match(domain: &str, suffix: &str) -> bool {
    domain_matches(domain, suffix)
}
pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain_matches(domain, suffix)
}
pub fn matches_suffix(domain: &str, suffix: &str) -> bool {
    domain_matches(domain, suffix)
}
pub fn match_domain(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}
pub fn domain_match(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}
pub fn is_domain_match(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}
pub fn split_dns_match(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}
pub fn split_dns_matches(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}
pub fn route_domain(domain: &str, rule: &str) -> bool {
    domain_matches(domain, rule)
}

pub fn suffix_matches(domain: &str, suffix: &str) -> bool {
    domain_matches(domain, suffix)
}

pub fn domain_suffix_match(domain: &str, suffix: &str) -> bool {
    domain_matches(domain, suffix)
}

pub fn is_subdomain_of(domain: &str, parent: &str) -> bool {
    domain_matches(domain, parent)
}

pub fn split_dns_allowed<I>(domain: &str, rules: I) -> bool
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    rules
        .into_iter()
        .any(|r| domain_matches(domain, r.as_ref()))
}

pub fn dns_query_name(packet: &[u8]) -> Option<String> {
    parse_dns_name_at(packet, 12).map(|(name, _)| name)
}

pub fn parse_dns_query_name(packet: &[u8]) -> Option<String> {
    dns_query_name(packet)
}

pub fn extract_query_name(packet: &[u8]) -> Option<String> {
    dns_query_name(packet)
}

pub fn dns_question_name(packet: &[u8]) -> Option<String> {
    dns_query_name(packet)
}

fn parse_dns_name_at(packet: &[u8], pos: usize) -> Option<(String, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut jumped = false;
    let mut end_pos = pos;
    let mut current = pos;
    loop {
        if current >= packet.len() {
            return None;
        }
        let len = packet[current] as usize;
        if len == 0 {
            if !jumped {
                end_pos = current + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if current + 1 >= packet.len() {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | packet[current + 1] as usize;
            if ptr >= packet.len() {
                return None;
            }
            if !visited.insert(current) {
                return None;
            }
            if !jumped {
                end_pos = current + 2;
                jumped = true;
            }
            current = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        current += 1;
        if current + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[current..current + len]).to_string());
        current += len;
        if !jumped {
            end_pos = current;
        }
    }
    Some((labels.join("."), end_pos))
}

pub fn ephemeral_tunnel_id() -> [u8; 16] {
    use rand::RngCore;
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

pub fn tunnel_id_hex(id: &[u8; 16]) -> String {
    hex_encode(id)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone)]
pub struct SplitDnsRule {
    pub suffix: String,
    pub resolver: SocketAddr,
}

impl SplitDnsRule {
    pub fn new(suffix: impl Into<String>, resolver: SocketAddr) -> Self {
        Self {
            suffix: suffix.into(),
            resolver,
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        domain_matches(domain, &self.suffix)
    }
    pub fn resolver(&self) -> SocketAddr {
        self.resolver
    }
}

#[derive(Debug, Clone)]
pub struct DomainRule {
    pub domain: String,
    pub resolver: SocketAddr,
}

impl DomainRule {
    pub fn new(domain: impl Into<String>, resolver: SocketAddr) -> Self {
        Self {
            domain: domain.into(),
            resolver,
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        domain_matches(domain, &self.domain)
    }
    pub fn resolver(&self) -> SocketAddr {
        self.resolver
    }
}

#[derive(Debug, Clone)]
pub struct PatternRule {
    pub pattern: String,
    pub resolver: SocketAddr,
}

impl PatternRule {
    pub fn new(pattern: impl Into<String>, resolver: SocketAddr) -> Self {
        Self {
            pattern: pattern.into(),
            resolver,
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        domain_matches(domain, &self.pattern)
    }
    pub fn resolver(&self) -> SocketAddr {
        self.resolver
    }
}

pub trait DnsDomainMatcher {
    fn matches_rule(&self, domain: &str) -> bool;
    fn rule_resolver(&self) -> SocketAddr;
}

impl DnsDomainMatcher for SplitDnsRule {
    fn matches_rule(&self, domain: &str) -> bool {
        self.matches(domain)
    }
    fn rule_resolver(&self) -> SocketAddr {
        self.resolver
    }
}
impl DnsDomainMatcher for DomainRule {
    fn matches_rule(&self, domain: &str) -> bool {
        self.matches(domain)
    }
    fn rule_resolver(&self) -> SocketAddr {
        self.resolver
    }
}
impl DnsDomainMatcher for PatternRule {
    fn matches_rule(&self, domain: &str) -> bool {
        self.matches(domain)
    }
    fn rule_resolver(&self) -> SocketAddr {
        self.resolver
    }
}

#[derive(Debug, Clone, Default)]
pub struct SplitDnsRules {
    pub rules: Vec<SplitDnsRule>,
}

impl SplitDnsRules {
    pub fn new(rules: Vec<SplitDnsRule>) -> Self {
        Self { rules }
    }
    pub fn from_pairs(pairs: Vec<(String, SocketAddr)>) -> Self {
        Self {
            rules: pairs
                .into_iter()
                .map(|(s, r)| SplitDnsRule::new(s, r))
                .collect(),
        }
    }
    pub fn from_suffixes(suffixes: &[impl AsRef<str>], resolver: SocketAddr) -> Self {
        Self {
            rules: suffixes
                .iter()
                .map(|s| SplitDnsRule::new(s.as_ref(), resolver))
                .collect(),
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        self.rules.iter().any(|r| r.matches(domain))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        self.rules
            .iter()
            .find(|r| r.matches(domain))
            .map(|r| r.resolver)
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        self.resolver_for(domain).unwrap_or(default)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DomainRules {
    pub rules: Vec<DomainRule>,
}

impl DomainRules {
    pub fn new(rules: Vec<DomainRule>) -> Self {
        Self { rules }
    }
    pub fn from_pairs(pairs: Vec<(String, SocketAddr)>) -> Self {
        Self {
            rules: pairs
                .into_iter()
                .map(|(s, r)| DomainRule::new(s, r))
                .collect(),
        }
    }
    pub fn from_domains(domains: &[impl AsRef<str>], resolver: SocketAddr) -> Self {
        Self {
            rules: domains
                .iter()
                .map(|s| DomainRule::new(s.as_ref(), resolver))
                .collect(),
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        self.rules.iter().any(|r| r.matches(domain))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        self.rules
            .iter()
            .find(|r| r.matches(domain))
            .map(|r| r.resolver)
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        self.resolver_for(domain).unwrap_or(default)
    }
}

#[derive(Debug, Clone, Default)]
pub struct PatternRules {
    pub rules: Vec<PatternRule>,
}

impl PatternRules {
    pub fn new(rules: Vec<PatternRule>) -> Self {
        Self { rules }
    }
    pub fn matches(&self, domain: &str) -> bool {
        self.rules.iter().any(|r| r.matches(domain))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        self.rules
            .iter()
            .find(|r| r.matches(domain))
            .map(|r| r.resolver)
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        self.resolver_for(domain).unwrap_or(default)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SplitDnsConfig {
    pub domains: Vec<String>,
    pub tunnel_resolver: Option<SocketAddr>,
    pub default_resolver: Option<SocketAddr>,
}

impl SplitDnsConfig {
    pub fn new(domains: Vec<String>, tunnel_resolver: SocketAddr) -> Self {
        Self {
            domains,
            tunnel_resolver: Some(tunnel_resolver),
            default_resolver: None,
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        self.domains.iter().any(|d| domain_matches(domain, d))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        if self.matches(domain) {
            self.tunnel_resolver
        } else {
            None
        }
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        if self.matches(domain) {
            self.tunnel_resolver.unwrap_or(default)
        } else {
            self.default_resolver.unwrap_or(default)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsSplitConfig {
    pub domains: Vec<String>,
    pub tunnel_resolver: Option<SocketAddr>,
    pub default_resolver: Option<SocketAddr>,
}

impl DnsSplitConfig {
    pub fn new(domains: Vec<String>, tunnel_resolver: SocketAddr) -> Self {
        Self {
            domains,
            tunnel_resolver: Some(tunnel_resolver),
            default_resolver: None,
        }
    }
    pub fn matches(&self, domain: &str) -> bool {
        self.domains.iter().any(|d| domain_matches(domain, d))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        if self.matches(domain) {
            self.tunnel_resolver
        } else {
            None
        }
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        if self.matches(domain) {
            self.tunnel_resolver.unwrap_or(default)
        } else {
            self.default_resolver.unwrap_or(default)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsConfig {
    pub suffixes: Vec<String>,
    pub domains: Vec<String>,
    pub resolver: Option<SocketAddr>,
    pub tunnel_resolver: Option<SocketAddr>,
    pub default_resolver: Option<SocketAddr>,
}

impl DnsConfig {
    pub fn matches(&self, domain: &str) -> bool {
        self.suffixes
            .iter()
            .chain(self.domains.iter())
            .any(|d| domain_matches(domain, d))
    }
    pub fn resolver_for(&self, domain: &str) -> Option<SocketAddr> {
        if self.matches(domain) {
            self.tunnel_resolver.or(self.resolver)
        } else {
            None
        }
    }
    pub fn route(&self, domain: &str, default: SocketAddr) -> SocketAddr {
        if self.matches(domain) {
            self.tunnel_resolver.or(self.resolver).unwrap_or(default)
        } else {
            self.default_resolver.unwrap_or(default)
        }
    }
}

pub type DnsRule = DomainRule;
pub type DnsSplitRule = DomainRule;
pub type SplitDnsDomainRule = SplitDnsRule;
pub type DnsDomainRule = DomainRule;
pub type SplitDnsMatcher = SplitDnsRules;
pub type DnsMatcher = DomainRules;
pub type DomainMatcherAlias = DomainRules;

pub async fn run_dns_proxy(listen: SocketAddr, resolver: SocketAddr) -> anyhow::Result<()> {
    run_dns_proxy_with_resolver(listen, move |_| resolver).await
}

pub async fn run_dns_proxy_with_resolver<F>(
    listen: SocketAddr,
    resolver_for: F,
) -> anyhow::Result<()>
where
    F: Fn(&[u8]) -> SocketAddr + Send + Sync + 'static,
{
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    let sem = Arc::new(Semaphore::new(256));
    let mut buf = vec![0u8; 65535];
    let mut backoff = Duration::from_millis(10);
    let resolver_for = Arc::new(resolver_for);
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(r) => {
                backoff = Duration::from_millis(10);
                r
            }
            Err(e) => {
                tracing::warn!(%e, "dns listen recv failed; backing off");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
                continue;
            }
        };
        let query = buf[..n].to_vec();
        debug_assert_eq!(query.len(), n);
        let client_sock = sock.clone();
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!("dns proxy at capacity; dropping query");
                continue;
            }
        };
        let resolver = resolver_for(&query);
        tokio::spawn(async move {
            let _permit = permit;
            let upstream_sock = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => s,
                Err(_) => return,
            };
            if upstream_sock.send_to(&query, resolver).await.is_ok() {
                let query_id = if query.len() >= 2 {
                    u16::from_be_bytes([query[0], query[1]])
                } else {
                    0
                };
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                const MAX_IGNORED: u32 = 10;
                let mut ignored = 0u32;
                let mut ubuf = vec![0u8; 65535];
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        tracing::debug!("dns upstream response timed out");
                        break;
                    }
                    match tokio::time::timeout(remaining, upstream_sock.recv_from(&mut ubuf)).await
                    {
                        Ok(Ok((m, from))) => {
                            if from != resolver {
                                ignored += 1;
                                if ignored >= MAX_IGNORED {
                                    tracing::debug!(
                                        query_id,
                                        m,
                                        "too many non-matching dns responses; giving up"
                                    );
                                    break;
                                }
                                continue;
                            }
                            let matches =
                                m >= 2 && u16::from_be_bytes([ubuf[0], ubuf[1]]) == query_id;
                            if matches {
                                let _ = client_sock.send_to(&ubuf[..m], src).await;
                                break;
                            }
                            ignored += 1;
                            if ignored >= MAX_IGNORED {
                                tracing::debug!(
                                    query_id,
                                    m,
                                    "too many non-matching dns responses; giving up"
                                );
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(%e, "dns upstream recv failed");
                            break;
                        }
                        Err(_) => {
                            tracing::debug!("dns upstream response timed out");
                            break;
                        }
                    }
                }
            }
        });
    }
}

pub async fn run_dns_proxy_with_split_dns(
    listen: SocketAddr,
    default_resolver: SocketAddr,
    tunnel_resolver: SocketAddr,
    domains: Vec<String>,
) -> anyhow::Result<()> {
    run_dns_proxy_with_resolver(listen, move |q| {
        let name = dns_query_name(q).unwrap_or_default();
        if domains.iter().any(|d| domain_matches(&name, d)) {
            tunnel_resolver
        } else {
            default_resolver
        }
    })
    .await
}

pub async fn run_split_dns_proxy(
    listen: SocketAddr,
    default_resolver: SocketAddr,
    tunnel_resolver: SocketAddr,
    domains: Vec<String>,
) -> anyhow::Result<()> {
    run_dns_proxy_with_split_dns(listen, default_resolver, tunnel_resolver, domains).await
}

pub async fn run_dns_proxy_with_rules(
    listen: SocketAddr,
    default_resolver: SocketAddr,
    rules: SplitDnsRules,
) -> anyhow::Result<()> {
    run_dns_proxy_with_resolver(listen, move |q| {
        let name = dns_query_name(q).unwrap_or_default();
        rules.route(&name, default_resolver)
    })
    .await
}

pub async fn run_dns_proxy_with_domain_rules(
    listen: SocketAddr,
    default_resolver: SocketAddr,
    rules: DomainRules,
) -> anyhow::Result<()> {
    run_dns_proxy_with_resolver(listen, move |q| {
        let name = dns_query_name(q).unwrap_or_default();
        rules.route(&name, default_resolver)
    })
    .await
}

pub async fn run_dns_proxy_with_pattern_rules(
    listen: SocketAddr,
    default_resolver: SocketAddr,
    rules: PatternRules,
) -> anyhow::Result<()> {
    run_dns_proxy_with_resolver(listen, move |q| {
        let name = dns_query_name(q).unwrap_or_default();
        rules.route(&name, default_resolver)
    })
    .await
}

pub async fn run_dns_proxy_with_config(
    listen: SocketAddr,
    config: SplitDnsConfig,
) -> anyhow::Result<()> {
    let default_resolver = config
        .default_resolver
        .unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());
    let tunnel = config.tunnel_resolver.unwrap_or(default_resolver);
    let domains = config.domains.clone();
    run_dns_proxy_with_split_dns(listen, default_resolver, tunnel, domains).await
}

pub async fn run_dns_proxy_with_dns_split_config(
    listen: SocketAddr,
    config: DnsSplitConfig,
) -> anyhow::Result<()> {
    let default_resolver = config
        .default_resolver
        .unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());
    let tunnel = config.tunnel_resolver.unwrap_or(default_resolver);
    let domains = config.domains.clone();
    run_dns_proxy_with_split_dns(listen, default_resolver, tunnel, domains).await
}

pub async fn run_dns_proxy_with_dns_config(
    listen: SocketAddr,
    config: DnsConfig,
) -> anyhow::Result<()> {
    let default_resolver = config
        .default_resolver
        .unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());
    let tunnel = config
        .tunnel_resolver
        .or(config.resolver)
        .unwrap_or(default_resolver);
    let mut domains = config.domains.clone();
    domains.extend(config.suffixes.clone());
    run_dns_proxy_with_split_dns(listen, default_resolver, tunnel, domains).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_matches_basic() {
        assert!(domain_matches("api.example.com", "example.com"));
        assert!(domain_matches("example.com", "example.com"));
        assert!(!domain_matches("notexample.com", "example.com"));
        assert!(!domain_matches("example.org", "example.com"));
    }

    #[test]
    fn leading_dot_subdomain_only() {
        assert!(domain_matches("sub.example.com", ".example.com"));
        assert!(!domain_matches("example.com", ".example.com"));
    }

    #[test]
    fn case_insensitive() {
        assert!(domain_matches("API.Example.COM", "example.com"));
    }

    #[test]
    fn wildcard() {
        assert!(domain_matches("a.example.com", "*.example.com"));
    }

    #[test]
    fn split_dns_allowed_works() {
        let rules = vec!["example.com".to_string()];
        assert!(split_dns_allowed("x.example.com", &rules));
        assert!(!split_dns_allowed("other.org", &rules));
    }

    #[test]
    fn parse_query_name() {
        let mut pkt = vec![0u8; 12];
        pkt[4] = 0;
        pkt[5] = 1;
        for label in ["example", "com"] {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(dns_query_name(&pkt), Some("example.com".to_string()));
    }

    #[test]
    fn ephemeral_ids_differ() {
        assert_ne!(ephemeral_tunnel_id(), ephemeral_tunnel_id());
    }
}
