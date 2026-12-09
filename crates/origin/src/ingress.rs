use arc_swap::ArcSwap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct IngressRule {
    pub hostname: String,    // exact, wildcard "*" or "*.example.com"
    pub path: String,        // path prefix or "*" catch-all
    pub service_url: String, // e.g. http://127.0.0.1:8080
}

#[derive(Debug, Clone, Default)]
pub struct IngressTable {
    pub rules: Vec<IngressRule>,
}

impl IngressTable {
    pub fn match_rule(&self, host: &str, path: &str) -> Option<IngressRule> {
        let host = tunneld_core::strip_port(host).to_ascii_lowercase();
        let mut best: Option<(usize, usize, IngressRule)> = None; // (host specificity, path len, rule)
        for r in &self.rules {
            if !host_matches(&r.hostname, &host) {
                continue;
            }
            if !path_matches(&r.path, path) {
                continue;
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
            let candidate = (host_spec, path_len, r.clone());
            match &best {
                Some((hs, pl, _)) => {
                    // First declared rule wins on exact ties (host_spec, path_len).
                    if host_spec > *hs || (host_spec == *hs && path_len > *pl) {
                        best = Some(candidate);
                    }
                }
                None => best = Some(candidate),
            }
        }
        best.map(|x| x.2)
    }
}

pub type SharedIngress = Arc<ArcSwap<IngressTable>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_host_matching_is_case_insensitive() {
        let table = IngressTable {
            rules: vec![IngressRule {
                hostname: "*.Example.com".into(),
                path: "*".into(),
                service_url: "http://127.0.0.1:1".into(),
            }],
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
            rules: vec![IngressRule {
                hostname: "Example.com".into(),
                path: "*".into(),
                service_url: "http://127.0.0.1:1".into(),
            }],
        };
        assert!(table.match_rule("example.com", "/").is_some());
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case("*") {
        return true;
    }
    let pattern_lc = pattern.to_ascii_lowercase();
    if let Some(suffix) = pattern_lc.strip_prefix("*.") {
        // Hostnames are case-insensitive; compare both branches case-insensitively.
        // Standard wildcard semantics: *.example.com matches a leading label only,
        // not the apex domain example.com.
        let suffix = suffix.to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        // Standard wildcard semantics: exactly one leading label, not the apex
        // and not a multi-label prefix.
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
        // An empty pattern is not a catch-all; treat it as an exact "/" match.
        return path == "/" || path.is_empty();
    }
    if pattern.ends_with('*') {
        let prefix = &pattern[..pattern.len() - 1];
        return path.starts_with(prefix);
    }
    // prefix match with a path boundary so `/api` does not match `/apiv2`.
    if path == pattern {
        return true;
    }
    if pattern.ends_with('/') {
        path.starts_with(pattern)
    } else {
        path.starts_with(&format!("{}/", pattern))
    }
}
