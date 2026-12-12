use crate::admin::AuditLog;
use std::collections::HashMap;
use std::sync::Arc;
use tunneld_core::jwt::{verify_jwt, JwtClaims, JwtConfig, JwtError, JwtPolicy};

// ---------------------------------------------------------------------------
// Policy decision / context (existing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allow: bool,
    pub reason: Option<String>,
}

impl PolicyDecision {
    pub fn allow() -> Self {
        Self {
            allow: true,
            reason: None,
        }
    }
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            reason: Some(reason.into()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicyContext {
    pub method: String,
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub claims: Option<JwtClaims>,
    pub client_cert_subject: Option<String>,
    pub token: Option<String>,
}

pub trait PolicyHook: Send + Sync {
    fn name(&self) -> &str {
        "policy-hook"
    }
    fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision;
}

// ---------------------------------------------------------------------------
// RBAC rule (per-hostname / per-resource)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[allow(unreachable_patterns)]
pub struct RbacRule {
    // Host matching
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub host_pattern: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,

    // Path matching
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub route: Option<String>,

    // Anonymous access
    #[serde(default)]
    pub allow_anonymous: bool,
    #[serde(default)]
    pub anonymous: bool,
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default)]
    pub public: bool,

    // Roles
    #[serde(default)]
    pub required_roles: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub required_role: Option<String>,
    #[serde(default)]
    pub role: Option<String>,

    // Groups
    #[serde(default)]
    pub required_groups: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub required_group: Option<String>,
    #[serde(default)]
    pub group: Option<String>,

    // Emails
    #[serde(default)]
    pub allowed_emails: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub allowed_email: Option<String>,
    #[serde(default)]
    pub email: Option<String>,

    // Users
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,

    // Generic claim rules: claim name -> allowed values
    #[serde(default)]
    pub claim_rules: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub required_claims: HashMap<String, String>,
}

// Type aliases for compatibility
pub type ResourceRbacRule = RbacRule;
pub type ResourcePolicy = RbacRule;
pub type ResourceRule = RbacRule;
pub type RbacPolicy = RbacRule;
pub type AccessRule = RbacRule;
pub type PolicyRule = RbacRule;
pub type ResourceAccessRule = RbacRule;
pub type HostRbacRule = RbacRule;
pub type HostPolicy = RbacRule;

impl RbacRule {
    pub fn new() -> Self {
        Self::default()
    }

    // --- host matching ---
    pub fn host_patterns(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in [&self.host, &self.hostname, &self.host_pattern, &self.domain]
            .into_iter()
            .flatten()
        {
            if !s.is_empty() {
                out.push(s.clone());
            }
        }
        out
    }

    pub fn matches_host(&self, host: &str) -> bool {
        let pats = self.host_patterns();
        if pats.is_empty() {
            return true;
        }
        let host = host.to_ascii_lowercase();
        pats.iter().any(|p| {
            let p = p.to_ascii_lowercase();
            if p == "*" || p.is_empty() {
                true
            } else if let Some(suffix) = p.strip_prefix("*.") {
                host == suffix || host.ends_with(&format!(".{}", suffix))
            } else {
                host == p
            }
        })
    }

    // --- path matching ---
    pub fn path_patterns(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in [&self.path, &self.path_prefix, &self.prefix, &self.route]
            .into_iter()
            .flatten()
        {
            if !s.is_empty() {
                out.push(s.clone());
            }
        }
        out
    }

    pub fn matches_path(&self, path: &str) -> bool {
        let pats = self.path_patterns();
        if pats.is_empty() {
            return true;
        }
        pats.iter().any(|p| {
            if p == "*" || p == "/*" {
                true
            } else if let Some(prefix) = p.strip_suffix('*') {
                path.starts_with(prefix)
            } else if p.ends_with('/') {
                path.starts_with(p)
            } else {
                path == p || path.starts_with(&format!("{}/", p))
            }
        })
    }

    pub fn matches(&self, host: &str, path: &str) -> bool {
        self.matches_host(host) && self.matches_path(path)
    }

    // --- effective lists ---
    pub fn all_roles(&self) -> Vec<String> {
        let mut out = self.required_roles.clone();
        out.extend(self.roles.clone());
        if let Some(r) = &self.required_role {
            out.push(r.clone());
        }
        if let Some(r) = &self.role {
            out.push(r.clone());
        }
        out
    }

    pub fn all_groups(&self) -> Vec<String> {
        let mut out = self.required_groups.clone();
        out.extend(self.groups.clone());
        if let Some(g) = &self.required_group {
            out.push(g.clone());
        }
        if let Some(g) = &self.group {
            out.push(g.clone());
        }
        out
    }

    pub fn all_emails(&self) -> Vec<String> {
        let mut out = self.allowed_emails.clone();
        out.extend(self.emails.clone());
        if let Some(e) = &self.allowed_email {
            out.push(e.clone());
        }
        if let Some(e) = &self.email {
            out.push(e.clone());
        }
        out
    }

    pub fn all_users(&self) -> Vec<String> {
        let mut out = self.allowed_users.clone();
        out.extend(self.users.clone());
        out
    }

    pub fn is_anonymous_allowed(&self) -> bool {
        self.allow_anonymous || self.anonymous || self.allow_unauthenticated || self.public
    }

    // --- claim extraction helpers ---
    pub fn claim_strings(claims: &JwtClaims, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        // direct extra
        if let Some(v) = claims.extra.get(key) {
            collect_strings(v, &mut out);
        }
        // roles field
        if key == "roles" {
            if let Some(v) = &claims.roles {
                collect_strings(v, &mut out);
            }
        }
        // scope
        if key == "scope" || key == "scopes" {
            if let Some(s) = &claims.scope {
                out.extend(s.split_whitespace().map(|x| x.to_string()));
            }
        }
        out
    }

    pub fn evaluate(&self, claims: Option<&JwtClaims>) -> PolicyDecision {
        // anonymous
        if claims.is_none() {
            if self.is_anonymous_allowed() {
                // still enforce email/role? anonymous has none
                if self.all_roles().is_empty()
                    && self.all_groups().is_empty()
                    && self.all_emails().is_empty()
                    && self.all_users().is_empty()
                    && self.claim_rules.is_empty()
                    && self.required_claims.is_empty()
                {
                    return PolicyDecision::allow();
                }
                return PolicyDecision::deny("authentication required");
            }
            return PolicyDecision::deny("authentication required");
        }
        let c = claims.unwrap();

        // roles check
        let roles = Self::claim_strings(c, "roles");
        // also roles field already included via claim_strings
        let scp = Self::claim_strings(c, "scope");
        let groups = {
            let mut g = Self::claim_strings(c, "groups");
            g.extend(Self::claim_strings(c, "group"));
            g
        };
        let email = {
            let mut e = Self::claim_strings(c, "email");
            e.extend(Self::claim_strings(c, "emails"));
            e.extend(Self::claim_strings(c, "preferred_username"));
            e
        };
        let sub = c.sub.clone().unwrap_or_default();
        let username = Self::claim_strings(c, "username");

        // required roles
        let req_roles = self.all_roles();
        if !req_roles.is_empty() {
            let ok = req_roles.iter().any(|r| roles.iter().any(|x| x == r))
                || req_roles.iter().any(|r| scp.iter().any(|x| x == r));
            if !ok {
                return PolicyDecision::deny(format!("missing role {:?}", req_roles));
            }
        }

        // required groups
        let req_groups = self.all_groups();
        if !req_groups.is_empty() {
            let ok = req_groups.iter().any(|g| groups.iter().any(|x| x == g));
            if !ok {
                return PolicyDecision::deny(format!("missing group {:?}", req_groups));
            }
        }

        // allowed emails
        let allowed_emails = self.all_emails();
        if !allowed_emails.is_empty() {
            let ok = allowed_emails.iter().any(|e| {
                email.iter().any(|x| x.eq_ignore_ascii_case(e))
                    || sub.eq_ignore_ascii_case(e)
                    || username.iter().any(|x| x.eq_ignore_ascii_case(e))
            });
            if !ok {
                return PolicyDecision::deny("email not allowed");
            }
        }

        // allowed users
        let allowed_users = self.all_users();
        if !allowed_users.is_empty() {
            let ok = allowed_users
                .iter()
                .any(|u| sub == *u || username.iter().any(|x| x == u));
            if !ok {
                return PolicyDecision::deny("user not allowed");
            }
        }

        // generic claim rules
        for (k, allowed) in &self.claim_rules {
            let vals = Self::claim_strings(c, k);
            if !allowed.is_empty() && !allowed.iter().any(|a| vals.iter().any(|v| v == a)) {
                return PolicyDecision::deny(format!("claim {} not allowed", k));
            }
        }
        for (k, v) in &self.required_claims {
            let vals = Self::claim_strings(c, k);
            if !vals.iter().any(|x| x == v) {
                return PolicyDecision::deny(format!("missing claim {}={}", k, v));
            }
        }

        PolicyDecision::allow()
    }
}

// ---------------------------------------------------------------------------
// OIDC config / discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[allow(unreachable_patterns)]
pub struct OidcConfig {
    #[serde(default, alias = "issuer_url", alias = "issuer")]
    pub issuer: Option<String>,
    #[serde(default, alias = "client_id", alias = "clientId")]
    pub client_id: Option<String>,
    #[serde(default, alias = "client_secret", alias = "clientSecret")]
    pub client_secret: Option<String>,
    #[serde(
        default,
        alias = "redirect_uri",
        alias = "redirectUri",
        alias = "callback_url"
    )]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, alias = "discovery_url", alias = "discovery")]
    pub discovery_url: Option<String>,
    #[serde(default, alias = "session_cookie_name")]
    pub cookie_name: Option<String>,
    #[serde(
        default,
        alias = "session_secret",
        alias = "signing_secret",
        alias = "secret"
    )]
    pub session_secret: Option<String>,
    #[serde(default, alias = "session_max_age", alias = "max_age")]
    pub session_max_age: Option<u64>,
    #[serde(default)]
    pub audience: Option<String>,
}

impl OidcConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn scopes_list(&self) -> Vec<String> {
        if !self.scopes.is_empty() {
            self.scopes.clone()
        } else if let Some(s) = &self.scope {
            s.split_whitespace().map(|x| x.to_string()).collect()
        } else {
            vec!["openid".into(), "profile".into(), "email".into()]
        }
    }
    pub fn discovery_endpoint(&self) -> Option<String> {
        if let Some(u) = &self.discovery_url {
            return Some(u.clone());
        }
        self.issuer.as_ref().map(|iss| {
            format!(
                "{}/.well-known/openid-configuration",
                iss.trim_end_matches('/')
            )
        })
    }
}

// Aliases
pub type OidcSettings = OidcConfig;
pub type OidcClientConfig = OidcConfig;
pub type IdpConfig = OidcConfig;
pub type OidcProviderConfig = OidcConfig;
pub type OidcClient = OidcConfig;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[allow(unreachable_patterns)]
pub struct OidcDiscovery {
    #[serde(default, alias = "issuer")]
    pub issuer: String,
    #[serde(default, alias = "authorization_endpoint")]
    pub authorization_endpoint: String,
    #[serde(default, alias = "token_endpoint")]
    pub token_endpoint: String,
    #[serde(default, alias = "userinfo_endpoint")]
    pub userinfo_endpoint: Option<String>,
    #[serde(default, alias = "jwks_uri")]
    pub jwks_uri: Option<String>,
    #[serde(default, alias = "end_session_endpoint")]
    pub end_session_endpoint: Option<String>,
}

impl OidcDiscovery {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_value(v: &serde_json::Value) -> Result<Self, String> {
        serde_json::from_value(v.clone()).map_err(|e| e.to_string())
    }
    pub async fn discover(issuer: &str) -> Result<Self, String> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let resp = reqwest::get(&url).await.map_err(|e| e.to_string())?;
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        Self::from_value(&v)
    }
    pub async fn discover_url(url: &str) -> Result<Self, String> {
        let resp = reqwest::get(url).await.map_err(|e| e.to_string())?;
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        Self::from_value(&v)
    }
}

pub type OidcProvider = OidcDiscovery;
pub type DiscoveryDocument = OidcDiscovery;

#[derive(Debug, Clone, Default)]
#[allow(unreachable_patterns)]
pub struct OidcAuthRequest {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect: Option<String>,
    pub created_at: Option<u64>,
}

// ---------------------------------------------------------------------------
// Session cookies (signed JWT)
// ---------------------------------------------------------------------------

pub fn sign_session_cookie(claims: &JwtClaims, secret: &str) -> String {
    issue_session_token(claims, secret)
}

pub fn issue_session_token(claims: &JwtClaims, secret: &str) -> String {
    let cfg = JwtConfig {
        secret: Some(secret.into()),
        algorithms: vec!["HS256".into()],
        ..Default::default()
    };
    let _jp = JwtPolicy::new(cfg);
    // encode
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap();
    let mut c = claims.clone();
    if c.exp.is_none() {
        c.exp = Some(
            (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs())
                + 3600,
        );
    }
    jsonwebtoken::encode(&header, &c, &key).unwrap_or_default()
}

pub fn verify_session_cookie(token: &str, secret: &str) -> Result<JwtClaims, JwtError> {
    let cfg = JwtConfig {
        secret: Some(secret.into()),
        algorithms: vec!["HS256".into()],
        ..Default::default()
    };
    verify_jwt(token, &cfg)
}

pub fn create_session_cookie(claims: &JwtClaims, secret: &str) -> String {
    sign_session_cookie(claims, secret)
}

pub fn parse_session_cookie(headers: &[(String, String)], name: &str) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                let part = part.trim();
                if let Some(rest) = part.strip_prefix(&format!("{}=", name)) {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_session_cookie(headers: &[(String, String)]) -> Option<String> {
    parse_session_cookie(headers, "tunneld_session")
}

// ---------------------------------------------------------------------------
// Policy engine
// ---------------------------------------------------------------------------

pub struct PolicyEngine {
    pub jwt: Option<JwtPolicy>,
    pub jwt_config: Option<JwtConfig>,
    pub hooks: Vec<Arc<dyn PolicyHook>>,
    pub audit_log: Option<Arc<AuditLog>>,

    // OIDC
    pub oidc: Option<OidcConfig>,
    pub oidc_config: Option<OidcConfig>,
    pub oidc_settings: Option<OidcConfig>,
    pub idp: Option<OidcConfig>,
    pub discovery: Option<OidcDiscovery>,

    // Session
    pub session_secret: Option<String>,
    pub session_signing_secret: Option<String>,
    pub cookie_secret: Option<String>,

    // RBAC rules (multiple aliases, all consulted)
    pub rbac_rules: Vec<RbacRule>,
    pub resource_policies: Vec<RbacRule>,
    pub resource_rules: Vec<RbacRule>,
    pub rbac: Vec<RbacRule>,
    pub policies: Vec<RbacRule>,
    pub rules: Vec<RbacRule>,
    pub host_policies: Vec<RbacRule>,
    pub oidc_rbac_rules: Vec<RbacRule>,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            jwt: None,
            jwt_config: None,
            hooks: Vec::new(),
            audit_log: None,
            oidc: None,
            oidc_config: None,
            oidc_settings: None,
            idp: None,
            discovery: None,
            session_secret: None,
            session_signing_secret: None,
            cookie_secret: None,
            rbac_rules: Vec::new(),
            resource_policies: Vec::new(),
            resource_rules: Vec::new(),
            rbac: Vec::new(),
            policies: Vec::new(),
            rules: Vec::new(),
            host_policies: Vec::new(),
            oidc_rbac_rules: Vec::new(),
        }
    }
    pub fn with_jwt(jwt: JwtPolicy) -> Self {
        Self {
            jwt: Some(jwt),
            jwt_config: None,
            hooks: Vec::new(),
            audit_log: None,
            oidc: None,
            oidc_config: None,
            oidc_settings: None,
            idp: None,
            discovery: None,
            session_secret: None,
            session_signing_secret: None,
            cookie_secret: None,
            rbac_rules: Vec::new(),
            resource_policies: Vec::new(),
            resource_rules: Vec::new(),
            rbac: Vec::new(),
            policies: Vec::new(),
            rules: Vec::new(),
            host_policies: Vec::new(),
            oidc_rbac_rules: Vec::new(),
        }
    }
    pub fn with_jwt_config(cfg: JwtConfig) -> Self {
        Self {
            jwt: Some(JwtPolicy::new(cfg.clone())),
            jwt_config: Some(cfg),
            hooks: Vec::new(),
            audit_log: None,
            oidc: None,
            oidc_config: None,
            oidc_settings: None,
            idp: None,
            discovery: None,
            session_secret: None,
            session_signing_secret: None,
            cookie_secret: None,
            rbac_rules: Vec::new(),
            resource_policies: Vec::new(),
            resource_rules: Vec::new(),
            rbac: Vec::new(),
            policies: Vec::new(),
            rules: Vec::new(),
            host_policies: Vec::new(),
            oidc_rbac_rules: Vec::new(),
        }
    }
    pub fn with_audit_log(mut self, log: Arc<AuditLog>) -> Self {
        self.audit_log = Some(log);
        self
    }
    pub fn add_hook(&mut self, hook: Arc<dyn PolicyHook>) {
        self.hooks.push(hook);
    }
    pub fn push_hook(&mut self, hook: Arc<dyn PolicyHook>) {
        self.add_hook(hook);
    }
    pub fn set_jwt(&mut self, jwt: JwtPolicy) {
        self.jwt = Some(jwt);
    }
    pub fn set_jwt_config(&mut self, cfg: JwtConfig) {
        self.jwt_config = Some(cfg.clone());
        self.jwt = Some(JwtPolicy::new(cfg));
    }

    // OIDC config setters
    pub fn set_oidc_config(&mut self, cfg: OidcConfig) {
        self.oidc = Some(cfg.clone());
        self.oidc_config = Some(cfg.clone());
        self.oidc_settings = Some(cfg.clone());
        self.idp = Some(cfg);
    }
    pub fn configure_oidc(&mut self, cfg: OidcConfig) {
        self.set_oidc_config(cfg);
    }
    pub fn with_oidc(mut self, cfg: OidcConfig) -> Self {
        self.set_oidc_config(cfg);
        self
    }

    // Session secret setters
    pub fn set_session_secret(&mut self, s: impl Into<String>) {
        let s = s.into();
        self.session_secret = Some(s.clone());
        self.session_signing_secret = Some(s.clone());
        self.cookie_secret = Some(s);
    }

    // RBAC rule management
    pub fn all_rbac_rules(&self) -> Vec<RbacRule> {
        let mut out = Vec::new();
        out.extend(self.rbac_rules.clone());
        out.extend(self.resource_policies.clone());
        out.extend(self.resource_rules.clone());
        out.extend(self.rbac.clone());
        out.extend(self.policies.clone());
        out.extend(self.rules.clone());
        out.extend(self.host_policies.clone());
        out.extend(self.oidc_rbac_rules.clone());
        out
    }

    pub fn add_rbac_rule(&mut self, rule: RbacRule) {
        self.rbac_rules.push(rule.clone());
        self.resource_policies.push(rule.clone());
        self.rules.push(rule);
    }
    pub fn add_resource_policy(&mut self, rule: RbacRule) {
        self.add_rbac_rule(rule);
    }
    pub fn add_resource_rule(&mut self, rule: RbacRule) {
        self.add_rbac_rule(rule);
    }
    pub fn add_policy(&mut self, rule: RbacRule) {
        self.add_rbac_rule(rule);
    }
    pub fn add_rule(&mut self, rule: RbacRule) {
        self.add_rbac_rule(rule);
    }
    pub fn push_rbac_rule(&mut self, rule: RbacRule) {
        self.add_rbac_rule(rule);
    }

    pub fn rbac_rules_for(&self, host: &str, path: &str) -> Vec<RbacRule> {
        self.all_rbac_rules()
            .into_iter()
            .filter(|r| r.matches(host, path))
            .collect()
    }

    pub fn effective_session_secret(&self) -> Option<String> {
        self.session_secret
            .clone()
            .or_else(|| self.session_signing_secret.clone())
            .or_else(|| self.cookie_secret.clone())
            .or_else(|| self.oidc.as_ref().and_then(|c| c.session_secret.clone()))
            .or_else(|| {
                self.oidc_config
                    .as_ref()
                    .and_then(|c| c.session_secret.clone())
            })
    }

    pub fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision {
        let mut ctx = ctx.clone();
        // JWT validation if configured and claims not already present
        if let Some(jwt) = &self.jwt {
            if ctx.claims.is_none() {
                let token = ctx.token.clone().or_else(|| {
                    ctx.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                        .and_then(|(_, v)| v.strip_prefix("Bearer ").map(|s| s.to_string()))
                });
                // session cookie fallback
                let token = token.or_else(|| {
                    let name = self
                        .oidc
                        .as_ref()
                        .and_then(|c| c.cookie_name.clone())
                        .unwrap_or_else(|| "tunneld_session".into());
                    parse_session_cookie(&ctx.headers, &name)
                        .or_else(|| extract_session_cookie(&ctx.headers))
                });
                match token {
                    Some(t) => {
                        // try JWT verify first, then session verify
                        let secret = self.effective_session_secret();
                        let claims = jwt.validate(&t).or_else(|_| {
                            if let Some(s) = &secret {
                                verify_session_cookie(&t, s)
                            } else {
                                Err(JwtError::Invalid("no session secret".into()))
                            }
                        });
                        match claims {
                            Ok(c) => {
                                ctx.claims = Some(c);
                            }
                            Err(e) => {
                                let d = PolicyDecision::deny(format!("jwt: {e}"));
                                self.audit(&d, &ctx);
                                return d;
                            }
                        }
                    }
                    None => {
                        // if anonymous may be allowed by RBAC, defer; but if jwt configured, deny
                        // We'll let RBAC decide; but to preserve old behavior deny missing token
                        // Only deny if there are no anonymous-allowing rules
                        let rules = self.rbac_rules_for(&ctx.host, &ctx.path);
                        let anon_ok = rules.iter().any(|r| r.is_anonymous_allowed());
                        if !anon_ok && rules.is_empty() {
                            // keep old: missing bearer token
                            // but allow if no jwt? jwt configured => deny
                            let d = PolicyDecision::deny("missing bearer token");
                            self.audit(&d, &ctx);
                            return d;
                        }
                    }
                }
            }
        } else {
            // no jwt configured: try session cookie if secret present
            if ctx.claims.is_none() {
                if let Some(secret) = self.effective_session_secret() {
                    let name = self
                        .oidc
                        .as_ref()
                        .and_then(|c| c.cookie_name.clone())
                        .unwrap_or_else(|| "tunneld_session".into());
                    if let Some(tok) = parse_session_cookie(&ctx.headers, &name)
                        .or_else(|| extract_session_cookie(&ctx.headers))
                    {
                        if let Ok(c) = verify_session_cookie(&tok, &secret) {
                            ctx.claims = Some(c);
                        }
                    }
                }
            }
        }

        // RBAC rules
        let rules = self.rbac_rules_for(&ctx.host, &ctx.path);
        if !rules.is_empty() {
            for r in &rules {
                let d = r.evaluate(ctx.claims.as_ref());
                if !d.allow {
                    self.audit(&d, &ctx);
                    return d;
                }
            }
        }

        // Hooks
        for h in &self.hooks {
            let d = h.evaluate(&ctx);
            if !d.allow {
                self.audit(&d, &ctx);
                return d;
            }
        }
        let d = PolicyDecision::allow();
        self.audit(&d, &ctx);
        d
    }

    fn audit(&self, d: &PolicyDecision, ctx: &PolicyContext) {
        if let Some(log) = &self.audit_log {
            let action = if d.allow {
                "policy_allow"
            } else {
                "policy_deny"
            };
            log.record(
                "policy-engine",
                action,
                &ctx.host,
                d.reason.clone().or_else(|| Some(ctx.path.clone())),
            );
        }
    }
}

// Convenience aliases
pub type IdpPolicyEngine = PolicyEngine;
pub type JwtPolicyEngine = PolicyEngine;
pub type ZeroTrustPolicyEngine = PolicyEngine;
pub type OidcPolicyEngine = PolicyEngine;

pub fn policy_engine() -> PolicyEngine {
    PolicyEngine::new()
}

// ---------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------

pub struct ScopeHook {
    pub required_scope: String,
}
impl PolicyHook for ScopeHook {
    fn name(&self) -> &str {
        "scope"
    }
    fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision {
        if let Some(c) = &ctx.claims {
            let scope_str = c.scope.clone().unwrap_or_default();
            if scope_str
                .split_whitespace()
                .any(|s| s == self.required_scope)
            {
                return PolicyDecision::allow();
            }
            if let Some(v) = &c.scp {
                if v.as_array()
                    .map(|a| a.iter().any(|x| x.as_str() == Some(&self.required_scope)))
                    .unwrap_or(false)
                {
                    return PolicyDecision::allow();
                }
                if v.as_str() == Some(self.required_scope.as_str()) {
                    return PolicyDecision::allow();
                }
            }
            return PolicyDecision::deny(format!("missing scope {}", self.required_scope));
        }
        PolicyDecision::deny("no claims")
    }
}

pub struct RoleHook {
    pub required_role: String,
}
impl PolicyHook for RoleHook {
    fn name(&self) -> &str {
        "role"
    }
    fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision {
        if let Some(c) = &ctx.claims {
            if let Some(v) = &c.roles {
                if v.as_array()
                    .map(|a| a.iter().any(|x| x.as_str() == Some(&self.required_role)))
                    .unwrap_or(false)
                {
                    return PolicyDecision::allow();
                }
                if v.as_str() == Some(self.required_role.as_str()) {
                    return PolicyDecision::allow();
                }
            }
            return PolicyDecision::deny(format!("missing role {}", self.required_role));
        }
        PolicyDecision::deny("no claims")
    }
}

pub struct AllowAllHook;
impl PolicyHook for AllowAllHook {
    fn evaluate(&self, _ctx: &PolicyContext) -> PolicyDecision {
        PolicyDecision::allow()
    }
}

pub struct DenyAllHook;
impl PolicyHook for DenyAllHook {
    fn evaluate(&self, _ctx: &PolicyContext) -> PolicyDecision {
        PolicyDecision::deny("deny all")
    }
}

// Helpers
fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(arr) => {
            for x in arr {
                collect_strings(x, out);
            }
        }
        serde_json::Value::Object(m) => {
            for (_, val) in m {
                collect_strings(val, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_engine_hooks() {
        let mut engine = PolicyEngine::new();
        engine.add_hook(Arc::new(DenyAllHook));
        let ctx = PolicyContext::default();
        let d = engine.evaluate(&ctx);
        assert!(!d.allow);
    }

    #[test]
    fn scope_hook() {
        let claims = JwtClaims {
            scope: Some("read write".into()),
            ..Default::default()
        };
        let ctx = PolicyContext {
            claims: Some(claims),
            ..Default::default()
        };
        let hook = ScopeHook {
            required_scope: "read".into(),
        };
        assert!(hook.evaluate(&ctx).allow);
        let hook2 = ScopeHook {
            required_scope: "admin".into(),
        };
        assert!(!hook2.evaluate(&ctx).allow);
    }

    #[test]
    fn rbac_groups_emails() {
        let mut engine = PolicyEngine::new();
        engine.set_session_secret("secret");
        let rule = RbacRule {
            host: Some("app.example.com".into()),
            required_groups: vec!["admins".into()],
            allowed_emails: vec!["user@example.com".into()],
            ..Default::default()
        };
        engine.add_rbac_rule(rule);

        // denied: no claims
        let ctx = PolicyContext {
            host: "app.example.com".into(),
            path: "/".into(),
            ..Default::default()
        };
        assert!(!engine.evaluate(&ctx).allow);

        // allowed
        let mut extra = HashMap::new();
        extra.insert("groups".into(), serde_json::json!(["admins"]));
        extra.insert("email".into(), serde_json::json!("user@example.com"));
        let claims = JwtClaims {
            sub: Some("user@example.com".into()),
            extra,
            ..Default::default()
        };
        let ctx = PolicyContext {
            host: "app.example.com".into(),
            path: "/".into(),
            claims: Some(claims),
            ..Default::default()
        };
        assert!(engine.evaluate(&ctx).allow);
    }

    #[test]
    fn session_cookie_roundtrip() {
        let secret = "cookie-secret";
        let claims = JwtClaims {
            sub: Some("user".into()),
            exp: Some(4102444800),
            ..Default::default()
        };
        let tok = sign_session_cookie(&claims, secret);
        let out = verify_session_cookie(&tok, secret).unwrap();
        assert_eq!(out.sub.as_deref(), Some("user"));
    }

    #[test]
    fn anonymous_rule() {
        let mut engine = PolicyEngine::new();
        let rule = RbacRule {
            host: Some("public.example.com".into()),
            allow_anonymous: true,
            ..Default::default()
        };
        engine.add_rbac_rule(rule);
        let ctx = PolicyContext {
            host: "public.example.com".into(),
            path: "/".into(),
            ..Default::default()
        };
        assert!(engine.evaluate(&ctx).allow);
    }
}

// ---------------------------------------------------------------------------
// Thin-edge read-only policy consumption (control-sync snapshot)
// ---------------------------------------------------------------------------

impl PolicyEngine {
    /// Consume a compiled policy snapshot. The enforcer becomes read-only: rules
    /// are replaced wholesale from the snapshot rather than mutated incrementally.
    /// Returns `true` when the snapshot was applied (or cleared) successfully,
    /// and `false` when deserialization failed and previous rules were retained.
    pub fn consume_snapshot(&mut self, snapshot: &tunneld_proto::CompiledPolicy) -> bool {
        // Apply whenever deserialization succeeds. An empty `rules` payload
        // (including a legitimately empty policy that revokes all rules) clears
        // the existing rule sets instead of being ignored.
        let rules: Vec<RbacRule> = if snapshot.rules.is_empty() {
            Vec::new()
        } else {
            match serde_json::from_slice::<Vec<RbacRule>>(&snapshot.rules) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "failed to deserialize compiled policy snapshot; previous (possibly stale) rules remain active until a valid snapshot arrives"
                    );
                    return false;
                }
            }
        };
        self.rbac_rules = rules.clone();
        self.resource_policies = rules.clone();
        self.rules = rules;
        true
    }

    pub fn consume_edge_snapshot(&mut self, snapshot: &tunneld_proto::EdgeSnapshot) -> bool {
        // `policy` and `compiled_policy` are aliases for the same bundle; apply
        // at most one of them so a stale/empty alias cannot clobber the
        // authoritative one. Prefer `policy` (the canonical field) when it
        // carries rules, falling back to `compiled_policy` for snapshots that
        // only populate the alias. If the primary alias fails to deserialize,
        // attempt the alternate alias before retaining stale rules.
        if !snapshot.policy.rules.is_empty() {
            if self.consume_snapshot(&snapshot.policy) {
                return true;
            }
            if !snapshot.compiled_policy.rules.is_empty()
                && self.consume_snapshot(&snapshot.compiled_policy)
            {
                return true;
            }
            return false;
        } else if !snapshot.compiled_policy.rules.is_empty() {
            return self.consume_snapshot(&snapshot.compiled_policy);
        } else {
            // Both empty: clear any existing rules.
            return self.consume_snapshot(&snapshot.policy);
        }
    }

    pub fn read_only(&self) -> bool {
        true
    }
}
