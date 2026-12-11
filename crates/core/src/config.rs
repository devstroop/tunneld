use arc_swap::ArcSwap;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// L7 ingress middleware configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginRateLimitConfig {
    #[serde(
        default,
        alias = "max",
        alias = "limit",
        alias = "rps",
        alias = "requests_per_second"
    )]
    pub max_requests: u32,
    #[serde(default, alias = "window", alias = "window_secs")]
    pub window_seconds: u64,
    #[serde(default, alias = "burst_size")]
    pub burst: u32,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginHeaderRewriteConfig {
    #[serde(
        default,
        alias = "add_request",
        alias = "request_add_headers",
        alias = "add_request_headers"
    )]
    pub request_add: Vec<(String, String)>,
    #[serde(default, alias = "set_request", alias = "request_set_headers")]
    pub request_set: Vec<(String, String)>,
    #[serde(
        default,
        alias = "remove_request",
        alias = "strip_request",
        alias = "request_remove_headers",
        alias = "request_strip"
    )]
    pub request_remove: Vec<String>,
    #[serde(default, alias = "add_response", alias = "response_add_headers")]
    pub response_add: Vec<(String, String)>,
    #[serde(default, alias = "set_response", alias = "response_set_headers")]
    pub response_set: Vec<(String, String)>,
    #[serde(
        default,
        alias = "remove_response",
        alias = "strip_response",
        alias = "response_remove_headers",
        alias = "response_strip"
    )]
    pub response_remove: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginCorsConfig {
    #[serde(default, alias = "allowed_origins", alias = "origins")]
    pub allow_origins: Vec<String>,
    #[serde(default, alias = "allowed_methods", alias = "methods")]
    pub allow_methods: Vec<String>,
    #[serde(default, alias = "allowed_headers", alias = "headers")]
    pub allow_headers: Vec<String>,
    #[serde(default, alias = "exposed_headers")]
    pub expose_headers: Vec<String>,
    #[serde(default, alias = "credentials")]
    pub allow_credentials: bool,
    #[serde(default, alias = "max_age_seconds", alias = "max_age_secs")]
    pub max_age: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OriginJwtConfig {
    #[serde(default, alias = "secret_key", alias = "signing_secret", alias = "key")]
    pub secret: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, alias = "jwks", alias = "jwks_uri")]
    pub jwks_url: Option<String>,
    #[serde(default, alias = "algorithms", alias = "alg")]
    pub algorithm: Option<String>,
    #[serde(default = "default_true")]
    pub required: bool,
}

impl Default for OriginJwtConfig {
    fn default() -> Self {
        Self {
            secret: None,
            issuer: None,
            audience: None,
            jwks_url: None,
            algorithm: None,
            required: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OriginMiddleware {
    #[default]
    None,
    RateLimit(OriginRateLimitConfig),
    RateLimiting(OriginRateLimitConfig),
    Headers(OriginHeaderRewriteConfig),
    HeaderRewrite(OriginHeaderRewriteConfig),
    Cors(OriginCorsConfig),
    Jwt(OriginJwtConfig),
    JwtVerification(OriginJwtConfig),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct OriginIngressRule {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service_url: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default = "default_ingress_weight")]
    pub weight: u32,
    #[serde(default)]
    pub health_check_path: Option<String>,
    // L7 middleware fields
    #[serde(default)]
    pub rate_limit: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub rate_limiting: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub rate_limiter: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub ratelimit: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub headers: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub header_rewrite: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub headers_rewrite: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub header_manipulation: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub cors: Option<OriginCorsConfig>,
    #[serde(default)]
    pub cors_policy: Option<OriginCorsConfig>,
    #[serde(default)]
    pub cors_config: Option<OriginCorsConfig>,
    #[serde(default)]
    pub jwt: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_verification: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_auth: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_config: Option<OriginJwtConfig>,
    #[serde(default)]
    pub middleware: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middlewares: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middleware_chain: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middleware_pipeline: Vec<OriginMiddleware>,
    #[serde(default)]
    pub chain: Vec<OriginMiddleware>,
    // TLS upstream options
    #[serde(
        default,
        alias = "caPool",
        alias = "ca-pool",
        alias = "ca_pool_path",
        alias = "caPoolPath"
    )]
    pub ca_pool: Option<String>,
    #[serde(
        default,
        alias = "originServerName",
        alias = "origin-server-name",
        alias = "origin_server_name"
    )]
    pub origin_server_name: Option<String>,
    #[serde(
        default,
        alias = "noTLSVerify",
        alias = "no-tls-verify",
        alias = "no_tls_verify",
        alias = "insecure_skip_verify"
    )]
    pub no_tls_verify: bool,
}

fn default_ingress_weight() -> u32 {
    1
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OriginConfig {
    #[serde(default)]
    pub edge_url: String,
    #[serde(default)]
    pub tunnel_id: String,
    #[serde(default)]
    pub account_tag: String,
    #[serde(default)]
    pub tunnel_secret: String,
    #[serde(default = "default_ha")]
    pub ha_connections: u8,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub applied_version: i32,
    #[serde(default)]
    pub remotely_managed: bool,
    #[serde(default)]
    pub local_target: Option<String>,
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_acls: Vec<String>,
    #[serde(default)]
    pub app_target_acls: Vec<String>,
    #[serde(default)]
    pub target_acl: Vec<String>,
    #[serde(default)]
    pub allowed_app_targets: Vec<String>,
    #[serde(default)]
    pub app_allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_allowlist: Vec<String>,
    // Stream/backpressure limits. The shared `max_streams` alias resolves to
    // the per-connection field; `max_streams_per_tunnel` is configured
    // separately via its own keys.
    #[serde(
        default,
        alias = "max_streams",
        alias = "max-streams",
        alias = "max_concurrent_streams",
        alias = "max-concurrent-streams",
        alias = "max_streams_per_connection",
        alias = "max-streams-per-connection",
        alias = "streams_per_connection",
        alias = "streams-per-connection"
    )]
    pub max_streams_per_connection: Option<usize>,
    #[serde(
        default,
        alias = "max_streams_per_tunnel",
        alias = "max-streams-per-tunnel",
        alias = "max_tunnel_streams",
        alias = "max-tunnel-streams",
        alias = "streams_per_tunnel",
        alias = "streams-per-tunnel"
    )]
    pub max_streams_per_tunnel: Option<usize>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub ingress: Vec<OriginIngressRule>,
    /// Runtime L3 activation is currently gated on `TUNNELD_L3_ENABLED=1`
    /// (see origin/client/edge `run` paths); this field is reserved for
    /// config-driven activation.
    #[serde(
        default,
        alias = "icmp_l3",
        alias = "icmp-l3",
        alias = "l3",
        alias = "enable_l3",
        alias = "enable-l3",
        alias = "icmp_l3_enabled"
    )]
    pub l3_enabled: bool,
    #[serde(default, alias = "l3_cidr", alias = "icmp_l3_cidr")]
    pub l3_cidr: Option<String>,
    #[serde(default, alias = "l3_mtu", alias = "icmp_l3_mtu")]
    pub l3_mtu: Option<u16>,
    #[serde(
        default,
        alias = "dev-mode",
        alias = "dev_mode",
        alias = "dev",
        alias = "insecure",
        alias = "allow_unauthenticated",
        alias = "allow-unauthenticated"
    )]
    pub dev_mode: bool,
    // TLS / CA hardening
    #[serde(
        default,
        alias = "cert",
        alias = "tls_cert",
        alias = "certificate",
        alias = "tls_cert_path",
        alias = "tls-certificate"
    )]
    pub cert_path: Option<String>,
    #[serde(
        default,
        alias = "key",
        alias = "tls_key",
        alias = "tls_key_path",
        alias = "private_key"
    )]
    pub key_path: Option<String>,
    #[serde(
        default,
        alias = "certs_dir",
        alias = "cert_dir",
        alias = "tls_certs_dir"
    )]
    pub certs_dir: Option<String>,
    #[serde(
        default,
        alias = "ca",
        alias = "ca_cert",
        alias = "ca_bundle",
        alias = "tls_ca",
        alias = "tls_ca_path",
        alias = "ca_cert_path",
        alias = "root_ca"
    )]
    pub ca_path: Option<String>,
    #[serde(
        default,
        alias = "pin",
        alias = "pinned",
        alias = "pinned_cert",
        alias = "cert_pin",
        alias = "tls_pin",
        alias = "tls_pinned_cert"
    )]
    pub pinned_cert: Option<String>,
    #[serde(
        default,
        alias = "min_tls_version",
        alias = "tls_minimum_version",
        alias = "minimum_tls_version"
    )]
    pub tls_min_version: Option<String>,
}

fn default_ha() -> u8 {
    4
}

impl OriginConfig {
    /// Resolve the effective stream/backpressure limit from the configured
    /// per-connection and per-tunnel values. Per-connection takes precedence
    /// when both are set; defaults to 4096 when neither is configured.
    pub fn stream_limit(&self) -> usize {
        self.max_streams_per_connection
            .or(self.max_streams_per_tunnel)
            .unwrap_or(4096)
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn resolved_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn effective_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn max_streams(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn max_streams_limit(&self) -> usize {
        self.stream_limit()
    }
}

impl Default for OriginConfig {
    fn default() -> Self {
        Self {
            edge_url: String::new(),
            tunnel_id: String::new(),
            account_tag: String::new(),
            tunnel_secret: String::new(),
            ha_connections: default_ha(),
            config_path: None,
            applied_version: 0,
            remotely_managed: false,
            local_target: None,
            allowed_targets: Vec::new(),
            target_acls: Vec::new(),
            app_target_acls: Vec::new(),
            target_acl: Vec::new(),
            allowed_app_targets: Vec::new(),
            app_allowed_targets: Vec::new(),
            target_allowlist: Vec::new(),
            max_streams_per_connection: None,
            max_streams_per_tunnel: None,
            route: None,
            ingress: Vec::new(),
            l3_enabled: false,
            l3_cidr: None,
            l3_mtu: None,
            dev_mode: false,
            cert_path: None,
            key_path: None,
            certs_dir: None,
            ca_path: None,
            pinned_cert: None,
            tls_min_version: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantQuota {
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
    #[serde(default, alias = "max_tunnels", alias = "max-tunnels")]
    pub max_tunnels: Option<usize>,
    #[serde(
        default,
        alias = "requests_per_minute",
        alias = "requests-per-minute",
        alias = "rpm"
    )]
    pub requests_per_minute: Option<u64>,
    #[serde(default, alias = "max_bandwidth", alias = "max-bandwidth")]
    pub max_bandwidth: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantConfig {
    #[serde(
        default,
        alias = "id",
        alias = "tenant",
        alias = "account",
        alias = "account_tag"
    )]
    pub tenant_id: String,
    #[serde(default, alias = "name")]
    pub name: Option<String>,
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub quota: Option<TenantQuota>,
    #[serde(default)]
    pub quotas: Option<TenantQuota>,
}

/// TLS routing mode for the edge eyeball/data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsRoutingMode {
    #[default]
    #[serde(
        alias = "terminate",
        alias = "termination",
        alias = "l7",
        alias = "http"
    )]
    Terminate,
    #[serde(
        alias = "passthrough",
        alias = "pass_through",
        alias = "sni_passthrough",
        alias = "sni-passthrough",
        alias = "tcp",
        alias = "raw",
        alias = "l4"
    )]
    Passthrough,
}

impl TlsRoutingMode {
    pub fn is_passthrough(&self) -> bool {
        matches!(self, TlsRoutingMode::Passthrough)
    }
    pub fn is_terminate(&self) -> bool {
        matches!(self, TlsRoutingMode::Terminate)
    }
}

// Back-compat aliases.
pub type TlsMode = TlsRoutingMode;
pub type RoutingMode = TlsRoutingMode;
pub type ProxyMode = TlsRoutingMode;
pub type SniMode = TlsRoutingMode;
pub type EdgeTlsMode = TlsRoutingMode;

/// ACME provisioning configuration (optional).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "email_address", alias = "account_email")]
    pub email: Option<String>,
    #[serde(default, alias = "domains_list", alias = "hostnames")]
    pub domains: Vec<String>,
    #[serde(
        default,
        alias = "challenge_type",
        alias = "challenge_kind",
        alias = "method"
    )]
    pub challenge: String,
    #[serde(default, alias = "directory", alias = "acme_directory", alias = "ca")]
    pub directory_url: Option<String>,
    #[serde(
        default,
        alias = "certs_dir",
        alias = "certificates_dir",
        alias = "storage_dir"
    )]
    pub cert_dir: Option<String>,
    #[serde(default, alias = "certificate_path", alias = "cert")]
    pub cert_path: Option<String>,
    #[serde(default, alias = "key_path", alias = "private_key_path", alias = "key")]
    pub key_path: Option<String>,
    #[serde(default, alias = "renew_days", alias = "renewal_days")]
    pub renew_before_days: Option<u64>,
    #[serde(default, alias = "account_key")]
    pub account_key_path: Option<String>,
    #[serde(default, alias = "accept_terms", alias = "agree_tos")]
    pub accept_tos: bool,
    #[serde(default, alias = "tos_accepted")]
    pub tos_accepted: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EdgeConfig {
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub service_token: Option<String>,
    #[serde(default)]
    pub service_token_hash: Option<String>,
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
    // Stream/backpressure limits. The shared `max_streams` alias resolves to
    // the per-connection field; `max_streams_per_tunnel` is configured
    // separately via its own keys.
    #[serde(
        default,
        alias = "max_streams",
        alias = "max-streams",
        alias = "max_concurrent_streams",
        alias = "max-concurrent-streams",
        alias = "max_streams_per_connection",
        alias = "max-streams-per-connection",
        alias = "streams_per_connection",
        alias = "streams-per-connection"
    )]
    pub max_streams_per_connection: Option<usize>,
    #[serde(
        default,
        alias = "max_streams_per_tunnel",
        alias = "max-streams-per-tunnel",
        alias = "max_tunnel_streams",
        alias = "max-tunnel-streams",
        alias = "streams_per_tunnel",
        alias = "streams-per-tunnel"
    )]
    pub max_streams_per_tunnel: Option<usize>,
    // Multi-tenant / per-tenant limits and quotas.
    #[serde(
        default,
        alias = "max_connections_per_tenant",
        alias = "max-connections-per-tenant",
        alias = "per_tenant_max_connections",
        alias = "tenant_max_connections",
        alias = "max_tenant_connections"
    )]
    pub max_connections_per_tenant: Option<usize>,
    #[serde(
        default,
        alias = "default_tenant_max_connections",
        alias = "default-tenant-max-connections",
        alias = "default_tenant_connections"
    )]
    pub default_tenant_max_connections: Option<usize>,
    #[serde(
        default,
        alias = "default_tenant_quota",
        alias = "default-tenant-quota"
    )]
    pub default_tenant_quota: Option<TenantQuota>,
    #[serde(
        default,
        alias = "tenant_quotas",
        alias = "tenant-quotas",
        alias = "quotas"
    )]
    pub tenant_quotas: Option<std::collections::HashMap<String, TenantQuota>>,
    #[serde(
        default,
        alias = "tenants",
        alias = "tenant_configs",
        alias = "tenant-configs"
    )]
    pub tenants: Option<Vec<TenantConfig>>,
    #[serde(default, alias = "tenant_limits", alias = "tenant-limits")]
    pub tenant_limits: Option<std::collections::HashMap<String, usize>>,
    #[serde(default, alias = "access_token", alias = "access-token")]
    pub access_token: Option<String>,
    #[serde(default, alias = "access_token_hash", alias = "access-token-hash")]
    pub access_token_hash: Option<String>,
    // Per-app host:port target ACLs (allowed targets). Empty = allow all.
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_acls: Vec<String>,
    #[serde(default)]
    pub app_target_acls: Vec<String>,
    #[serde(default)]
    pub target_acl: Vec<String>,
    #[serde(default)]
    pub allowed_app_targets: Vec<String>,
    #[serde(default)]
    pub app_allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_allowlist: Vec<String>,
    /// Runtime L3 activation is currently gated on `TUNNELD_L3_ENABLED=1`
    /// (see origin/client/edge `run` paths); this field is reserved for
    /// config-driven activation.
    #[serde(
        default,
        alias = "icmp_l3",
        alias = "icmp-l3",
        alias = "l3",
        alias = "enable_l3",
        alias = "enable-l3",
        alias = "icmp_l3_enabled"
    )]
    pub l3_enabled: bool,
    #[serde(default, alias = "l3_cidr", alias = "icmp_l3_cidr")]
    pub l3_cidr: Option<String>,
    #[serde(default, alias = "l3_mtu", alias = "icmp_l3_mtu")]
    pub l3_mtu: Option<u16>,
    #[serde(
        default,
        alias = "dev-mode",
        alias = "allow_unauthenticated",
        alias = "allow-unauthenticated",
        alias = "insecure",
        alias = "dev"
    )]
    pub dev_mode: bool,
    // TLS / CA hardening
    #[serde(
        default,
        alias = "cert",
        alias = "tls_cert",
        alias = "certificate",
        alias = "tls_cert_path",
        alias = "tls-certificate"
    )]
    pub cert_path: Option<String>,
    #[serde(
        default,
        alias = "key",
        alias = "tls_key",
        alias = "tls_key_path",
        alias = "private_key"
    )]
    pub key_path: Option<String>,
    #[serde(
        default,
        alias = "certs_dir",
        alias = "cert_dir",
        alias = "tls_certs_dir"
    )]
    pub certs_dir: Option<String>,
    #[serde(
        default,
        alias = "ca",
        alias = "ca_cert",
        alias = "ca_bundle",
        alias = "tls_ca",
        alias = "tls_ca_path",
        alias = "ca_cert_path",
        alias = "root_ca"
    )]
    pub ca_path: Option<String>,
    #[serde(
        default,
        alias = "pin",
        alias = "pinned",
        alias = "pinned_cert",
        alias = "cert_pin",
        alias = "tls_pin",
        alias = "tls_pinned_cert"
    )]
    pub pinned_cert: Option<String>,
    #[serde(
        default,
        alias = "min_tls_version",
        alias = "tls_minimum_version",
        alias = "minimum_tls_version"
    )]
    pub tls_min_version: Option<String>,
    // ACME optional provisioning.
    #[serde(default, alias = "acme_config", alias = "acme_settings")]
    pub acme: Option<AcmeConfig>,
    #[serde(default, alias = "enable_acme", alias = "acme_enabled")]
    pub acme_enabled: bool,
    #[serde(default, alias = "acme_email", alias = "acme_account_email")]
    pub acme_email: Option<String>,
    #[serde(default, alias = "acme_domains", alias = "acme_hostnames")]
    pub acme_domains: Vec<String>,
    #[serde(default, alias = "acme_challenge", alias = "acme_challenge_type")]
    pub acme_challenge: Option<String>,
    #[serde(default, alias = "acme_directory", alias = "acme_directory_url")]
    pub acme_directory_url: Option<String>,
    #[serde(default, alias = "acme_cert_dir", alias = "acme_certs_dir")]
    pub acme_cert_dir: Option<String>,
    // TLS routing / SNI passthrough.
    #[serde(
        default,
        alias = "routing_mode",
        alias = "tls_mode",
        alias = "proxy_mode",
        alias = "sni_mode",
        alias = "tls_routing"
    )]
    pub tls_routing_mode: TlsRoutingMode,
    #[serde(default)]
    pub sni_passthrough: bool,
    #[serde(default)]
    pub tls_passthrough: bool,
    #[serde(default)]
    pub passthrough: bool,
    #[serde(default)]
    pub passthrough_mode: bool,
    #[serde(default)]
    pub sni_passthrough_enabled: bool,
    #[serde(default)]
    pub passthrough_enabled: bool,
    #[serde(default)]
    pub tls_passthrough_enabled: bool,
    #[serde(default)]
    pub sni_passthrough_hosts: Vec<String>,
    #[serde(default, alias = "passthrough_hosts")]
    pub passthrough_hosts: Vec<String>,
    #[serde(default, alias = "tls_passthrough_hosts")]
    pub tls_passthrough_hosts: Vec<String>,

    // Multi-PoP mesh / anycast gossip.
    #[serde(
        default,
        alias = "peers",
        alias = "peer_list",
        alias = "peer-list",
        alias = "peers_list",
        alias = "pop_peers",
        alias = "pop-peers",
        alias = "mesh_peers",
        alias = "mesh-peers",
        alias = "edge_peers",
        alias = "edge-peers",
        alias = "peer_urls",
        alias = "peer-urls"
    )]
    pub peers: Vec<String>,
    #[serde(
        default,
        alias = "anycast_address",
        alias = "anycast-address",
        alias = "anycast_addr",
        alias = "anycast-addr",
        alias = "anycast",
        alias = "anycast_listen",
        alias = "anycast-listen",
        alias = "anycast_bind",
        alias = "anycast-bind"
    )]
    pub anycast_address: Option<String>,
    #[serde(default, alias = "pop_id", alias = "pop-id", alias = "pop")]
    pub pop_id: Option<String>,
    #[serde(default, alias = "region", alias = "pop_region")]
    pub region: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ClientConfig {
    #[serde(default)]
    pub edge_url: String,
    #[serde(default)]
    pub service_token: String,
    #[serde(default)]
    pub local_listen: String,
    #[serde(default)]
    pub target: String,
    // Per-app host:port target ACLs (allowed targets). Empty = allow all.
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_acls: Vec<String>,
    #[serde(default)]
    pub app_target_acls: Vec<String>,
    #[serde(default)]
    pub target_acl: Vec<String>,
    #[serde(default)]
    pub allowed_app_targets: Vec<String>,
    #[serde(default)]
    pub app_allowed_targets: Vec<String>,
    #[serde(default)]
    pub target_allowlist: Vec<String>,
    /// Runtime L3 activation is currently gated on `TUNNELD_L3_ENABLED=1`
    /// (see origin/client/edge `run` paths); this field is reserved for
    /// config-driven activation.
    #[serde(
        default,
        alias = "icmp_l3",
        alias = "icmp-l3",
        alias = "l3",
        alias = "enable_l3",
        alias = "enable-l3",
        alias = "icmp_l3_enabled"
    )]
    pub l3_enabled: bool,
    #[serde(default, alias = "l3_cidr", alias = "icmp_l3_cidr")]
    pub l3_cidr: Option<String>,
    #[serde(default, alias = "l3_mtu", alias = "icmp_l3_mtu")]
    pub l3_mtu: Option<u16>,
    #[serde(
        default,
        alias = "dev-mode",
        alias = "dev_mode",
        alias = "dev",
        alias = "insecure",
        alias = "allow_unauthenticated",
        alias = "allow-unauthenticated"
    )]
    pub dev_mode: bool,
    // TLS / CA hardening
    #[serde(
        default,
        alias = "ca",
        alias = "ca_cert",
        alias = "ca_bundle",
        alias = "tls_ca",
        alias = "tls_ca_path",
        alias = "ca_cert_path",
        alias = "root_ca"
    )]
    pub ca_path: Option<String>,
    #[serde(
        default,
        alias = "pin",
        alias = "pinned",
        alias = "pinned_cert",
        alias = "cert_pin",
        alias = "tls_pin",
        alias = "tls_pinned_cert"
    )]
    pub pinned_cert: Option<String>,
    #[serde(
        default,
        alias = "min_tls_version",
        alias = "tls_minimum_version",
        alias = "minimum_tls_version"
    )]
    pub tls_min_version: Option<String>,
}

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&s)?)
}

/// Atomic, lock-free holder for a hot-reloadable config value.
pub type ConfigSwap<T> = ArcSwap<T>;
pub type SharedConfig<T> = Arc<ArcSwap<T>>;

pub fn shared_config<T>(initial: T) -> SharedConfig<T> {
    Arc::new(ArcSwap::from_pointee(initial))
}

pub fn load_shared_config<T>(path: &Path) -> anyhow::Result<SharedConfig<T>>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static,
{
    let cfg: T = load_toml(path)?;
    Ok(shared_config(cfg))
}

/// Best-effort hot reload: read + parse, then swap only on success.
///
/// Preservation of `applied_version`/`remotely_managed` only occurs when `T` is
/// exactly `OriginConfig`; other types (or wrappers) skip preservation.
pub fn try_reload<T>(store: &SharedConfig<T>, path: &Path) -> anyhow::Result<()>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    let mut cfg: T = load_toml(path)?;
    // Preserve applied remote-config version across file reloads (OriginConfig).
    let old_guard = store.load();
    if let (Some(old), Some(new)) = (
        (&**old_guard as &dyn std::any::Any).downcast_ref::<OriginConfig>(),
        (&mut cfg as &mut dyn std::any::Any).downcast_mut::<OriginConfig>(),
    ) {
        new.applied_version = old.applied_version;
        // Preserve remote-management state across file reloads.
        new.remotely_managed = old.remotely_managed;
    }
    store.store(Arc::new(cfg));
    Ok(())
}

/// Watch a config file and hot-reload into `store`. Runs until `token` is cancelled.
pub async fn watch_config_file<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(tx, NotifyConfig::default())
    {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "failed to create config watcher; SIGHUP/file polling disabled");
            // Fall back to periodic polling.
            loop {
                if token.is_cancelled() {
                    return;
                }
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                if token.is_cancelled() {
                    return;
                }
                let _ = try_reload(&store, &path);
            }
        }
    };
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        // Fallback polling loop: no filesystem events will be delivered.
        loop {
            if token.is_cancelled() {
                return;
            }
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            if token.is_cancelled() {
                return;
            }
            let _ = try_reload(&store, &path);
        }
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        // Drain notify events with a short debounce.
        let mut changed = false;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                if event.paths.iter().any(|p| {
                    p == &path || (p.parent() == path.parent() && p.file_name() == path.file_name())
                }) {
                    changed = true;
                }
            }
        }
        if changed {
            match try_reload(&store, &path) {
                Ok(()) => tracing::info!(path = %path.display(), "config hot-reloaded"),
                Err(e) => tracing::warn!(error = %e, "config reload failed; keeping previous"),
            }
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
    }
}

// --- Compatibility aliases / wrappers for hot-reload ---

pub type ConfigStore<T> = SharedConfig<T>;
pub type ArcSwapConfig<T> = SharedConfig<T>;
pub type HotConfig<T> = SharedConfig<T>;

pub struct ConfigWatcher<T> {
    pub path: std::path::PathBuf,
    pub store: SharedConfig<T>,
    pub token: tokio_util::sync::CancellationToken,
}

impl<T> ConfigWatcher<T>
where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    pub fn new(
        path: std::path::PathBuf,
        store: SharedConfig<T>,
        token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self { path, store, token }
    }
    pub async fn run(self) {
        watch_config_file::<T>(self.path, self.store, self.token).await;
    }
    pub fn reload(&self) -> anyhow::Result<()> {
        try_reload(&self.store, &self.path)
    }
}

impl EdgeConfig {
    /// Resolve the effective stream/backpressure limit from the configured
    /// per-connection and per-tunnel values. Per-connection takes precedence
    /// when both are set; defaults to 4096 when neither is configured.
    pub fn stream_limit(&self) -> usize {
        self.max_streams_per_connection
            .or(self.max_streams_per_tunnel)
            .unwrap_or(4096)
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn resolved_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn effective_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn max_streams(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn max_streams_limit(&self) -> usize {
        self.stream_limit()
    }
}

pub async fn watch_config<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    watch_config_file::<T>(path, store, token).await;
}

pub fn reload_config<T>(store: &SharedConfig<T>, path: &std::path::Path) -> anyhow::Result<()>
where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    try_reload(store, path)
}

/// Variant of [`watch_config_file`] that notifies `notify` after a successful
/// (or attempted) reload, enabling event-driven consumers.
pub async fn watch_config_with_notify<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
    notify: std::sync::Arc<tokio::sync::Notify>,
) where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(tx, NotifyConfig::default())
    {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "failed to create config watcher; falling back to polling");
            loop {
                if token.is_cancelled() {
                    return;
                }
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                if token.is_cancelled() {
                    return;
                }
                let _ = try_reload(&store, &path);
                notify.notify_waiters();
            }
        }
    };
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        loop {
            if token.is_cancelled() {
                return;
            }
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            if token.is_cancelled() {
                return;
            }
            let _ = try_reload(&store, &path);
            notify.notify_waiters();
        }
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        let mut changed = false;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                if event.paths.iter().any(|p| {
                    p == &path || (p.parent() == path.parent() && p.file_name() == path.file_name())
                }) {
                    changed = true;
                }
            }
        }
        if changed {
            match try_reload(&store, &path) {
                Ok(()) => tracing::info!(path = %path.display(), "config hot-reloaded"),
                Err(e) => tracing::warn!(error = %e, "config reload failed; keeping previous"),
            }
            notify.notify_waiters();
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
    }
}

impl ClientConfig {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for v in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ] {
            for t in v {
                if !out.contains(t) {
                    out.push(t.clone());
                }
            }
        }
        out
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl EdgeConfig {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for v in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ] {
            for t in v {
                if !out.contains(t) {
                    out.push(t.clone());
                }
            }
        }
        out
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl OriginConfig {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for v in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ] {
            for t in v {
                if !out.contains(t) {
                    out.push(t.clone());
                }
            }
        }
        out
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}
