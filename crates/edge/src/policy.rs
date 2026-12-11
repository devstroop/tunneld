use crate::admin::AuditLog;
use std::sync::Arc;
use tunneld_core::jwt::{JwtClaims, JwtConfig, JwtPolicy};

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

pub struct PolicyEngine {
    pub jwt: Option<JwtPolicy>,
    pub jwt_config: Option<JwtConfig>,
    pub hooks: Vec<Arc<dyn PolicyHook>>,
    pub audit_log: Option<Arc<AuditLog>>,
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
        }
    }
    pub fn with_jwt(jwt: JwtPolicy) -> Self {
        Self {
            jwt: Some(jwt),
            jwt_config: None,
            hooks: Vec::new(),
            audit_log: None,
        }
    }
    pub fn with_jwt_config(cfg: JwtConfig) -> Self {
        Self {
            jwt: Some(JwtPolicy::new(cfg.clone())),
            jwt_config: Some(cfg),
            hooks: Vec::new(),
            audit_log: None,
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

    pub fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision {
        let mut ctx = ctx.clone();
        // JWT validation if configured and claims are not already present
        // (avoids double validation when an upstream path already verified).
        if let Some(jwt) = &self.jwt {
            if ctx.claims.is_none() {
                let token = ctx.token.clone().or_else(|| {
                    // try extract from headers
                    ctx.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                        .and_then(|(_, v)| v.strip_prefix("Bearer ").map(|s| s.to_string()))
                });
                match token {
                    Some(t) => {
                        let claims = jwt.validate(&t);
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
                        let d = PolicyDecision::deny("missing bearer token");
                        self.audit(&d, &ctx);
                        return d;
                    }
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

pub fn policy_engine() -> PolicyEngine {
    PolicyEngine::new()
}

// Policy hook helper: allow/deny by scope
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
            // check scp array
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

// Allow all hook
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
}
