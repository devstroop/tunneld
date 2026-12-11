use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwtConfig {
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub hmac_secret: Option<String>,
    #[serde(default)]
    pub public_key_pem: Option<String>,
    #[serde(default)]
    pub private_key_pem: Option<String>,
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub leeway: Option<u64>,
    #[serde(default)]
    pub jwks_url: Option<String>,
}

impl JwtConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_issuer(mut self, v: impl Into<String>) -> Self {
        self.issuer = Some(v.into());
        self
    }
    pub fn with_audience(mut self, v: impl Into<String>) -> Self {
        self.audience = Some(v.into());
        self
    }
    pub fn with_secret(mut self, v: impl Into<String>) -> Self {
        self.secret = Some(v.into());
        self
    }
    pub fn with_hmac_secret(mut self, v: impl Into<String>) -> Self {
        self.hmac_secret = Some(v.into());
        self
    }
    pub fn with_public_key_pem(mut self, v: impl Into<String>) -> Self {
        self.public_key_pem = Some(v.into());
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwtClaims {
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default, rename = "scope")]
    pub scope: Option<String>,
    #[serde(default, rename = "scp")]
    pub scp: Option<serde_json::Value>,
    #[serde(default, rename = "roles")]
    pub roles: Option<serde_json::Value>,
    #[serde(default, flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    #[error("invalid token: {0}")]
    Invalid(String),
    #[error("expired token")]
    Expired,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid issuer")]
    InvalidIssuer,
    #[error("invalid audience")]
    InvalidAudience,
}

pub fn parse_algorithms(cfg: &JwtConfig) -> Result<Vec<Algorithm>, JwtError> {
    if cfg.algorithms.is_empty() {
        return Ok(vec![Algorithm::HS256]);
    }
    let mut out = Vec::new();
    for a in &cfg.algorithms {
        match a.as_str() {
            "HS256" => out.push(Algorithm::HS256),
            "HS384" => out.push(Algorithm::HS384),
            "HS512" => out.push(Algorithm::HS512),
            "RS256" => out.push(Algorithm::RS256),
            "RS384" => out.push(Algorithm::RS384),
            "RS512" => out.push(Algorithm::RS512),
            "ES256" => out.push(Algorithm::ES256),
            "ES384" => out.push(Algorithm::ES384),
            "EdDSA" => out.push(Algorithm::EdDSA),
            other => {
                return Err(JwtError::Invalid(format!("unknown algorithm: {other}")));
            }
        }
    }
    if out.is_empty() {
        return Err(JwtError::Invalid("no valid algorithms configured".into()));
    }
    Ok(out)
}

pub fn verify_jwt(token: &str, cfg: &JwtConfig) -> Result<JwtClaims, JwtError> {
    // Determine decoding key
    let algos = parse_algorithms(cfg)?;
    // Validate algorithm/key-type compatibility up front.
    let has_secret = cfg.secret.is_some() || cfg.hmac_secret.is_some();
    let has_pem = cfg.public_key_pem.is_some();
    let has_hs = algos
        .iter()
        .any(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512));
    let has_rsa = algos
        .iter()
        .any(|a| matches!(a, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512));
    let has_ec = algos
        .iter()
        .any(|a| matches!(a, Algorithm::ES256 | Algorithm::ES384));
    let has_ed = algos.iter().any(|a| matches!(a, Algorithm::EdDSA));
    let has_asym = has_rsa || has_ec || has_ed;
    if has_hs && has_asym {
        return Err(JwtError::Invalid(
            "cannot mix HS and RS/ES/EdDSA algorithms".into(),
        ));
    }
    if has_hs && !has_secret {
        return Err(JwtError::Invalid(
            "HS algorithms require a secret/hmac_secret".into(),
        ));
    }
    if has_asym && !has_pem {
        return Err(JwtError::Invalid(
            "RS/ES/EdDSA algorithms require a public_key_pem".into(),
        ));
    }
    // Do not mix asymmetric key families.
    let asym_family_count = [has_rsa, has_ec, has_ed].iter().filter(|b| **b).count();
    if asym_family_count > 1 {
        return Err(JwtError::Invalid(
            "cannot mix RSA, EC, and Ed25519 algorithms".into(),
        ));
    }
    let key: DecodingKey = if has_asym {
        let pem = cfg
            .public_key_pem
            .as_ref()
            .ok_or_else(|| JwtError::Invalid("no verification key configured".into()))?;
        if has_rsa {
            DecodingKey::from_rsa_pem(pem.as_bytes())
                .map_err(|e| JwtError::Invalid(e.to_string()))?
        } else if has_ec {
            DecodingKey::from_ec_pem(pem.as_bytes())
                .map_err(|e| JwtError::Invalid(e.to_string()))?
        } else {
            DecodingKey::from_ed_pem(pem.as_bytes())
                .map_err(|e| JwtError::Invalid(e.to_string()))?
        }
    } else if let Some(secret) = cfg.secret.clone().or_else(|| cfg.hmac_secret.clone()) {
        DecodingKey::from_secret(secret.as_bytes()).map_err(|e| JwtError::Invalid(e.to_string()))?
    } else {
        return Err(JwtError::Invalid("no verification key configured".into()));
    };

    let mut validation = Validation::new(algos[0]);
    validation.algorithms = algos;
    if let Some(iss) = &cfg.issuer {
        validation.set_issuer(&[iss]);
    }
    if let Some(aud) = &cfg.audience {
        validation.set_audience(&[aud]);
    }
    if let Some(l) = cfg.leeway {
        validation.leeway = l;
    }

    let data = decode::<JwtClaims>(token, &key, &validation).map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => JwtError::Expired,
        jsonwebtoken::errors::ErrorKind::InvalidIssuer => JwtError::InvalidIssuer,
        jsonwebtoken::errors::ErrorKind::InvalidAudience => JwtError::InvalidAudience,
        jsonwebtoken::errors::ErrorKind::InvalidSignature => JwtError::InvalidSignature,
        _ => JwtError::Invalid(e.to_string()),
    })?;
    Ok(data.claims)
}

/// Alias
pub fn validate_jwt(token: &str, cfg: &JwtConfig) -> Result<JwtClaims, JwtError> {
    verify_jwt(token, cfg)
}

/// Decode a JWT **without verifying its signature**.
///
/// # Warning
/// This function performs **no signature verification** and MUST NOT be used to
/// make authorization decisions. It is intended for debugging/inspection only.
#[doc(hidden)]
#[allow(dead_code)]
pub(crate) fn decode_jwt_unverified(token: &str) -> Result<JwtClaims, JwtError> {
    // jsonwebtoken doesn't expose unverified easily; use dangerous.
    // The header is intentionally not used for any trust decision.
    let data = jsonwebtoken::dangerous::insecure_decode::<JwtClaims>(token)
        .map_err(|e| JwtError::Invalid(e.to_string()))?;
    Ok(data.claims)
}

/// Verify an OIDC ID token against a JWKS document (JSON string).
///
/// Validates signature, issuer, audience, expiry, and (when provided) nonce.
pub fn verify_oidc_id_token(
    token: &str,
    jwks_json: &str,
    issuer: Option<&str>,
    audience: Option<&str>,
    nonce: Option<&str>,
) -> Result<JwtClaims, JwtError> {
    let header =
        jsonwebtoken::decode_header(token).map_err(|e| JwtError::Invalid(e.to_string()))?;
    let token_alg = header.alg;

    let jwks: jsonwebtoken::jwk::JwkSet =
        serde_json::from_str(jwks_json).map_err(|e| JwtError::Invalid(e.to_string()))?;

    let jwk = if let Some(kid) = &header.kid {
        jwks.find(kid)
            .ok_or_else(|| JwtError::Invalid("no matching jwk for kid".into()))?
    } else {
        jwks.keys
            .first()
            .ok_or_else(|| JwtError::Invalid("empty jwks".into()))?
    };

    let alg = if let Some(jwk_alg) = jwk.common.key_algorithm {
        let jwk_alg = Algorithm::from_str(&jwk_alg.to_string())
            .map_err(|e| JwtError::Invalid(e.to_string()))?;
        if jwk_alg != token_alg {
            return Err(JwtError::Invalid(
                "algorithm mismatch between token and jwk".into(),
            ));
        }
        jwk_alg
    } else {
        token_alg
    };

    let key = DecodingKey::from_jwk(jwk).map_err(|e| JwtError::Invalid(e.to_string()))?;

    let mut validation = Validation::new(alg);
    validation.algorithms = vec![alg];
    if let Some(iss) = issuer {
        if !iss.is_empty() {
            validation.set_issuer(&[iss]);
        }
    }
    if let Some(aud) = audience {
        if !aud.is_empty() {
            validation.set_audience(&[aud]);
        }
    }

    let data = decode::<JwtClaims>(token, &key, &validation).map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => JwtError::Expired,
        jsonwebtoken::errors::ErrorKind::InvalidIssuer => JwtError::InvalidIssuer,
        jsonwebtoken::errors::ErrorKind::InvalidAudience => JwtError::InvalidAudience,
        jsonwebtoken::errors::ErrorKind::InvalidSignature => JwtError::InvalidSignature,
        _ => JwtError::Invalid(e.to_string()),
    })?;

    let claims = data.claims;
    if let Some(expected) = nonce {
        if !expected.is_empty() {
            match &claims.nonce {
                Some(n) if n == expected => {}
                _ => return Err(JwtError::Invalid("invalid nonce".into())),
            }
        }
    }
    Ok(claims)
}

/// Verify an OIDC ID/access token using a configured JwtPolicy (signature + iss/aud).
pub fn verify_oidc_token_with_policy(
    token: &str,
    policy: &JwtPolicy,
    nonce: Option<&str>,
) -> Result<JwtClaims, JwtError> {
    let claims = policy.validate(token)?;
    if let Some(expected) = nonce {
        if !expected.is_empty() {
            match &claims.nonce {
                Some(n) if n == expected => {}
                _ => return Err(JwtError::Invalid("invalid nonce".into())),
            }
        }
    }
    Ok(claims)
}

// Policy engine types
#[derive(Debug, Clone)]
pub struct JwtPolicy {
    pub config: JwtConfig,
}

impl JwtPolicy {
    pub fn new(config: JwtConfig) -> Self {
        Self { config }
    }
    pub fn from_config(config: JwtConfig) -> Self {
        Self { config }
    }
    pub fn with_config(config: JwtConfig) -> Self {
        Self { config }
    }
    pub fn from_issuer_audience_secret(
        issuer: Option<String>,
        audience: Option<String>,
        secret: Option<String>,
    ) -> Self {
        Self {
            config: JwtConfig {
                issuer,
                audience,
                secret,
                ..Default::default()
            },
        }
    }
    pub fn validate(&self, token: &str) -> Result<JwtClaims, JwtError> {
        verify_jwt(token, &self.config)
    }
    pub fn verify(&self, token: &str) -> Result<JwtClaims, JwtError> {
        self.validate(token)
    }
    pub fn evaluate(&self, token: &str) -> bool {
        self.validate(token).is_ok()
    }
}

// Alias
pub type IdpJwtPolicy = JwtPolicy;
pub type JwtValidator = JwtPolicy;
pub type JwtVerifier = JwtPolicy;

pub fn jwt_policy(config: JwtConfig) -> JwtPolicy {
    JwtPolicy::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_hs256_roundtrip() {
        let secret = "secret";
        let cfg = JwtConfig {
            secret: Some(secret.into()),
            issuer: Some("iss".into()),
            audience: Some("aud".into()),
            algorithms: vec!["HS256".into()],
            ..Default::default()
        };
        // encode
        let claims = serde_json::json!({"iss":"iss","aud":"aud","sub":"user","exp": 4102444800u64});
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap();
        let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
        let out = verify_jwt(&token, &cfg).unwrap();
        assert_eq!(out.sub.as_deref(), Some("user"));
    }

    #[test]
    fn jwt_policy_evaluate() {
        let secret = "secret";
        let cfg = JwtConfig {
            secret: Some(secret.into()),
            ..Default::default()
        };
        let jp = JwtPolicy::new(cfg);
        let claims = serde_json::json!({"sub":"u","exp": 4102444800u64});
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        let key = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap();
        let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
        assert!(jp.evaluate(&token));
        assert!(!jp.evaluate("bad"));
    }
}
