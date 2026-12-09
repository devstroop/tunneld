use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OriginConfig {
    pub relay_url: String,
    pub tunnel_id: String,
    pub account_tag: String,
    pub tunnel_secret: String,
    #[serde(default = "default_ha")]
    pub ha_connections: u8,
    #[serde(default)]
    pub local_target: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default, alias = "dev-mode", alias = "dev_mode", alias = "dev", alias = "insecure", alias = "allow_unauthenticated", alias = "allow-unauthenticated")]
    pub dev_mode: bool,
}

fn default_ha() -> u8 {
    4
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RelayConfig {
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub service_token: Option<String>,
    #[serde(default)]
    pub service_token_hash: Option<String>,
    #[serde(default, alias = "dev-mode", alias = "allow_unauthenticated", alias = "allow-unauthenticated", alias = "insecure", alias = "dev")]
    pub dev_mode: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ClientConfig {
    #[serde(default)]
    pub relay_url: String,
    #[serde(default)]
    pub service_token: String,
    #[serde(default)]
    pub local_listen: String,
    #[serde(default)]
    pub target: String,
    #[serde(default, alias = "dev-mode", alias = "dev_mode", alias = "dev", alias = "insecure", alias = "allow_unauthenticated", alias = "allow-unauthenticated")]
    pub dev_mode: bool,
}

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&s)?)
}
