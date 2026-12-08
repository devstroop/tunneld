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
}

fn default_ha() -> u8 {
    4
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RelayConfig {
    pub listen: String,
    pub domain: String,
}

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&s)?)
}
