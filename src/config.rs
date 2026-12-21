use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use russh::keys::PublicKey;
use serde::Deserialize;

use crate::wol::Mac;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub host_key: PathBuf,
    #[serde(default = "default_broadcast")]
    pub broadcast: SocketAddr,
    #[serde(default)]
    pub devices: BTreeMap<String, Device>,
    #[serde(default)]
    pub keys: BTreeMap<String, KeyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub mac: Mac,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    pub key: PublicKey,
    pub devices: BTreeSet<String>,
}

const fn default_broadcast() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 9)
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let config: Self = toml::from_str(&contents)
            .with_context(|| format!("invalid config {}", path.display()))?;
        config
            .validate()
            .with_context(|| format!("invalid config {}", path.display()))?;
        Ok(config)
    }

    pub fn load_from_env() -> anyhow::Result<Self> {
        let path = std::env::var_os("WAKEGATE_CONFIG")
            .map_or_else(|| PathBuf::from("/config/wakegate.toml"), PathBuf::from);
        Self::load(path)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for (key_name, key) in &self.keys {
            for device in &key.devices {
                if !self.devices.contains_key(device) {
                    bail!("key `{key_name}` references unknown device `{device}`");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;

    use russh::keys::{Algorithm, PrivateKey};

    use super::*;

    fn load(contents: &str) -> anyhow::Result<Config> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wakegate.toml");
        fs::write(&path, contents).unwrap();
        Config::load(path)
    }

    fn public_key() -> String {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap()
    }

    fn config_with_key(key: &str, devices: &str) -> String {
        format!(
            r#"
listen = "172.21.0.1:2223"
host_key = "/data/host_key"

[devices.julian-pc]
mac = "f0:2f:74:30:18:6d"
ip = "192.168.178.30"

[keys.julian]
key = "{key}"
devices = {devices}
"#
        )
    }

    #[test]
    fn loads_valid_config_and_defaults_broadcast() {
        let key = public_key();
        let config = load(&config_with_key(&key, r#"["julian-pc"]"#)).unwrap();
        assert_eq!(
            config.broadcast,
            "255.255.255.255:9".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.devices["julian-pc"].mac.to_string(),
            "f0:2f:74:30:18:6d"
        );
        assert_eq!(config.keys["julian"].key.to_openssh().unwrap(), key);
    }

    #[test]
    fn rejects_key_referencing_missing_device() {
        let key = public_key();
        let error = load(&config_with_key(&key, r#"["missing"]"#)).unwrap_err();
        assert!(format!("{error:#}").contains("unknown device `missing`"));
    }

    #[test]
    fn rejects_unknown_field() {
        let key = public_key();
        let contents = format!(
            "{}\nextra = true\n",
            config_with_key(&key, r#"["julian-pc"]"#)
        );
        assert!(load(&contents).is_err());
    }
}
