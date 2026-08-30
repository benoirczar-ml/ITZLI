//! ITZLI config — 1 repo, 1 code, 2 configs
//! Differences are in `config/itzli-*.toml` (genesis, network_magic, halving 144 vs 1_555_554),
//! not `if Network::Regtest` in Rust. `cargo test --all` runs both.
//!
//! Pattern from priv: priv-zebrad-regtest.toml vs priv-zebrad-testnet.toml

use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Regtest,
    ConfiguredTestnet,
    Mainnet,
}

impl std::str::FromStr for Network {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "regtest" => Ok(Self::Regtest),
            "configured_testnet" => Ok(Self::ConfiguredTestnet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err(format!("unknown network: {}", s)),
        }
    }
}
impl Network {
    pub fn from_str_legacy(s: &str) -> Self {
        std::str::FromStr::from_str(s).expect("unknown network")
    }
    pub fn halving_interval(&self, cfg: &Config) -> u32 { cfg.network.halving_interval }
    pub fn port(&self) -> u16 {
        match self {
            Self::Regtest => 18232,
            Self::ConfiguredTestnet => 18233,
            Self::Mainnet => 9944,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub network: NetworkConfig,
    pub chain: ChainConfig,
    pub tagging: TaggingConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkConfig {
    pub name: String,
    pub network_magic: String,
    pub genesis_hash: String,
    pub halving_interval: u32,
    pub port: u16,
    pub rpc_port: u16,
    #[serde(default)]
    pub initial_testnet_peers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChainConfig {
    pub max_global_notes: usize,
    pub max_per_tag: usize,
    pub max_batch_tags: usize,
    pub max_note_size: usize,
    pub max_emits_per_sender_per_block: usize,
    pub min_deposit: u64,
    pub byte_fee: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaggingConfig {
    pub domain_kdf: String,
    pub domain_poseidon: String,
    pub domain_nonce: String,
    pub window: usize,
}

impl Config {
    pub fn from_toml_str(s: &str) -> Self {
        toml::from_str(s).expect("invalid toml")
    }
    pub fn from_file(path: &str) -> Self {
        let s = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {}", path, e));
        Self::from_toml_str(&s)
    }
    fn config_path(name: &str) -> String {
        // Works both from workspace root and from crate dir (cargo test)
        for p in [format!("config/{}", name), format!("../../config/{}", name), format!("../config/{}", name)] {
            if std::path::Path::new(&p).exists() { return p; }
        }
        format!("config/{}", name)
    }
    pub fn regtest() -> Self { Self::from_file(&Self::config_path("itzli-regtest.toml")) }
    pub fn testnet() -> Self { Self::from_file(&Self::config_path("itzli-testnet.toml")) }
    pub fn mainnet() -> Self { Self::from_file(&Self::config_path("itzli-mainnet.toml")) }
    pub fn network_enum(&self) -> Network {
        std::str::FromStr::from_str(&self.network.name).expect("unknown network")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_configs_load_and_share_caps() {
        let reg = Config::regtest();
        let test = Config::testnet();
        // Critical: caps must be SAME in both configs, otherwise merge loses 1M cap
        assert_eq!(reg.chain.max_global_notes, test.chain.max_global_notes);
        assert_eq!(reg.chain.max_global_notes, 1_000_000);
        assert_eq!(reg.chain.max_per_tag, 64);
        assert_eq!(reg.chain.max_batch_tags, 16);
        assert_eq!(reg.tagging.window, 16);
        // Differences are only network-level, not chain caps
        assert_eq!(reg.network.halving_interval, 144);
        assert_eq!(test.network.halving_interval, 1_555_554);
        assert_ne!(reg.network.network_magic, test.network.network_magic);
        assert_ne!(reg.network.port, test.network.port);
        assert_eq!(reg.network.port, 18232);
        assert_eq!(test.network.port, 18233);
    }

    #[test]
    fn cargo_test_all_runs_both_without_branches() {
        // cargo test --all with --all calls this once, but it validates both configs
        for cfg in [Config::regtest(), Config::testnet(), Config::mainnet()] {
            assert!(cfg.chain.max_global_notes == 1_000_000);
            assert!(cfg.network.halving_interval > 0);
        }
    }
}
