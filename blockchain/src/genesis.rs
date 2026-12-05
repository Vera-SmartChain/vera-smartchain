use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use crate::account::{Account, Address, address_from_hex, address_to_hex};
use crate::block::{Block, BlockHeader};
use crate::consensus::{Validator, ValidatorSet};
use crate::csmt::CSMT;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisValidator {
    pub address: String,
    pub stake: String, // String to avoid integer overflow in JSON
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub address: String,
    pub balance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: String,
    #[serde(default = "default_evm_chain_id")]
    pub evm_chain_id: u64,
    pub timestamp: u64,
    pub block_time: u64,
    pub validator_count: usize,
    pub initial_validators: Vec<GenesisValidator>,
    pub initial_accounts: Vec<GenesisAccount>,
    #[serde(default = "default_min_validator_stake_str")]
    pub min_validator_stake: String,
    #[serde(default = "default_max_active_validators")]
    pub max_active_validators: usize,
    #[serde(default = "default_unbonding_period_blocks")]
    pub unbonding_period_blocks: u64,
    #[serde(default = "default_max_missed_blocks")]
    pub max_missed_blocks: u64,
    #[serde(default = "default_permissioned_validators")]
    pub permissioned_validators: bool,
    #[serde(default)]
    pub governance_address: Option<String>,
    #[serde(default)]
    pub validator_allowlist: Vec<String>,
    /// First height decided by the Tendermint engine (devnets). Public networks take it
    /// from `builtin_tendermint_activation` instead, so their genesis file never changes.
    #[serde(default)]
    pub tendermint_activation_height: Option<u64>,
    /// First height executed under execution rules v2 (devnets). Public networks take it
    /// from `builtin_exec_v2_activation` instead.
    #[serde(default)]
    pub exec_v2_activation_height: Option<u64>,
    /// First height of the VIP-001 document registry and fee rules. None = use
    /// `builtin_registry_activation` instead.
    #[serde(default)]
    pub registry_activation_height: Option<u64>,
    /// First height of VIP-002 validator rewards. None = use `builtin_rewards_activation`.
    #[serde(default)]
    pub rewards_activation_height: Option<u64>,
    /// First height of VIP-003 governance by validator vote. None = use
    /// `builtin_governance_activation`.
    #[serde(default)]
    pub governance_activation_height: Option<u64>,
    /// Devnet only: shorter VIP-003 voting windows for tests. None = production values.
    #[serde(default)]
    pub governance_timing: Option<crate::governance::GovTiming>,
    /// First height of VIP-004 (open validator entry by stake). None = use
    /// `builtin_open_entry_activation`.
    #[serde(default)]
    pub open_entry_activation_height: Option<u64>,
    /// First height of the execution hardening rules (devnets). Public networks take it
    /// from `builtin_hardening_activation` instead.
    #[serde(default)]
    pub hardening_activation_height: Option<u64>,
    /// Devnet only: shorter VIP-004 unbonding and churn windows for tests. Ignored outside
    /// `is_test_chain`.
    #[serde(default)]
    pub open_entry_timing: Option<crate::open_staking::OpenTiming>,
}

/// Hash of block #0 of the public testnet (computed from `testnet-genesis.json`).
pub const PUBLIC_TESTNET_GENESIS_HASH: [u8; 32] = [
    0xf9, 0xe7, 0x40, 0xcb, 0xcd, 0xda, 0xb6, 0x34, 0xa4, 0xb1, 0xd3, 0xe6, 0xb1, 0x16, 0x92, 0xe7,
    0x6d, 0x4b, 0x30, 0x20, 0x84, 0xa6, 0xd7, 0x22, 0xe5, 0x17, 0xde, 0xa5, 0xe4, 0x0d, 0x4c, 0x24,
];

/// Tendermint activation height of public networks, fixed per release (a coordinated,
/// consensus-breaking upgrade). None = not scheduled yet.
pub fn builtin_tendermint_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        // v0.2.6 (21/Out/2026): announced at #102, every validator upgrades before #152.
        "vera-testnet-1" => Some(152),
        _ => None,
    }
}

/// Activation height of execution rules v2 on public networks (consensus-breaking):
/// stability-pool and burn fee shares credited once per block, receipts without a
/// per-transaction state root, receipt hash v2 covering the logs. None = not scheduled yet.
pub fn builtin_exec_v2_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        // v0.2.9 (25/Oct/2026): chain idle at #734; every validator upgrades before #760.
        "vera-testnet-1" => Some(760),
        _ => None,
    }
}

/// Chains where test-only settings are honored: the governance key's allowlist, and the
/// shorter VIP-003/VIP-004 windows from a devnet genesis file (local devnets run with the
/// testnet id). Fail-closed: any other id, including a misspelled mainnet id, gets the
/// production rules.
pub fn is_test_chain(chain_id: &str) -> bool {
    matches!(chain_id, "vera-testnet-1")
}

/// VIP-003: whether the governance key keeps `allow:`/`disallow:` after activation.
/// Testnet: yes (testnet VERA is free from the faucet, so stake is no barrier and validators
/// are approved). Any other chain: never (mainnet entry is open to stake with VIP-004).
pub fn builtin_key_keeps_allowlist(chain_id: &str) -> bool {
    is_test_chain(chain_id)
}

/// Activation height of the execution hardening rules on public networks.
/// None = not scheduled yet.
pub fn builtin_hardening_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        _ => None,
    }
}

/// Activation height of VIP-004 (open validator entry by stake, equivocation slashing,
/// time-based unbonding) on public networks. Mainnet only: the testnet keeps entry by
/// approval and never gets a height here. None = not scheduled yet.
pub fn builtin_open_entry_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        "vera-testnet-1" => None,
        _ => None,
    }
}

/// Activation height of VIP-003 (governance by validator vote) on public networks.
/// None = not scheduled yet.
pub fn builtin_governance_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        _ => None,
    }
}

/// Activation height of VIP-002 (validator rewards from the reward pool) on public
/// networks. None = not scheduled yet.
pub fn builtin_rewards_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        _ => None,
    }
}

/// Activation height of VIP-001 (document registry, per-document fee, consensus minimum
/// gas price) on public networks. None = not scheduled yet.
pub fn builtin_registry_activation(chain_id: &str) -> Option<u64> {
    match chain_id {
        _ => None,
    }
}

/// Minimum validator stake on mainnet, in VERA.
pub const MAINNET_MIN_VALIDATOR_STAKE_VERA: u128 = 10_000;

fn default_evm_chain_id() -> u64 {
    83721
}

fn default_min_validator_stake_str() -> String {
    "32000000000000000000".to_string() // 32 VERA
}

fn default_max_active_validators() -> usize {
    50
}

fn default_unbonding_period_blocks() -> u64 {
    5
}

fn default_max_missed_blocks() -> u64 {
    10
}

fn default_permissioned_validators() -> bool {
    true
}

impl GenesisConfig {
    /// VIP-001..004 activation heights and settings for this chain (genesis values for
    /// devnets, built-in values for public networks; test-only settings fail closed).
    pub fn fork_heights(&self) -> crate::state_transition::ForkHeights {
        let test = is_test_chain(&self.chain_id);
        crate::state_transition::ForkHeights {
            registry: self.registry_activation_height.or_else(|| builtin_registry_activation(&self.chain_id)),
            rewards: self.rewards_activation_height.or_else(|| builtin_rewards_activation(&self.chain_id)),
            governance: self.governance_activation_height.or_else(|| builtin_governance_activation(&self.chain_id)),
            gov_timing: if test { self.governance_timing.unwrap_or_default() } else { crate::governance::GovTiming::PRODUCTION },
            gov_key_allowlist: builtin_key_keeps_allowlist(&self.chain_id),
            open_entry: self.open_entry_activation_height.or_else(|| builtin_open_entry_activation(&self.chain_id)),
            open_timing: if test { self.open_entry_timing.unwrap_or_default() } else { crate::open_staking::OpenTiming::PRODUCTION },
            chain_id_hash: crate::chain_hash::hash256(self.chain_id.as_bytes()),
            hardening: self.hardening_activation_height.or_else(|| builtin_hardening_activation(&self.chain_id)),
        }
    }

    /// Settings that are not part of block #0 come from this file, so for the public
    /// testnet (recognized by its block #0) the file may not differ from the binary.
    pub fn check_public_settings(&self, genesis_hash: [u8; 32]) -> Result<(), String> {
        if genesis_hash != PUBLIC_TESTNET_GENESIS_HASH {
            return Ok(());
        }
        let id = "vera-testnet-1";
        let heights = [
            ("tendermint_activation_height", self.tendermint_activation_height, builtin_tendermint_activation(id)),
            ("exec_v2_activation_height", self.exec_v2_activation_height, builtin_exec_v2_activation(id)),
            ("registry_activation_height", self.registry_activation_height, builtin_registry_activation(id)),
            ("rewards_activation_height", self.rewards_activation_height, builtin_rewards_activation(id)),
            ("governance_activation_height", self.governance_activation_height, builtin_governance_activation(id)),
            ("open_entry_activation_height", self.open_entry_activation_height, builtin_open_entry_activation(id)),
            ("hardening_activation_height", self.hardening_activation_height, builtin_hardening_activation(id)),
        ];
        let mut wrong: Vec<&str> = heights.iter().filter(|(_, file, builtin)| file.is_some() && file != builtin).map(|(name, ..)| *name).collect();
        for (name, differs) in [
            ("chain_id", self.chain_id != id),
            ("evm_chain_id", self.evm_chain_id != default_evm_chain_id()),
            ("governance_timing", self.governance_timing.is_some()),
            ("open_entry_timing", self.open_entry_timing.is_some()),
        ] {
            if differs {
                wrong.push(name);
            }
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(format!("This is the public testnet genesis, but the file changes: {}. Use the published testnet-genesis.json.", wrong.join(", ")))
        }
    }

    pub fn min_validator_stake_wei(&self) -> u128 {
        self.min_validator_stake
            .parse::<u128>()
            .unwrap_or(32_000_000_000_000_000_000)
    }

    pub fn parsed_governance_address(&self) -> Option<Address> {
        self.governance_address
            .as_ref()
            .and_then(|s| address_from_hex(s).ok())
    }

    pub fn parsed_validator_allowlist(&self) -> Vec<Address> {
        let mut addrs = Vec::new();
        for s in &self.validator_allowlist {
            if let Ok(a) = address_from_hex(s) {
                if !addrs.contains(&a) {
                    addrs.push(a);
                }
            }
        }
        addrs.sort();
        addrs
    }

    pub fn build_validator_set(&self) -> Result<ValidatorSet, String> {
        let mut validators = Vec::new();
        for gv in &self.initial_validators {
            let addr = address_from_hex(&gv.address)?;
            let stake: u128 = gv.stake.parse().map_err(|e| format!("Invalid stake: {}", e))?;
            let pubkey_bytes = hex::decode(&gv.public_key).map_err(|e| format!("Invalid hex: {}", e))?;
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&pubkey_bytes);
            validators.push(Validator {
                address: addr,
                public_key: pubkey,
                stake,
                missed_blocks: 0,
                is_jailed: false,
            });
        }

        let allowlist = self.parsed_validator_allowlist();
        let gov_addr = self.parsed_governance_address();
        let min_stake = self.min_validator_stake_wei();

        Ok(ValidatorSet::with_params(
            validators,
            min_stake,
            self.max_active_validators,
            self.unbonding_period_blocks,
            self.max_missed_blocks,
            self.permissioned_validators,
            gov_addr,
            allowlist,
        ))
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path).map_err(|e| format!("Error reading genesis: {}", e))?;
        serde_json::from_str(&content).map_err(|e| format!("Error parsing genesis JSON: {}", e))
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| format!("Error serializing genesis: {}", e))?;
        fs::write(path, json).map_err(|e| format!("Error saving genesis: {}", e))
    }

    /// Initializes the CSMT and creates Block #0 of the blockchain
    pub fn build_genesis_state(&self) -> Result<(CSMT, Block), String> {
        let mut csmt = CSMT::new();

        // 1. Initialize default accounts
        for ga in &self.initial_accounts {
            let addr = address_from_hex(&ga.address)?;
            let balance: u128 = ga.balance.parse().map_err(|e| format!("Invalid balance: {}", e))?;
            let acc = Account::new(balance);
            csmt.insert(addr, acc.to_bytes());
        }

        // 2. Ensure validators have registered accounts (or add stake)
        let mut total_staked: u128 = 0;
        for gv in &self.initial_validators {
            let addr = address_from_hex(&gv.address)?;
            let stake: u128 = gv.stake.parse().map_err(|e| format!("Invalid stake: {}", e))?;
            total_staked = total_staked.saturating_add(stake);
            if let Some(existing_bytes) = csmt.get(&addr) {
                let mut acc = Account::from_bytes(existing_bytes)?;
                acc.balance = acc.balance.saturating_add(stake);
                csmt.insert(addr, acc.to_bytes());
            } else {
                let acc = Account::new(stake);
                csmt.insert(addr, acc.to_bytes());
            }
        }

        // 3. Initialize STAKING_SYSTEM_ADDRESS with total initial stakes
        let mut staking_sys_acc = match csmt.get(&crate::account::STAKING_SYSTEM_ADDRESS) {
            Some(b) => Account::from_bytes(b)?,
            None => Account::new(0),
        };
        staking_sys_acc.balance = staking_sys_acc.balance.saturating_add(total_staked);
        csmt.insert(crate::account::STAKING_SYSTEM_ADDRESS, staking_sys_acc.to_bytes());

        // 4. Save canonical ValidatorSet under VALIDATOR_SET_CSMT_KEY
        let val_set = self.build_validator_set()?;
        csmt.insert(crate::account::VALIDATOR_SET_CSMT_KEY, val_set.to_bytes());

        let state_root = csmt.root();

        // 5. Create Block #0 header
        let header = BlockHeader {
            height: 0,
            prev_hash: [0u8; 32],
            timestamp: self.timestamp,
            state_root,
            tx_root: [0u8; 32],
            receipts_root: [0u8; 32],
            proposer: [0u8; 32],
            last_commit_hash: [0u8; 32],
        };

        let block = Block::new(header, Vec::new(), Vec::new());
        Ok((csmt, block))
    }

    /// Generates default configuration for quick testnet
    pub fn default_testnet() -> (Self, ed25519_dalek::SigningKey) {
        use rand::rngs::OsRng;
        use ed25519_dalek::SigningKey;

        let mut csprng = OsRng;
        let val_signing_key = SigningKey::generate(&mut csprng);
        let val_pubkey = val_signing_key.verifying_key().to_bytes();
        let val_addr = crate::chain_hash::hash256(&val_pubkey);

        let user_signing_key = SigningKey::generate(&mut csprng);
        let user_pubkey = user_signing_key.verifying_key().to_bytes();
        let user_addr = crate::chain_hash::hash256(&user_pubkey);

        let cfg = GenesisConfig {
            chain_id: "vera-testnet-1".to_string(),
            evm_chain_id: 83721,
            timestamp: 1725580800,
            block_time: 12,
            validator_count: 1,
            initial_validators: vec![GenesisValidator {
                address: address_to_hex(&val_addr),
                stake: "32000000000000000000".to_string(), // 32 VERA
                public_key: hex::encode(val_pubkey),
            }],
            initial_accounts: vec![GenesisAccount {
                address: address_to_hex(&user_addr),
                balance: "1000000000000000000000".to_string(), // 1,000 VERA
            }],
            min_validator_stake: "32000000000000000000".to_string(),
            max_active_validators: 50,
            unbonding_period_blocks: 5,
            max_missed_blocks: 10,
            permissioned_validators: true,
            governance_address: Some(address_to_hex(&user_addr)),
            validator_allowlist: vec![address_to_hex(&val_addr)],
            tendermint_activation_height: None,
            exec_v2_activation_height: None,
            registry_activation_height: None,
            rewards_activation_height: None,
            governance_activation_height: None,
            governance_timing: None,
            open_entry_activation_height: None,
            hardening_activation_height: None,
            open_entry_timing: None,
        };

        (cfg, val_signing_key)
    }

    /// Generates official Mainnet configuration for VERA Chain ($VERA)
    pub fn mainnet(initial_validator_pubkeys: &[[u8; 32]]) -> Result<Self, String> {
        if initial_validator_pubkeys.is_empty() {
            return Err("Mainnet requires at least 1 initial validator".to_string());
        }

        let wei_unit: u128 = 1_000_000_000_000_000_000;
        // Mainnet minimum stake: 10,000 VERA (decided 2026-11-18). The testnet keeps 32.
        let stake_per_val = (MAINNET_MIN_VALIDATOR_STAKE_VERA * wei_unit).to_string();

        let initial_validators: Vec<GenesisValidator> = initial_validator_pubkeys
            .iter()
            .map(|pk| {
                let addr = crate::chain_hash::hash256(pk);
                GenesisValidator {
                    address: address_to_hex(&addr),
                    stake: stake_per_val.clone(),
                    public_key: hex::encode(pk),
                }
            })
            .collect();

        let initial_accounts = vec![
            GenesisAccount {
                address: "0000000000000000000000000000000000000000000000000000000000007a1d".to_string(),
                balance: (35_000_000 * wei_unit).to_string(),
            },
            GenesisAccount {
                address: "000000000000000000000000000000000000000000000000000000000000ec05".to_string(),
                balance: (25_000_000 * wei_unit).to_string(),
            },
            GenesisAccount {
                address: "000000000000000000000000000000000000000000000000000000000000c07e".to_string(),
                balance: (20_000_000 * wei_unit).to_string(),
            },
            GenesisAccount {
                address: "000000000000000000000000000000000000000000000000000000000000119d".to_string(),
                balance: (10_000_000 * wei_unit).to_string(),
            },
            GenesisAccount {
                address: "000000000000000000000000000000000000000000000000000000000000c033".to_string(),
                balance: (10_000_000 * wei_unit).to_string(),
            },
        ];

        Ok(GenesisConfig {
            chain_id: "vera-mainnet".to_string(),
            evm_chain_id: 8372,
            timestamp: 1725580800,
            block_time: 12,
            validator_count: initial_validators.len(),
            initial_validators,
            initial_accounts,
            min_validator_stake: (MAINNET_MIN_VALIDATOR_STAKE_VERA * wei_unit).to_string(),
            max_active_validators: 50,
            unbonding_period_blocks: 50400,
            max_missed_blocks: 100,
            permissioned_validators: false,
            governance_address: Some("000000000000000000000000000000000000000000000000000000000000ec05".to_string()),
            validator_allowlist: vec![],
            tendermint_activation_height: None,
            exec_v2_activation_height: None,
            registry_activation_height: None,
            rewards_activation_height: None,
            governance_activation_height: None,
            governance_timing: None,
            open_entry_activation_height: None,
            hardening_activation_height: None,
            open_entry_timing: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genesis_initialization() {
        let (cfg, _) = GenesisConfig::default_testnet();
        let (csmt, block) = cfg.build_genesis_state().unwrap();

        assert_eq!(block.header.height, 0);
        assert_eq!(block.header.prev_hash, [0u8; 32]);
        assert_eq!(block.header.state_root, csmt.root());
        assert_ne!(csmt.root(), [0u8; 32]);
    }

    #[test]
    fn test_mainnet_genesis_100m_allocation() {
        let val_pub = [0x42u8; 32];
        let cfg = GenesisConfig::mainnet(&[val_pub]).expect("Mainnet genesis must be valid");

        assert_eq!(cfg.chain_id, "vera-mainnet");
        assert_eq!(cfg.validator_count, 1);

        let wei_unit: u128 = 1_000_000_000_000_000_000;
        let total_allocated: u128 = cfg
            .initial_accounts
            .iter()
            .map(|a| a.balance.parse::<u128>().unwrap())
            .sum();

        let expected_100m = 100_000_000 * wei_unit;
        assert_eq!(total_allocated, expected_100m, "A soma deve ser exatamente 100.000.000 VERA");

        let (csmt, block) = cfg.build_genesis_state().unwrap();
        assert_eq!(block.header.height, 0);
        assert_ne!(csmt.root(), [0u8; 32]);
    }
}
