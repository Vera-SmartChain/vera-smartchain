//! A node must refuse a genesis file that does not match the chain it holds, and the public
//! testnet's settings cannot be changed through the file. Local nodes, no network.

use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;

/// Block #0 of the public testnet, as its nodes answer it over RPC.
const PUBLIC_BLOCK_0: &str = "f9e740cbcddab634a4b1d3e6b11692e76d4b302084a6d722e517dea5e40d4c24";

fn public() -> GenesisConfig {
    GenesisConfig::load_from_file(concat!(env!("CARGO_MANIFEST_DIR"), "/testnet-genesis.json")).unwrap()
}

fn start(cfg: &GenesisConfig, dir: &std::path::Path) -> Result<(), String> {
    FullNode::load_or_init(dir, cfg, None).map(|_| ())
}

fn dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vera_pin_{}", rand::random::<u64>()))
}

#[test]
fn the_pinned_hash_is_the_public_testnets() {
    let hash = public().build_genesis_state().unwrap().1.hash();
    assert_eq!(hash, vera_blockchain::genesis::PUBLIC_TESTNET_GENESIS_HASH);
    assert!(hex::encode(hash).ends_with(PUBLIC_BLOCK_0), "{}", hex::encode(hash));
}

#[test]
fn another_genesis_file_is_refused_on_existing_data() {
    let (cfg, _) = GenesisConfig::default_testnet();
    let d = dir();
    start(&cfg, &d).unwrap();
    start(&cfg, &d).expect("the same file starts again");
    let (other, _) = GenesisConfig::default_testnet();
    let refused = start(&other, &d).unwrap_err();
    assert!(refused.contains("genesis"), "{refused}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn the_public_testnet_settings_cannot_be_overridden() {
    let changes: [(&str, fn(&mut GenesisConfig)); 7] = [
        ("hardening height", |c| c.hardening_activation_height = Some(5_000)),
        ("tendermint height", |c| c.tendermint_activation_height = Some(200)),
        ("open entry height", |c| c.open_entry_activation_height = Some(5_000)),
        ("governance timing", |c| c.governance_timing = Some(Default::default())),
        ("open entry timing", |c| c.open_entry_timing = Some(Default::default())),
        ("chain id", |c| c.chain_id = "vera-testnet-2".into()),
        ("evm chain id", |c| c.evm_chain_id = 1),
    ];
    for (what, change) in changes {
        let mut cfg = public();
        change(&mut cfg);
        let d = dir();
        assert!(start(&cfg, &d).is_err(), "{what} accepted");
        let _ = std::fs::remove_dir_all(d);
    }
    // stating what the binary already says is harmless
    let mut same = public();
    same.tendermint_activation_height = Some(152);
    same.exec_v2_activation_height = Some(760);
    let d = dir();
    start(&public(), &d).unwrap();
    start(&same, &d).unwrap();
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn local_networks_keep_their_own_settings() {
    let (mut cfg, _) = GenesisConfig::default_testnet();
    cfg.hardening_activation_height = Some(3);
    cfg.governance_timing = Some(Default::default());
    let d = dir();
    start(&cfg, &d).unwrap();
    let _ = std::fs::remove_dir_all(d);
}
