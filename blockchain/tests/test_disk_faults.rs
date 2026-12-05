//! Storage and consensus-log behaviour after failed or torn writes (full disk, power loss).

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::PeerManager;
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

fn setup() -> (GenesisConfig, ed25519_dalek::SigningKey, ed25519_dalek::SigningKey) {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    cfg.initial_accounts.push(vera_blockchain::genesis::GenesisAccount {
        address: vera_blockchain::account::address_to_hex(&addr),
        balance: "1000000000000000000000".to_string(),
    });
    (cfg, key, user)
}

fn dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vera_disk_{}_{}", tag, rand::random::<u64>()))
}

async fn commit(node: &mut FullNode, user: &ed25519_dalek::SigningKey, nonce: u64) {
    let tx = Transaction::new(&node.chain_id, user, nonce, Some([3u8; 32]), 1, 21_000, 1_000_000_000, vec![]);
    node.submit_transaction(tx).expect("admission");
    let block = node.build_proposal().await.expect("build");
    node.apply_block(block).await.expect("apply");
}

/// A torn record stays in the middle of the delta log if later blocks are appended after
/// it: a restart must still see those later blocks.
#[tokio::test]
async fn blocks_written_after_a_torn_state_record_survive_a_restart() {
    let (cfg, key, user) = setup();
    let d = dir("delta");
    let mut node = FullNode::load_or_init(&d, &cfg, Some(key.clone())).unwrap();
    commit(&mut node, &user, 0).await;
    drop(node);
    let log = d.join("state").join("state_deltas.log");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"VDL1\x02\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00partial").unwrap();
    }
    let mut node = FullNode::load_or_init(&d, &cfg, Some(key.clone())).unwrap();
    commit(&mut node, &user, 1).await;
    commit(&mut node, &user, 2).await;
    let (height, root) = (node.height, node.csmt.root());
    drop(node);
    let node = FullNode::load_or_init(&d, &cfg, Some(key)).expect("restart");
    assert_eq!(node.height, height);
    assert_eq!(node.csmt.root(), root, "state after the restart");
    let _ = std::fs::remove_dir_all(d);
}

/// A node whose stored state does not match its latest block must not start with it.
#[tokio::test]
async fn a_state_that_does_not_match_the_latest_block_is_refused() {
    let (cfg, key, user) = setup();
    let d = dir("root");
    let mut node = FullNode::load_or_init(&d, &cfg, Some(key.clone())).unwrap();
    for n in 0..4 {
        commit(&mut node, &user, n).await;
    }
    drop(node);
    // The height pointer reads lower than the chain really is (damaged file).
    std::fs::write(d.join("blocks").join("latest_height.txt"), "2").unwrap();
    std::fs::write(d.join("state").join("state_deltas.log"), b"").unwrap();
    let err = FullNode::load_or_init(&d, &cfg, Some(key)).err().expect("must refuse to start");
    assert!(err.contains("state"), "message says what is wrong: {err}");
    let _ = std::fs::remove_dir_all(d);
}

/// A block that could not be saved leaves the node where it was.
#[tokio::test]
async fn a_block_that_cannot_be_saved_does_not_advance_the_node() {
    let (cfg, key, user) = setup();
    let d = dir("save");
    let mut node = FullNode::load_or_init(&d, &cfg, Some(key.clone())).unwrap();
    commit(&mut node, &user, 0).await;
    let tx = Transaction::new(&node.chain_id, &user, 1, Some([3u8; 32]), 1, 21_000, 1_000_000_000, vec![]);
    node.submit_transaction(tx).unwrap();
    let block = node.build_proposal().await.unwrap();
    let (height, root) = (node.height, node.csmt.root());
    // The temporary file of block 2 cannot be created.
    let blocker = d.join("blocks").join("000000000002.tmp");
    std::fs::create_dir(&blocker).unwrap();
    assert!(node.apply_block(block.clone()).await.is_err());
    assert_eq!(node.height, height, "height advanced without the block on disk");
    assert_eq!(node.csmt.root(), root, "state advanced without the block on disk");
    std::fs::remove_dir(&blocker).unwrap();
    node.apply_block(block).await.expect("applies once the disk works");
    assert_eq!(node.height, height + 1);
    let _ = std::fs::remove_dir_all(d);
}

/// A torn line in the consensus log must not make later records (what this validator
/// signed) unreadable after the next restart.
#[tokio::test]
async fn records_written_after_a_torn_consensus_log_line_are_kept() {
    let (mut cfg, key, user) = setup();
    cfg.tendermint_activation_height = Some(1);
    // Two more validators: this node alone cannot decide, so the height's log stays.
    let others: Vec<_> = [21u8, 22].iter().map(|&s| ed25519_dalek::SigningKey::from_bytes(&[s; 32])).collect();
    for k in &others {
        let pk = k.verifying_key().to_bytes();
        let address = vera_blockchain::account::address_to_hex(&vera_blockchain::chain_hash::hash256(&pk));
        cfg.validator_allowlist.push(address.clone());
        cfg.initial_validators.push(vera_blockchain::genesis::GenesisValidator { address, stake: "32000000000000000000".into(), public_key: hex::encode(pk) });
    }
    cfg.validator_count = 3;
    let d = dir("wal");
    let mut n = FullNode::load_or_init(&d, &cfg, Some(key.clone())).unwrap();
    n.submit_transaction(Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 21_000, 1_000_000_000, vec![])).unwrap();
    let node = Arc::new(RwLock::new(n));
    std::fs::create_dir_all(d.join("tm_wal")).unwrap();
    let wal = d.join("tm_wal").join("1.wal");
    std::fs::write(&wal, "{\"Signed\":{\"step\":1,\"ro").unwrap();
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut driver = TmDriver::new(&cfg.chain_id, Some(key), &d.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    driver.tick(&node, &pm).await;
    let vote = vera_blockchain::consensus::Vote::new(&cfg.chain_id, 1, 0, [0u8; 32], vera_blockchain::consensus::VoteType::PreVote, &others[0]);
    driver.on_message(&node, &pm, vera_blockchain::p2p::P2PPayload::TmVote(vote), None).await;
    let text = std::fs::read_to_string(&wal).expect("the log of the height being decided");
    assert!(text.contains("Input"), "the vote was recorded");
    for line in text.lines() {
        assert!(serde_json::from_str::<serde_json::Value>(line).is_ok(), "unreadable line left before later records: {line:.60}");
    }
    let _ = std::fs::remove_dir_all(d);
}
