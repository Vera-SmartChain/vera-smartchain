//! Answering sync requests: same limits as before, bounded work. No network.

use std::cell::Cell;
use vera_blockchain::block::Block;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, SyncGate, SyncResponse, MAX_SYNC_ANSWERS_AT_ONCE};

fn frame(r: &SyncResponse) -> usize {
    1 + serde_json::to_vec(&P2PPayload::SyncResponse(r.clone())).unwrap().len()
}

#[tokio::test]
async fn answers_hold_as_many_blocks_as_fit() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_sync_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    node.csmt.insert(addr, vera_blockchain::account::Account::new(10u128.pow(18)).to_bytes());
    let mut blocks: Vec<Block> = Vec::new();
    for nonce in 0..6 {
        let tx = vera_blockchain::transaction::Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        node.submit_transaction(tx).unwrap();
        blocks.push(node.propose_and_commit_block().await.unwrap());
    }
    let loads = Cell::new(0);
    let load = |h: u64| { loads.set(loads.get() + 1); node.storage.load_block(h).unwrap() };
    let all = SyncResponse::collect(&load, 1, 100, usize::MAX / 4, usize::MAX / 4);
    assert_eq!(all.blocks.iter().map(|b| b.hash()).collect::<Vec<_>>(), blocks.iter().map(|b| b.hash()).collect::<Vec<_>>());
    // the limit is exact: n blocks fit in their own frame size, not in one byte less
    for n in 2..=6 {
        let size = frame(&SyncResponse { blocks: all.blocks[..n].to_vec() });
        assert_eq!(SyncResponse::collect(&load, 1, 100, size, usize::MAX / 4).blocks.len(), n);
        assert_eq!(SyncResponse::collect(&load, 1, 100, size - 1, usize::MAX / 4).blocks.len(), n - 1);
    }
    let one = frame(&SyncResponse { blocks: all.blocks[..1].to_vec() });
    assert_eq!(SyncResponse::collect(&load, 1, 100, 10, one).blocks.len(), 1, "a large first block is still sent");
    assert_eq!(SyncResponse::collect(&load, 1, 100, 10, one - 1).blocks.len(), 0);
    assert_eq!(SyncResponse::collect(&load, 1, 3, usize::MAX / 4, usize::MAX / 4).blocks.len(), 3);
    // extreme heights from a peer
    assert!(SyncResponse::collect(&load, u64::MAX, 100, usize::MAX / 4, usize::MAX / 4).blocks.is_empty());
    loads.set(0);
    SyncResponse::collect(&load, 1, u32::MAX, usize::MAX / 4, usize::MAX / 4);
    assert_eq!(loads.get(), 7, "stops at the first missing block");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn one_answer_per_peer_and_few_in_total() {
    let gate = SyncGate::default();
    let peer = |p: u16| std::net::SocketAddr::from(([127, 0, 0, 1], p));
    let first = gate.enter(peer(1)).expect("free");
    assert!(gate.enter(peer(1)).is_none(), "same peer again");
    let others: Vec<_> = (2..10).filter_map(|p| gate.enter(peer(p))).collect();
    assert_eq!(others.len() + 1, MAX_SYNC_ANSWERS_AT_ONCE);
    drop(first);
    assert!(gate.enter(peer(1)).is_some(), "free again");
}

/// Writes a chain (genesis.json + data dir) for e2e/sync_two_nodes.py, under VERA_CHAIN_DIR.
#[tokio::test]
#[ignore]
async fn write_a_chain_for_the_two_node_test() {
    let base = std::path::PathBuf::from(std::env::var("VERA_CHAIN_DIR").expect("VERA_CHAIN_DIR"));
    let (mut cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let mut account = cfg.initial_accounts[0].clone();
    account.address = format!("0x{}", hex::encode(addr));
    cfg.initial_accounts.push(account);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("genesis.json"), serde_json::to_string(&cfg).unwrap()).unwrap();
    let mut node = FullNode::load_or_init(base.join("data"), &cfg, Some(key)).unwrap();
    for nonce in 0..12 {
        let tx = vera_blockchain::transaction::Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        node.submit_transaction(tx).unwrap();
        node.propose_and_commit_block().await.unwrap();
    }
}
