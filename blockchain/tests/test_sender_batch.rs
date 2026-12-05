//! A sender may queue a quick batch of consecutive transactions at one node, but one sender
//! cannot take a large share of the mempool. Local nodes, no network.

use vera_blockchain::account::Account;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::{FullNode, MAX_PENDING_NONCE_GAP, MAX_PENDING_PER_SENDER};
use vera_blockchain::transaction::Transaction;

struct T {
    node: FullNode,
    chain: String,
    user: ed25519_dalek::SigningKey,
    dir: std::path::PathBuf,
}

fn open() -> T {
    let (cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_batch_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    node.csmt.insert(addr, Account::new(10u128.pow(21)).to_bytes());
    T { node, chain: cfg.chain_id.clone(), user, dir }
}

impl T {
    fn tx(&self, nonce: u64) -> Transaction {
        Transaction::new(&self.chain, &self.user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])
    }
    fn heavy(&self, nonce: u64, gas: u64) -> Transaction {
        Transaction::new(&self.chain, &self.user, nonce, Some([3u8; 32]), 1, gas, 1_000_000_000, vec![])
    }
}

#[tokio::test]
async fn a_quick_batch_of_consecutive_transactions_is_admitted() {
    let mut t = open();
    let batch = 40u64;
    let mut refused = Vec::new();
    for nonce in 0..batch {
        if let Err(e) = t.node.submit_transaction(t.tx(nonce)) {
            refused.push((nonce, e));
        }
    }
    println!("batch of {}: {} refused {:?}", batch, refused.len(), refused.first());
    assert!(refused.is_empty(), "consecutive nonces refused: {:?}", refused.first());

    // They stay through the cheap and the full prune, and blocks take them in order.
    assert_eq!(t.node.prune_mempool_nonces(), 0);
    assert_eq!(t.node.prune_mempool(), 0);
    let block = t.node.propose_and_commit_block().await.unwrap();
    assert_eq!(block.transactions.len(), batch as usize);
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[tokio::test]
async fn the_gap_counts_from_the_end_of_the_pending_run() {
    let mut t = open();
    for nonce in 0..10 {
        t.node.submit_transaction(t.tx(nonce)).unwrap();
    }
    let last_allowed = 10 + MAX_PENDING_NONCE_GAP;
    assert!(t.node.submit_transaction(t.tx(last_allowed + 1)).is_err(), "beyond the gap after the run");
    t.node.submit_transaction(t.tx(last_allowed)).expect("a future nonce within the gap");
    // what the prunes keep agrees with what was admitted
    assert_eq!(t.node.prune_mempool_nonces(), 0);
    assert_eq!(t.node.prune_mempool(), 0);
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[tokio::test]
async fn one_sender_cannot_fill_the_mempool() {
    let mut t = open();
    for nonce in 0..MAX_PENDING_PER_SENDER as u64 {
        t.node.submit_transaction(t.tx(nonce)).unwrap();
    }
    let e = t.node.submit_transaction(t.tx(MAX_PENDING_PER_SENDER as u64)).unwrap_err();
    println!("{} pending: next refused: {}", MAX_PENDING_PER_SENDER, e);
    assert!(e.contains("pending"), "{e}");
    assert_eq!(t.node.mempool.len(), MAX_PENDING_PER_SENDER);

    // Heavy transactions reach the sender's gas budget much sooner, which bounds the work
    // of simulating its pending chain again.
    let mut t2 = open();
    let mut admitted = 0;
    for nonce in 0..MAX_PENDING_PER_SENDER as u64 {
        if t2.node.submit_transaction(t2.heavy(nonce, 10_000_000)).is_err() {
            break;
        }
        admitted += 1;
    }
    println!("10M-gas transactions admitted for one sender: {}", admitted);
    assert!(admitted >= 2 && admitted < 16, "{admitted}");
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(&t2.dir);
}
