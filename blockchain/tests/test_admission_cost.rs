//! An admission attempt must not serialize the sender's pending transactions (it runs under
//! the node lock, and a sender can keep up to MAX_PENDING_PER_SENDER of them pending).
//! One test in this binary: it reads a process-wide counter.

use std::sync::atomic::Ordering;
use vera_blockchain::account::Account;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::transaction::{Transaction, SERIALIZATIONS};

#[test]
fn an_admission_attempt_does_not_serialize_the_senders_pending_transactions() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_cost_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    node.csmt.insert(addr, Account::new(10u128.pow(21)).to_bytes());
    let tx = |nonce| Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
    // Future nonces waiting for nonce 0: pending, never executed.
    for nonce in 1..=16 {
        node.submit_transaction(tx(nonce)).unwrap();
    }
    let attempts = 10;
    let before = SERIALIZATIONS.load(Ordering::Relaxed);
    for nonce in 100..100 + attempts {
        assert!(node.submit_transaction(tx(nonce)).is_err(), "beyond the gap");
    }
    let per_attempt = (SERIALIZATIONS.load(Ordering::Relaxed) - before) as f64 / attempts as f64;
    println!("serializations per refused admission with 16 pending: {per_attempt}");
    assert!(per_attempt <= 2.0, "{per_attempt} serializations per attempt");
    let _ = std::fs::remove_dir_all(dir);
}
