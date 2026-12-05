//! The pending transactions are copied under the node lock and written without it; what
//! is written loads back, and a failed write is retried.

use vera_blockchain::account::Account;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::transaction::Transaction;

#[test]
fn the_mempool_is_saved_from_a_copy() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_msave_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    node.csmt.insert(addr, Account::new(10u128.pow(21)).to_bytes());
    for nonce in 0..20 {
        node.submit_transaction(Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
    }
    let (storage, txs) = node.take_mempool_to_save().expect("changed since the last save");
    assert!(node.take_mempool_to_save().is_none(), "flag cleared");
    // the node goes on while the copy is written
    node.mempool.truncate(5);
    storage.save_mempool(&txs).unwrap();
    let loaded = storage.load_mempool().unwrap();
    assert_eq!(loaded.len(), 20);
    assert_eq!(loaded.iter().map(|t| t.tx_hash()).collect::<Vec<_>>(), txs.iter().map(|t| t.tx_hash()).collect::<Vec<_>>());
    let _ = std::fs::remove_dir_all(dir);
}
