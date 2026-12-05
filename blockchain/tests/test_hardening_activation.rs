//! The hardening switch at its height: producer and follower agree before and after.

use vera_blockchain::account::Account;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::transaction::Transaction;

#[tokio::test]
async fn blocks_agree_across_the_activation_height() {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    cfg.hardening_activation_height = Some(2);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let base = std::env::temp_dir().join(format!("vera_hard_{}", rand::random::<u64>()));
    let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(key)).unwrap();
    let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
    for n in [&mut proposer, &mut follower] {
        n.csmt.insert(addr, Account::new(10u128.pow(20)).to_bytes());
    }
    for nonce in 0..4u64 {
        let tx = Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        proposer.submit_transaction(tx).unwrap();
        let block = proposer.propose_and_commit_block().await.unwrap();
        assert_eq!(block.transactions.len(), 1);
        follower.apply_block(block).await.expect("follower accepts");
        assert_eq!(follower.csmt.root(), proposer.csmt.root());
        assert_eq!(vera_blockchain::hardening::is_active(&follower.csmt), nonce + 1 >= 2);
    }
    // a node that restarts keeps the rules
    drop(follower);
    let again = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
    assert!(vera_blockchain::hardening::is_active(&again.csmt));
    // and without a height they never start
    cfg.hardening_activation_height = None;
    assert_eq!(cfg.fork_heights().hardening, None);
    let _ = std::fs::remove_dir_all(base);
}
