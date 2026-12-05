//! A request that is not going to be answered must not cost a copy of the proposal.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::{address_to_hex, Account};
use vera_blockchain::genesis::{GenesisConfig, GenesisValidator};
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::PeerManager;
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

struct Counting;
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(l.size(), Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
}
#[global_allocator]
static A: Counting = Counting;

#[tokio::test]
async fn requests_over_the_budget_do_not_copy_the_proposal() {
    let (mut cfg, first) = GenesisConfig::default_testnet();
    let mut keys = vec![first];
    for seed in [21u8, 22u8] {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let address = address_to_hex(&vera_blockchain::chain_hash::hash256(&pubkey));
        cfg.validator_allowlist.push(address.clone());
        cfg.initial_validators.push(GenesisValidator { address, stake: "32000000000000000000".into(), public_key: hex::encode(pubkey) });
        keys.push(key);
    }
    cfg.validator_count = 3;
    cfg.tendermint_activation_height = Some(1);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let p = cfg.build_validator_set().unwrap().get_proposer(1, 0).unwrap().public_key;
    let key = keys.iter().find(|k| k.verifying_key().to_bytes() == p).unwrap().clone();
    let dir = std::env::temp_dir().join(format!("vera_answer_cost_{}", rand::random::<u64>()));
    let mut n = FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap();
    n.csmt.insert(user_addr, Account::new(10u128.pow(20)).to_bytes());
    let mut hash = [0u8; 32];
    for nonce in 0..50 {
        let tx = Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        hash = tx.tx_hash();
        n.submit_transaction(tx).expect("admission");
    }
    let node = Arc::new(RwLock::new(n));
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut d = TmDriver::new(&cfg.chain_id, Some(key), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    d.tick(&node, &pm).await;
    assert_eq!(d.proposal_for(1, 0).expect("proposal built").block.transactions.len(), 50);

    let peer: std::net::SocketAddr = "127.0.0.2:1".parse().unwrap();
    let missing = vera_blockchain::p2p::encode_hashes(&[hash]);
    for want in ["", missing.as_str()] {
        assert!(d.answer_request(peer, 1, 0, want).is_some() && d.answer_request(peer, 1, 0, want).is_some());
        let before = ALLOCATED.load(Ordering::Relaxed);
        for _ in 0..200 {
            assert!(d.answer_request(peer, 1, 0, want).is_none());
        }
        let used = ALLOCATED.load(Ordering::Relaxed) - before;
        assert!(used < 1_000_000, "200 refused requests allocated {used} bytes");
    }
    let _ = std::fs::remove_dir_all(dir);
}
