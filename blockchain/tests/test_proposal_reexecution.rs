//! A proposal that arrives twice (the compact and the full form, or both forms relayed by
//! different peers) is executed once. Local nodes, no network.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::{address_to_hex, Account};
use vera_blockchain::genesis::{GenesisConfig, GenesisValidator};
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, PeerManager};
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

#[tokio::test]
async fn a_proposal_received_twice_is_executed_once() {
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
    let set = cfg.build_validator_set().unwrap();
    let p = set.get_proposer(1, 0).unwrap().public_key;
    let proposer = keys.iter().find(|k| k.verifying_key().to_bytes() == p).unwrap().clone();
    let follower_key = keys.iter().find(|k| k.verifying_key().to_bytes() != p).unwrap().clone();
    let tx = Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);

    let mk = |key: &ed25519_dalek::SigningKey, tag: &str| {
        let dir = std::env::temp_dir().join(format!("vera_reexec_{}_{}", tag, rand::random::<u64>()));
        let mut n = FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap();
        n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        n.submit_transaction(tx.clone()).unwrap();
        let (timer_tx, timer_rx) = mpsc::channel(64);
        std::mem::forget(timer_rx);
        let driver = TmDriver::new(&cfg.chain_id, Some(key.clone()), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
        (Arc::new(RwLock::new(n)), driver, pm, dir)
    };
    let (pnode, mut pdriver, ppm, pdir) = mk(&proposer, "p");
    pdriver.tick(&pnode, &ppm).await;
    let full = pdriver.proposal_for(1, 0).expect("proposal built");

    let (fnode, mut fdriver, fpm, fdir) = mk(&follower_key, "f");
    fdriver.tick(&fnode, &fpm).await;
    let from = Some("127.0.0.2:1".parse().unwrap());
    let mut rebuilt = full.clone();
    rebuilt.block.receipts.clear(); // as rebuilt from the compact form
    fdriver.on_message(&fnode, &fpm, P2PPayload::TmProposal(rebuilt), from).await;
    fdriver.on_message(&fnode, &fpm, P2PPayload::TmProposal(full.clone()), from).await;
    println!("executions for two copies of one proposal: {}", fdriver.proposal_executions);
    assert_eq!(fdriver.proposal_executions, 1);

    // A copy whose body differs from the signed header is still refused (not skipped).
    let mut altered = full.clone();
    altered.block.transactions.clear();
    let before = fdriver.proposal_executions;
    fdriver.on_message(&fnode, &fpm, P2PPayload::TmProposal(altered), from).await;
    assert_eq!(fdriver.proposal_executions, before);
    let _ = std::fs::remove_dir_all(pdir);
    let _ = std::fs::remove_dir_all(fdir);
}

#[tokio::test]
async fn proposal_requests_are_answered_a_bounded_number_of_times() {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(1);
    let dir = std::env::temp_dir().join(format!("vera_answers_{}", rand::random::<u64>()));
    let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap()));
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut d = TmDriver::new(&cfg.chain_id, Some(key), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    d.tick(&node, &pm).await;
    let a: std::net::SocketAddr = "127.0.0.2:1".parse().unwrap();
    let b: std::net::SocketAddr = "127.0.0.3:1".parse().unwrap();
    assert!(d.may_answer(a, 1, 0, true) && d.may_answer(a, 1, 0, true));
    assert!(!d.may_answer(a, 1, 0, true), "a third copy of the same answer");
    assert!(d.may_answer(a, 1, 0, false) && d.may_answer(a, 1, 1, true) && d.may_answer(b, 1, 0, true));
    assert!(!d.may_answer(b, 2, 0, true), "only the height being decided");
    let answered = (0..1000u64).filter(|r| d.may_answer(b, 1, 2 + r, true)).count();
    assert!(answered < 256, "bounded per height: {answered}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn one_peer_cannot_use_up_the_proposal_answers_of_a_height() {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(1);
    let dir = std::env::temp_dir().join(format!("vera_budget_{}", rand::random::<u64>()));
    let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap()));
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut d = TmDriver::new(&cfg.chain_id, Some(key), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    d.tick(&node, &pm).await;
    let noisy: std::net::SocketAddr = "127.0.0.2:1".parse().unwrap();
    let honest: std::net::SocketAddr = "127.0.0.3:1".parse().unwrap();
    for r in 0..1000u64 {
        let _ = d.may_answer(noisy, 1, r, true);
    }
    assert!(d.may_answer(honest, 1, 0, true), "one peer used up every answer of the height");
    let _ = std::fs::remove_dir_all(dir);
}

/// Requests for proposals this node does not hold cost the asking peer nothing.
#[tokio::test]
async fn only_answers_actually_given_count() {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(1);
    let dir = std::env::temp_dir().join(format!("vera_budget2_{}", rand::random::<u64>()));
    let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap()));
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut d = TmDriver::new(&cfg.chain_id, Some(key), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    d.tick(&node, &pm).await;
    let p: std::net::SocketAddr = "127.0.0.2:1".parse().unwrap();
    for _ in 0..50 {
        assert!(d.answer_request(p, 1, 0, "").is_none(), "no proposal held");
    }
    // Reconnecting (another port) does not renew the budget; it is per peer address.
    for port in 1..20u16 {
        for round in [0, 1] {
            for full in [true, false] {
                let _ = d.may_answer(std::net::SocketAddr::new(p.ip(), port), 1, round, full);
            }
        }
    }
    assert!(!d.may_answer(std::net::SocketAddr::new(p.ip(), 999), 1, 2, true), "budget per peer address");
    let _ = std::fs::remove_dir_all(dir);
}

/// A height that goes through many rounds must keep answering: the budget covers the rounds
/// that can still be asked for, not the whole height.
#[tokio::test]
async fn the_answer_budget_renews_as_rounds_advance() {
    use vera_blockchain::consensus::{Vote, VoteType};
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
    let dir = std::env::temp_dir().join(format!("vera_budget3_{}", rand::random::<u64>()));
    let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, Some(keys[0].clone())).unwrap()));
    let (timer_tx, timer_rx) = mpsc::channel(64);
    std::mem::forget(timer_rx);
    let mut d = TmDriver::new(&cfg.chain_id, Some(keys[0].clone()), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])), vec![])));
    d.tick(&node, &pm).await;
    let p: std::net::SocketAddr = "127.0.0.2:1".parse().unwrap();
    for round in 0..3u64 {
        for full in [true, false] {
            while d.may_answer(p, 1, round, full) {}
        }
    }
    assert!(!d.may_answer(p, 1, 0, true), "budget used up in the first rounds");
    // The other two validators are at round 10: the node moves there.
    for k in &keys[1..] {
        let vote = Vote::new(&cfg.chain_id, 1, 10, [0u8; 32], VoteType::PreVote, k);
        d.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
    }
    assert!(d.may_answer(p, 1, 10, true), "a later round is never answered again");
    let _ = std::fs::remove_dir_all(dir);
}
