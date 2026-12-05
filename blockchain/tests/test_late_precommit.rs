//! A precommit that reaches a validator after the block was decided must still be credited
//! in the next block's last_commit (otherwise an honest but slower validator accumulates
//! missed blocks). Local nodes, no network.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::{address_to_hex, Account};
use vera_blockchain::consensus::{Vote, VoteType};
use vera_blockchain::genesis::{GenesisConfig, GenesisValidator};
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, PeerManager};
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

struct Net {
    cfg: GenesisConfig,
    keys: Vec<ed25519_dalek::SigningKey>,
    user: ed25519_dalek::SigningKey,
}

/// Three validators with equal stake (quorum = any two), Tendermint from height 1.
fn three_validators() -> Net {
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
    Net { cfg, keys, user }
}

impl Net {
    fn node(&self, dir: &std::path::Path, key: Option<&ed25519_dalek::SigningKey>) -> FullNode {
        let mut n = FullNode::load_or_init(dir, &self.cfg, key.cloned()).unwrap();
        let user_addr = vera_blockchain::chain_hash::hash256(&self.user.verifying_key().to_bytes());
        n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        n
    }
    fn transfer(&self, nonce: u64) -> Transaction {
        Transaction::new(&self.cfg.chain_id, &self.user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])
    }
    /// The validators in their order of turn at height 1, round 0 first.
    fn by_turn(&self) -> (ed25519_dalek::SigningKey, Vec<ed25519_dalek::SigningKey>) {
        let set = self.cfg.build_validator_set().unwrap();
        let p = set.get_proposer(1, 0).unwrap().public_key;
        let proposer = self.keys.iter().find(|k| k.verifying_key().to_bytes() == p).unwrap().clone();
        let others = self.keys.iter().filter(|k| k.verifying_key().to_bytes() != p).cloned().collect();
        (proposer, others)
    }
}

/// Height 1 decided by the proposer with one other validator's votes; returns the shared
/// node, its driver and the decided block hash.
async fn decide_first_block(net: &Net, dir: &std::path::Path, proposer: &ed25519_dalek::SigningKey, fast: &ed25519_dalek::SigningKey)
    -> (Arc<RwLock<FullNode>>, TmDriver, Arc<Mutex<PeerManager>>, [u8; 32])
{
    let cfg = &net.cfg;
    let mut node = net.node(dir, Some(proposer));
    node.submit_transaction(net.transfer(0)).unwrap();
    let (timer_tx, _timer_rx) = mpsc::channel(64);
    let mut driver = TmDriver::new(&cfg.chain_id, Some(proposer.clone()), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let node = Arc::new(RwLock::new(node));
    let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
    driver.tick(&node, &pm).await;
    let hash = driver.proposal_for(1, 0).expect("the proposer built height 1").block.hash();
    for kind in [VoteType::PreVote, VoteType::PreCommit] {
        let vote = Vote::new(&cfg.chain_id, 1, 0, hash, kind, fast);
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
    }
    assert_eq!(node.read().await.height, 1, "height 1 decided with two of three precommits");
    (node, driver, pm, hash)
}

fn signers(commits: &[vera_blockchain::block::ValidatorCommit]) -> Vec<[u8; 32]> {
    commits.iter().map(|c| c.validator_pubkey).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_honest_precommit_is_credited_in_the_next_block() {
    let net = three_validators();
    let (proposer, others) = net.by_turn();
    let (fast, slow) = (&others[0], &others[1]);
    let base = std::env::temp_dir().join(format!("vera_late_{}", rand::random::<u64>()));
    let (node, mut driver, pm, hash) = decide_first_block(&net, &base.join("p"), &proposer, fast).await;
    let decided = signers(&node.read().await.last_committed_signatures);
    assert_eq!(decided.len(), 2, "certificate formed by the first two precommits");

    // The third validator's precommit for the decided block arrives after the decision.
    let late = Vote::new(&net.cfg.chain_id, 1, 0, hash, VoteType::PreCommit, slow);
    driver.on_message(&node, &pm, P2PPayload::TmVote(late), None).await;

    // The next block carries all three, and a follower (same last_commit check as every
    // released version) accepts it, crediting the slower validator.
    node.write().await.submit_transaction(net.transfer(1)).unwrap();
    let mut block2 = node.write().await.build_proposal().await.unwrap();
    let credited = signers(&block2.last_commit);
    println!("last_commit of block 2: {} signers (certificate of block 1 had {})", credited.len(), decided.len());
    assert!(credited.contains(&slow.verifying_key().to_bytes()), "the late precommit is in the next block's last_commit");
    assert_eq!(credited.len(), 3);

    let block1 = node.read().await.storage.load_block(1).unwrap().unwrap();
    let mut follower = net.node(&base.join("f"), None);
    follower.apply_block(block1).await.unwrap();
    let vote = |k: &ed25519_dalek::SigningKey, b: &vera_blockchain::block::Block| {
        let v = Vote::new(&net.cfg.chain_id, 2, 0, b.hash(), VoteType::PreCommit, k);
        vera_blockchain::block::ValidatorCommit::new(v.validator_pubkey, v.signature)
    };
    block2.validator_signatures = vec![vote(&proposer, &block2), vote(fast, &block2)];
    vera_blockchain::block::Block::canonicalize_commits(&mut block2.validator_signatures);
    block2.commit_round = 0;
    follower.apply_block(block2).await.expect("a block whose last_commit has the late precommit is valid");
    let slow_pk = slow.verifying_key().to_bytes();
    let missed = follower.validator_set.validators.iter().find(|v| v.public_key == slow_pk).unwrap().missed_blocks;
    assert_eq!(missed, 0, "the slower validator is not counted as missing");
    let _ = std::fs::remove_dir_all(base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_valid_precommits_for_the_decided_block_are_added() {
    let net = three_validators();
    let (proposer, others) = net.by_turn();
    let (fast, slow) = (&others[0], &others[1]);
    let base = std::env::temp_dir().join(format!("vera_late_bad_{}", rand::random::<u64>()));
    let (node, mut driver, pm, hash) = decide_first_block(&net, &base.join("p"), &proposer, fast).await;
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
    let mut forged = Vote::new(&net.cfg.chain_id, 1, 0, hash, VoteType::PreCommit, slow);
    forged.signature[0] ^= 1;
    let mut other = hash;
    other[0] ^= 1;
    let cases: Vec<(&str, Vote)> = vec![
        ("another block", Vote::new(&net.cfg.chain_id, 1, 0, other, VoteType::PreCommit, slow)),
        ("another round", Vote::new(&net.cfg.chain_id, 1, 1, hash, VoteType::PreCommit, slow)),
        ("a prevote", Vote::new(&net.cfg.chain_id, 1, 0, hash, VoteType::PreVote, slow)),
        ("not a validator", Vote::new(&net.cfg.chain_id, 1, 0, hash, VoteType::PreCommit, &stranger)),
        ("bad signature", forged),
        ("another chain", Vote::new("vera-other-1", 1, 0, hash, VoteType::PreCommit, slow)),
    ];
    for (name, vote) in cases {
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote.clone()), None).await;
        assert!(!node.write().await.add_late_precommit(&vote), "{name}: must not be added");
        assert_eq!(node.read().await.last_committed_signatures.len(), 2, "{name}: must not be added");
    }
    let _ = std::fs::remove_dir_all(base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_precommit_never_asks_for_the_write_lock() {
    let net = three_validators();
    let (proposer, others) = net.by_turn();
    let base = std::env::temp_dir().join(format!("vera_late_lock_{}", rand::random::<u64>()));
    let (node, mut driver, pm, hash) = decide_first_block(&net, &base.join("p"), &proposer, &others[0]).await;
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
    let vote = Vote::new(&net.cfg.chain_id, 1, 0, hash, VoteType::PreCommit, &stranger);
    // While a reader holds the node, a message that must be ignored still returns.
    let reader = node.read().await;
    let done = tokio::time::timeout(std::time::Duration::from_millis(500),
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None)).await;
    drop(reader);
    assert!(done.is_ok(), "a non-validator precommit waited for the node write lock");
    let _ = std::fs::remove_dir_all(base);
}
