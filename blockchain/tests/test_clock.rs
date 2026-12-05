//! A validator's clock being off must neither stall the chain once the clocks agree again nor
//! fill the incident log. Local nodes, no network.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use vera_blockchain::account::Account;
use vera_blockchain::block::{Block, ValidatorCommit};
use vera_blockchain::consensus::{Vote, VoteType};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::transaction::Transaction;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Net {
    cfg: GenesisConfig,
    key: SigningKey,
    user: SigningKey,
    proposer: FullNode,
    follower: FullNode,
    dir: std::path::PathBuf,
}

fn net(name: &str) -> Net {
    let (cfg, key) = GenesisConfig::default_testnet();
    let user = SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_clock_{name}_{}", rand::random::<u64>()));
    let mut proposer = FullNode::load_or_init(dir.join("p"), &cfg, Some(key.clone())).unwrap();
    let mut follower = FullNode::load_or_init(dir.join("f"), &cfg, None).unwrap();
    for n in [&mut proposer, &mut follower] {
        n.csmt.insert(addr, Account::new(10u128.pow(18)).to_bytes());
    }
    Net { cfg, key, user, proposer, follower, dir }
}

impl Net {
    /// The next block as a proposer whose clock reads `timestamp` would certify it.
    async fn block_stamped(&mut self, nonce: u64, timestamp: u64) -> Block {
        let tx = Transaction::new(&self.cfg.chain_id, &self.user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        self.proposer.submit_transaction(tx).unwrap();
        let mut block = self.proposer.build_proposal().await.unwrap();
        block.header.timestamp = timestamp;
        let vote = Vote::new(&self.cfg.chain_id, block.header.height, 0, block.hash(), VoteType::PreCommit, &self.key);
        block.validator_signatures = vec![ValidatorCommit::new(vote.validator_pubkey, vote.signature)];
        block
    }
}

#[tokio::test]
async fn a_proposer_behind_the_last_block_does_not_go_back_in_time() {
    let mut t = net("back");
    let ahead = now() + 10; // within what the others accept
    let first = t.block_stamped(0, ahead).await;
    t.proposer.apply_block(first.clone()).await.unwrap();
    t.follower.apply_block(first).await.unwrap();
    for commit_directly in [false, true] {
        let nonce = if commit_directly { 2 } else { 1 };
        let tx = Transaction::new(&t.cfg.chain_id, &t.user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        t.proposer.submit_transaction(tx).unwrap();
        let block = if commit_directly {
            t.proposer.propose_and_commit_block().await.unwrap()
        } else {
            let b = t.proposer.build_proposal().await.unwrap();
            t.proposer.apply_block(b.clone()).await.expect("the proposer accepts its own block");
            b
        };
        assert!(block.header.timestamp >= ahead, "{} before the previous block's {ahead}", block.header.timestamp);
        t.follower.apply_block(block).await.expect("and so do the others");
    }
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
async fn a_certified_block_from_the_future_waits_and_is_reported_once() {
    let mut t = net("future");
    let block = t.block_stamped(0, now() + 17).await;
    for _ in 0..3 {
        assert!(t.follower.apply_block(block.clone()).await.is_err(), "refused while ahead of our clock");
    }
    assert_eq!(t.follower.security_incidents.len(), 1, "retries are not new incidents");
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    t.follower.apply_block(block).await.expect("accepted once our clock gets there");
    let _ = std::fs::remove_dir_all(t.dir);
}

#[tokio::test]
async fn an_uncertified_block_is_not_judged_by_its_clock() {
    let mut t = net("unsigned");
    let mut block = t.block_stamped(0, now() + 3_600).await;
    block.validator_signatures.clear();
    let refused = t.follower.apply_block(block).await.unwrap_err();
    assert!(!refused.contains("timestamp"), "{refused}");
    assert!(t.follower.security_incidents.iter().all(|i| i.threat_type != "TIME_WARP_CONSENSUS_ATTACK"));
    let _ = std::fs::remove_dir_all(t.dir);
}
