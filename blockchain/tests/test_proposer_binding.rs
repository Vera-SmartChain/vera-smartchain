//! A block built for the round it is proposed in names its signer as proposer; a block
//! proposed again keeps the original one. Local nodes, no network.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::{address_to_hex, Account};
use vera_blockchain::consensus::{Vote, VoteType};
use vera_blockchain::genesis::{GenesisConfig, GenesisValidator};
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, PeerManager, TmProposal};
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_block_names_the_validator_who_proposes_it() {
    let (mut cfg, first) = GenesisConfig::default_testnet();
    let second = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let pubkey = second.verifying_key().to_bytes();
    let address = address_to_hex(&vera_blockchain::chain_hash::hash256(&pubkey));
    cfg.validator_allowlist.push(address.clone());
    cfg.initial_validators.push(GenesisValidator { address, stake: "32000000000000000000".into(), public_key: hex::encode(pubkey) });
    cfg.tendermint_activation_height = Some(1);

    // The two validators by their turn at height 1: rounds 0 and `later`.
    let set = cfg.build_validator_set().unwrap();
    let turn = |r| set.get_proposer(1, r).unwrap().public_key;
    let later = (1..32).find(|r| turn(*r) != turn(0)).unwrap();
    let key_of = |pk: [u8; 32]| if pk == first.verifying_key().to_bytes() { first.clone() } else { second.clone() };
    let (early, late) = (key_of(turn(0)), key_of(turn(later)));

    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    // (name, who built the block, valid_round, accepted)
    let cases = [
        ("new block by its signer", &late, None, true),
        ("new block naming the earlier proposer", &early, None, false),
        ("a valid_round that is not earlier", &early, Some(later), false),
        ("earlier block proposed again", &early, Some(0), true),
    ];
    for (name, builder, valid_round, accepted) in cases {
        let base = std::env::temp_dir().join(format!("vera_binding_{}", rand::random::<u64>()));
        let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(builder.clone())).unwrap();
        let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
        for n in [&mut proposer, &mut follower] {
            n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        }
        proposer.submit_transaction(Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
        let mut block = proposer.build_proposal().await.unwrap();
        block.validator_signatures.clear();
        block.commit_round = 0;
        let proposal = TmProposal::new(&cfg.chain_id, later, valid_round, block.clone(), &late);

        let (timer_tx, _timer_rx) = mpsc::channel(64);
        let data = base.join("f").to_string_lossy().to_string();
        let mut driver = TmDriver::new(&cfg.chain_id, None, &data, timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let node = Arc::new(RwLock::new(follower));
        let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
        driver.tick(&node, &pm).await;
        driver.on_message(&node, &pm, P2PPayload::TmProposal(proposal), None).await;
        for key in [&first, &second] {
            let vote = Vote::new(&cfg.chain_id, 1, later, block.hash(), VoteType::PreCommit, key);
            driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
        }
        assert_eq!(node.read().await.height == 1, accepted, "{name}");
        let _ = std::fs::remove_dir_all(base);
    }
}
