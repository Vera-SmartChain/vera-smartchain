//! A copy of a signed proposal whose unsigned parts were altered must not take the place
//! of the genuine one inside consensus. Local nodes, no network.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::Account;
use vera_blockchain::consensus::{Vote, VoteType};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, PeerManager, TmCompactProposal, TmProposal};
use vera_blockchain::tm_driver::TmDriver;
use vera_blockchain::transaction::Transaction;

/// A signed legacy (EIP-155) transfer, as a wallet sends it.
fn wallet_transfer() -> Transaction {
    use vera_blockchain::account::keccak256;
    let key = k256::ecdsa::SigningKey::from_slice(&[11u8; 32]).unwrap();
    let int = |v: u128| {
        let b = v.to_be_bytes();
        rlp_bytes(&b[b.iter().position(|x| *x != 0).unwrap_or(16)..])
    };
    let body = [int(0), int(1_000_000_000), int(21_000), rlp_bytes(&[3u8; 20]), int(1), rlp_bytes(&[])].concat();
    let unsigned = rlp_list([body.clone(), int(83721), int(0), int(0)].concat());
    let (sig, rec) = key.sign_prehash_recoverable(&keccak256(&unsigned)).unwrap();
    let trim = |b: &[u8]| rlp_bytes(&b[b.iter().position(|x| *x != 0).unwrap_or(b.len())..]);
    let v = 83721u128 * 2 + 35 + rec.to_byte() as u128;
    let raw = rlp_list([body, int(v), trim(&sig.to_bytes()[..32]), trim(&sig.to_bytes()[32..])].concat());
    let r = vera_blockchain::rpc::parse_and_recover_evm_tx(&raw, 83721).unwrap();
    Transaction {
        chain_id: "vera-testnet-1".into(), public_key: [0; 32], sender: r.from, nonce: r.nonce, to: Some(r.to), amount: r.value,
        gas_limit: r.gas_limit, gas_price: r.gas_price, program: r.data, witness: None, signature: [0; 64], raw_evm: Some(raw),
    }
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 { return b.to_vec(); }
    [rlp_head(0x80, b.len()), b.to_vec()].concat()
}

fn rlp_list(items: Vec<u8>) -> Vec<u8> {
    [rlp_head(0xc0, items.len()), items].concat()
}

fn rlp_head(base: u8, len: usize) -> Vec<u8> {
    if len <= 55 { return vec![base + len as u8]; }
    let b = len.to_be_bytes();
    let b = &b[b.iter().position(|x| *x != 0).unwrap()..];
    [vec![base + 55 + b.len() as u8], b.to_vec()].concat()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_altered_copy_does_not_displace_the_genuine_proposal() {
    let (mut cfg, val_key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());

    type Alter = fn(&mut TmProposal);
    // (name, height of the proposal, wallet transaction, alteration)
    let alterations: [(&str, u64, bool, Alter); 5] = [
        ("transactions removed", 1, false, |p| p.block.transactions.clear()),
        ("a transaction changed", 1, false, |p| p.block.transactions[0].public_key[0] ^= 1),
        ("a field outside the tx hash changed", 1, true, |p| p.block.transactions[0].to = Some([4u8; 32])),
        ("commit round added", 1, false, |p| p.block.commit_round = 1),
        ("previous commit round changed", 2, false, |p| p.block.last_commit_round += 1),
    ];
    let mut failed = Vec::new();
    for (name, height, wallet, alter) in alterations {
        cfg.tendermint_activation_height = Some(height);
        let base = std::env::temp_dir().join(format!("vera_propbody_{}", rand::random::<u64>()));
        let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
        let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
        let wallet_tx = wallet_transfer();
        for n in [&mut proposer, &mut follower] {
            for a in [user_addr, wallet_tx.sender] {
                n.csmt.insert(a, Account::new(10u128.pow(18)).to_bytes());
            }
        }
        let native = |nonce| Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        if height == 2 {
            proposer.submit_transaction(native(0)).unwrap();
            let first = proposer.propose_and_commit_block().await.unwrap();
            follower.apply_block(first).await.unwrap();
        }
        let tx = if wallet { wallet_tx } else { native(height - 1) };
        proposer.submit_transaction(tx).unwrap();
        let mut block = proposer.build_proposal().await.unwrap();
        block.validator_signatures.clear();
        block.commit_round = 0;
        let genuine = TmProposal::new(&cfg.chain_id, 0, None, block.clone(), &val_key);
        let mut altered = genuine.clone();
        alter(&mut altered);

        let (timer_tx, _timer_rx) = mpsc::channel(64);
        let data = base.join("f").to_string_lossy().to_string();
        let mut driver = TmDriver::new(&cfg.chain_id, None, &data, timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let node = Arc::new(RwLock::new(follower));
        let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
        driver.tick(&node, &pm).await;
        driver.on_message(&node, &pm, P2PPayload::TmProposal(altered), None).await;
        // twice, as when both the compact and the full form of a proposal arrive
        driver.on_message(&node, &pm, P2PPayload::TmProposal(genuine.clone()), None).await;
        driver.on_message(&node, &pm, P2PPayload::TmProposal(genuine), None).await;
        let vote = Vote::new(&cfg.chain_id, height, 0, block.hash(), VoteType::PreCommit, &val_key);
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
        let reached = node.read().await.height;
        println!("{name}: follower height {reached} (expected {height})");
        if reached != height {
            failed.push(name);
        }
        let _ = std::fs::remove_dir_all(base);
    }
    assert!(failed.is_empty(), "the genuine block was not committed after: {failed:?}");
}

/// A relayer's extra data on someone else's transaction is dropped at admission, so a
/// copy carrying it that arrives first changes nothing.
#[tokio::test]
async fn a_witness_added_by_a_relayer_is_not_kept() {
    let (cfg, val_key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_witness_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(val_key)).unwrap();
    node.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
    let genuine = Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
    let mut padded = genuine.clone();
    padded.witness = Some(vera_blockchain::csmt::MerkleProof {
        key: [0; 32], value_hash: None, siblings: vec![(false, [9; 32]); 1_000], non_existence_leaf: None,
    });
    assert_eq!(padded.tx_hash(), genuine.tx_hash());
    node.submit_transaction(padded).unwrap();
    assert!(node.submit_transaction(genuine.clone()).is_err(), "same transaction: already pending");
    assert_eq!(node.mempool[0].to_bytes(), genuine.to_bytes());
    let _ = std::fs::remove_dir_all(dir);
}

/// While a node waits for the missing transactions of a compact proposal, messages that
/// are not a faithful copy of what a validator signed must not replace it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_compact_proposal_is_not_replaced_by_a_forged_one() {
    let (mut cfg, val_key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(1);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());

    type Forge = fn(&TmProposal, &ed25519_dalek::SigningKey) -> TmCompactProposal;
    let forgeries: [(&str, Forge); 3] = [
        ("signed by a stranger", |p, _| {
            let stranger = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
            TmCompactProposal::from_full(&TmProposal::new(&p.chain_id, p.round, p.valid_round, p.block.clone(), &stranger))
        }),
        ("hash list altered", |p, _| {
            let mut c = TmCompactProposal::from_full(p);
            c.tx_hashes = "ab".repeat(32);
            c
        }),
        ("commit round added", |p, _| {
            let mut c = TmCompactProposal::from_full(p);
            c.proposal.block.commit_round = 1;
            c
        }),
    ];
    let mut failed = Vec::new();
    for (name, forge) in forgeries {
        let base = std::env::temp_dir().join(format!("vera_compact_{}", rand::random::<u64>()));
        let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
        let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
        for n in [&mut proposer, &mut follower] {
            n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        }
        let tx = Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        proposer.submit_transaction(tx.clone()).unwrap(); // the follower does not have it
        let mut block = proposer.build_proposal().await.unwrap();
        block.validator_signatures.clear();
        block.commit_round = 0;
        let genuine = TmProposal::new(&cfg.chain_id, 0, None, block.clone(), &val_key);

        let (timer_tx, _timer_rx) = mpsc::channel(64);
        let data = base.join("f").to_string_lossy().to_string();
        let mut driver = TmDriver::new(&cfg.chain_id, None, &data, timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let node = Arc::new(RwLock::new(follower));
        let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
        let (sender, other) = ("127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap());
        driver.tick(&node, &pm).await;
        driver.on_compact_proposal(&node, &pm, TmCompactProposal::from_full(&genuine), sender).await;
        driver.on_compact_proposal(&node, &pm, forge(&genuine, &val_key), other).await;
        driver.on_proposal_txs(&node, &pm, 1, 0, vec![tx], sender).await;
        let vote = Vote::new(&cfg.chain_id, 1, 0, block.hash(), VoteType::PreCommit, &val_key);
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
        let reached = node.read().await.height;
        println!("{name}: follower height {reached} (expected 1)");
        if reached != 1 {
            failed.push(name);
        }
        let _ = std::fs::remove_dir_all(base);
    }
    assert!(failed.is_empty(), "the genuine block was not committed after: {failed:?}");
}

/// Copies of a proposal for a height the node has not reached are kept for later; an
/// altered one arriving first must not win when they are looked at again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_altered_copy_of_a_future_proposal_does_not_win_after_the_wait() {
    let (mut cfg, val_key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(2);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let mut failed = Vec::new();
    for compact in [false, true] {
        let base = std::env::temp_dir().join(format!("vera_future_{}", rand::random::<u64>()));
        let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
        let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
        for n in [&mut proposer, &mut follower] {
            n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        }
        let native = |nonce| Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        proposer.submit_transaction(native(0)).unwrap();
        let first = proposer.propose_and_commit_block().await.unwrap();
        proposer.submit_transaction(native(1)).unwrap();
        follower.submit_transaction(native(1)).unwrap();
        let mut block = proposer.build_proposal().await.unwrap();
        block.validator_signatures.clear();
        block.commit_round = 0;
        let genuine = TmProposal::new(&cfg.chain_id, 0, None, block.clone(), &val_key);
        let mut altered = genuine.clone();
        altered.block.last_commit_round += 1;

        let (timer_tx, _timer_rx) = mpsc::channel(64);
        let data = base.join("f").to_string_lossy().to_string();
        let mut driver = TmDriver::new(&cfg.chain_id, None, &data, timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let node = Arc::new(RwLock::new(follower));
        let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
        driver.tick(&node, &pm).await;
        for p in [altered, genuine] {
            if compact {
                driver.on_compact_proposal(&node, &pm, TmCompactProposal::from_full(&p), "127.0.0.1:1".parse().unwrap()).await;
            } else {
                driver.on_message(&node, &pm, P2PPayload::TmProposal(p), None).await;
            }
        }
        node.write().await.apply_block(first).await.unwrap();
        driver.tick(&node, &pm).await;
        let vote = Vote::new(&cfg.chain_id, 2, 0, block.hash(), VoteType::PreCommit, &val_key);
        driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
        let reached = node.read().await.height;
        println!("future, compact={compact}: follower height {reached} (expected 2)");
        if reached != 2 {
            failed.push(compact);
        }
        let _ = std::fs::remove_dir_all(base);
    }
    assert!(failed.is_empty(), "the genuine block was not committed (compact: {failed:?})");
}

/// Extra data a relayer adds to a transaction inside a proposal is not stored with the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witness_added_inside_a_proposal_is_not_stored() {
    let (mut cfg, val_key) = GenesisConfig::default_testnet();
    cfg.tendermint_activation_height = Some(1);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let base = std::env::temp_dir().join(format!("vera_propwit_{}", rand::random::<u64>()));
    let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
    let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
    for n in [&mut proposer, &mut follower] {
        n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
    }
    proposer.submit_transaction(Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
    let mut block = proposer.build_proposal().await.unwrap();
    block.validator_signatures.clear();
    block.commit_round = 0;
    let mut padded = TmProposal::new(&cfg.chain_id, 0, None, block.clone(), &val_key);
    padded.block.transactions[0].witness = Some(vera_blockchain::csmt::MerkleProof {
        key: [0; 32], value_hash: None, siblings: vec![(false, [9; 32]); 1_000], non_existence_leaf: None,
    });
    let (timer_tx, _timer_rx) = mpsc::channel(64);
    let data = base.join("f").to_string_lossy().to_string();
    let mut driver = TmDriver::new(&cfg.chain_id, None, &data, timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
    let node = Arc::new(RwLock::new(follower));
    let net_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
    let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, net_key, vec![])));
    driver.tick(&node, &pm).await;
    driver.on_message(&node, &pm, P2PPayload::TmProposal(padded), None).await;
    let vote = Vote::new(&cfg.chain_id, 1, 0, block.hash(), VoteType::PreCommit, &val_key);
    driver.on_message(&node, &pm, P2PPayload::TmVote(vote), None).await;
    let n = node.read().await;
    assert_eq!(n.height, 1);
    let stored = n.storage.load_block(1).unwrap().unwrap();
    assert!(stored.transactions[0].witness.is_none(), "the added data was stored");
    let _ = std::fs::remove_dir_all(base);
}

/// The same for a block that arrives already committed (live or through sync).
#[tokio::test]
async fn a_witness_added_to_a_committed_block_is_not_stored() {
    let (cfg, val_key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let base = std::env::temp_dir().join(format!("vera_commitwit_{}", rand::random::<u64>()));
    let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
    let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
    for n in [&mut proposer, &mut follower] {
        n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
    }
    proposer.submit_transaction(Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
    let mut block = proposer.propose_and_commit_block().await.unwrap();
    block.transactions[0].witness = Some(vera_blockchain::csmt::MerkleProof {
        key: [0; 32], value_hash: None, siblings: vec![(false, [9; 32]); 1_000], non_existence_leaf: None,
    });
    follower.apply_block(block).await.expect("the block itself is genuine");
    assert!(follower.storage.load_block(1).unwrap().unwrap().transactions[0].witness.is_none(), "the added data was stored");
    let _ = std::fs::remove_dir_all(base);
}

/// The commit certificate signs the header; the receipts travel beside it. What is stored
/// (and served to wallets) must be what execution produced, cached or not.
#[tokio::test]
async fn altered_receipts_in_a_block_are_not_stored() {
    for cached in [false, true] {
        let (cfg, val_key) = GenesisConfig::default_testnet();
        let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
        let base = std::env::temp_dir().join(format!("vera_rcpt_{}", rand::random::<u64>()));
        let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(val_key.clone())).unwrap();
        let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
        for n in [&mut proposer, &mut follower] {
            n.csmt.insert(user_addr, Account::new(10u128.pow(18)).to_bytes());
        }
        proposer.submit_transaction(Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
        let block = proposer.propose_and_commit_block().await.unwrap();
        if cached {
            follower.validate_proposal(&block).await.unwrap();
        }
        let mut altered = block.clone();
        altered.receipts[0].logs.push(vera_blockchain::account::EvmLog { address: [5; 32], topics: vec![[6; 32]], data: vec![7; 10] });
        altered.receipts[0].state_root = [8; 32];
        altered.receipts.push(altered.receipts[0].clone());
        follower.apply_block(altered).await.expect("the block itself is genuine");
        let stored = follower.storage.load_block(1).unwrap().unwrap();
        assert_eq!(stored.receipts, block.receipts, "cached: {cached}");
        let _ = std::fs::remove_dir_all(base);
    }
}
