//! Admitting a transaction must not hold the node while it runs, and the admission policy
//! must not reach block validation. Local nodes, no network.

use k256::ecdsa::SigningKey as EvmKey;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use vera_blockchain::account::{keccak256, Account};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::rpc::{RpcHandler, RpcRequest};
use vera_blockchain::transaction::Transaction;

const CHAIN: u64 = 83721;
const GWEI: u64 = 1_000_000_000;
const FUNDS: u128 = 100_000_000_000_000_000_000;

fn rlp_head(base: u8, len: usize) -> Vec<u8> {
    if len <= 55 {
        return vec![base + len as u8];
    }
    let be: Vec<u8> = len.to_be_bytes().iter().skip_while(|&&b| b == 0).cloned().collect();
    let mut v = vec![base + 55 + be.len() as u8];
    v.extend(be);
    v
}
fn rlp_bytes(d: &[u8]) -> Vec<u8> {
    if d.len() == 1 && d[0] <= 0x7f {
        return d.to_vec();
    }
    let mut v = rlp_head(0x80, d.len());
    v.extend_from_slice(d);
    v
}
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let p = items.concat();
    let mut v = rlp_head(0xc0, p.len());
    v.extend(p);
    v
}
fn num(n: u128) -> Vec<u8> {
    let b: Vec<u8> = n.to_be_bytes().iter().skip_while(|&&x| x == 0).cloned().collect();
    rlp_bytes(&b)
}

/// Legacy EIP-155 transaction signed with a secp256k1 key, as an EVM wallet sends it.
fn wallet_tx(key: &EvmKey, nonce: u64, price: u64, gas: u64, to: Option<[u8; 32]>, value: u128, data: &[u8]) -> Transaction {
    let to_b = to.map_or(vec![], |t| t[12..].to_vec());
    let body = vec![num(nonce as u128), num(price as u128), num(gas as u128), rlp_bytes(&to_b), num(value), rlp_bytes(data)];
    let mut signing = body.clone();
    signing.extend([num(CHAIN as u128), num(0), num(0)]);
    let (sig, rec) = key.sign_prehash_recoverable(&keccak256(&rlp_list(&signing))).unwrap();
    let s = sig.to_bytes();
    let mut full = body;
    full.push(num((CHAIN * 2 + 35 + rec.to_byte() as u64) as u128));
    full.push(rlp_bytes(&s[..32].iter().skip_while(|&&x| x == 0).cloned().collect::<Vec<_>>()));
    full.push(rlp_bytes(&s[32..].iter().skip_while(|&&x| x == 0).cloned().collect::<Vec<_>>()));
    let raw = rlp_list(&full);
    let r = vera_blockchain::rpc::parse_and_recover_evm_tx(&raw, CHAIN).unwrap();
    Transaction {
        chain_id: "vera-testnet-1".into(),
        public_key: [0u8; 32],
        sender: r.from,
        nonce: r.nonce,
        to: if r.is_contract_creation { None } else { Some(r.to) },
        amount: r.value,
        gas_limit: r.gas_limit,
        gas_price: r.gas_price,
        program: r.data.clone(),
        witness: None,
        signature: [0u8; 64],
        raw_evm: Some(raw),
    }
}

fn open(name: &str) -> (FullNode, GenesisConfig, ed25519_dalek::SigningKey, std::path::PathBuf) {
    let (cfg, key) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_adm_{name}_{}", rand::random::<u64>()));
    let node = FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap();
    (node, cfg, key, dir)
}

/// A contract that hashes 64 KiB over and over: about 0.8 s of work per 30M gas.
fn busy_contract(node: &mut FullNode) -> [u8; 32] {
    let code = vec![0x5b, 0x62, 1, 0, 0, 0x60, 0, 0x20, 0x50, 0x60, 0, 0x56];
    let address = [0u8; 12].iter().copied().chain([0xbb; 20]).collect::<Vec<_>>().try_into().unwrap();
    let h = vera_blockchain::chain_hash::hash256(&code);
    node.csmt.insert(vera_blockchain::evm::CsmtDatabase::code_key(&h), code);
    let mut account = Account::new(0);
    account.code_hash = h;
    node.csmt.insert(address, account.to_bytes());
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_costly_transaction_does_not_hold_the_node() {
    let (mut node, _, _, dir) = open("busy");
    let contract = busy_contract(&mut node);
    let key = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let tx = wallet_tx(&key, 0, GWEI, 30_000_000, Some(contract), 0, &[]);
    node.csmt.insert(tx.sender, Account::new(FUNDS).to_bytes());
    let (sender, raw) = (tx.sender, format!("0x{}", hex::encode(tx.raw_evm.unwrap())));
    let node = Arc::new(RwLock::new(node));
    let n2 = node.clone();
    let task = tokio::spawn(async move {
        let started = Instant::now();
        let req = RpcRequest { jsonrpc: "2.0".into(), id: json!(1), method: "eth_sendRawTransaction".into(), params: json!([raw]) };
        let res = RpcHandler::handle(&n2, req).await;
        (res.error.map(|e| e.message), started.elapsed())
    });
    let mut longest = Duration::ZERO;
    while !task.is_finished() {
        let w = Instant::now();
        drop(node.write().await);
        longest = longest.max(w.elapsed());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (error, took) = task.await.unwrap();
    println!("costly tx: took {took:?}, a writer waited up to {longest:?}, answer {error:?}");
    let n = node.read().await;
    let account = Account::from_bytes(n.csmt.get(&sender).unwrap()).unwrap();
    assert!(error.is_some() && n.mempool.is_empty(), "a failing transaction is not admitted");
    assert_eq!((account.balance, account.nonce), (FUNDS, 0), "and costs its sender nothing");
    assert!(longest < Duration::from_millis(100), "the node was held for {longest:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heavy_transactions_are_still_admitted_in_nonce_order() {
    let (mut node, cfg, _, dir) = open("order");
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    node.csmt.insert(addr, Account::new(FUNDS).to_bytes());
    let node = Arc::new(RwLock::new(node));
    let txs: Vec<Transaction> = (0..8).map(|n| Transaction::new(&cfg.chain_id, &user, n, Some([3u8; 32]), 1, 1_000_000, GWEI, vec![])).collect();
    // all at once, as parallel requests arrive
    let tasks: Vec<_> = txs.iter().cloned().map(|tx| {
        let node = node.clone();
        tokio::spawn(async move { FullNode::submit_shared(&node, tx).await })
    }).collect();
    for t in tasks {
        t.await.unwrap().expect("admitted");
    }
    let mut n = node.write().await;
    assert_eq!(n.mempool.len(), 8);
    let block = n.build_proposal().await.unwrap();
    assert_eq!(block.transactions.len(), 8);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn the_admission_gas_ceiling_does_not_apply_to_blocks() {
    let (mut proposer, cfg, key, dir) = open("ceil");
    let mut follower = FullNode::load_or_init(dir.join("f"), &cfg, None).unwrap();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    for n in [&mut proposer, &mut follower] {
        n.csmt.insert(addr, Account::new(FUNDS).to_bytes());
    }
    let big = Transaction::new(&cfg.chain_id, &user, 0, Some([3u8; 32]), 1, 60_000_000, GWEI, vec![]);
    let refused = proposer.submit_transaction(big.clone());
    assert!(refused.as_ref().err().map_or(false, |e| e.contains("gas limit")), "{refused:?}");
    proposer.mempool.push(big); // as a node of an earlier version would hold it
    let _ = key;
    let block = proposer.propose_and_commit_block().await.unwrap();
    assert_eq!(block.transactions.len(), 1);
    follower.apply_block(block).await.expect("the block is valid");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_full_mempool_evicts_the_cheapest_without_reordering() {
    let (mut node, cfg, _, dir) = open("full");
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    node.csmt.insert(addr, Account::new(FUNDS).to_bytes());
    let filler = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
    let base = Transaction::new(&cfg.chain_id, &filler, 0, Some([3u8; 32]), 1, 30_000, 5 * GWEI, vec![]);
    for i in 0..vera_blockchain::node::MAX_MEMPOOL_SIZE {
        let mut t = base.clone();
        t.sender[..8].copy_from_slice(&(i as u64).to_le_bytes());
        // prices out of order; the cheapest sits in the middle
        t.gas_price = if i == 12_345 { 2 * GWEI } else { 5 * GWEI + (i as u64 % 7) };
        node.mempool.push(t);
    }
    let before: Vec<_> = node.mempool.iter().map(|t| t.sender).collect();
    let started = Instant::now();
    for n in 0..5 {
        let tx = Transaction::new(&cfg.chain_id, &user, n, Some([3u8; 32]), 1, 30_000, 9 * GWEI, vec![]);
        node.submit_transaction(tx).expect("pays more than the cheapest");
    }
    println!("5 admissions into a full mempool: {:?}", started.elapsed());
    assert_eq!(node.mempool.len(), vera_blockchain::node::MAX_MEMPOOL_SIZE);
    assert!(!node.mempool.iter().any(|t| t.sender == before[12_345]), "the cheapest left");
    // the survivors are in the order they arrived
    let left: std::collections::HashSet<_> = node.mempool.iter().map(|t| t.sender).collect();
    let survivors: Vec<_> = before.iter().filter(|s| left.contains(*s)).copied().collect();
    let now: Vec<_> = node.mempool.iter().map(|t| t.sender).filter(|s| *s != addr).collect();
    assert_eq!(now, survivors, "order of arrival is kept");
    assert_eq!(node.mempool_bytes, Some(node.mempool.iter().map(|t| t.to_bytes().len()).sum()));
    let _ = std::fs::remove_dir_all(dir);
}
