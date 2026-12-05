//! logIndex is the position of a log within its block (Ethereum semantics), in eth_getLogs
//! whatever the filter, and the same in eth_getTransactionReceipt. Local node, no network.

use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;
use vera_blockchain::account::{Account, EvmLog};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::rpc::{RpcHandler, RpcRequest};
use vera_blockchain::transaction::Transaction;

async fn call(node: &Arc<RwLock<FullNode>>, method: &str, params: Value) -> Value {
    let req = RpcRequest { jsonrpc: "2.0".into(), id: json!(1), method: method.into(), params };
    RpcHandler::handle(node, req).await.result.expect("answered")
}

fn log(address: u8) -> EvmLog {
    let mut a = [0u8; 32];
    a[31] = address;
    EvmLog { address: a, topics: vec![[address; 32]], data: vec![address] }
}

fn addr_hex(address: u8) -> String {
    format!("0x{}{:02x}", "00".repeat(19), address)
}

#[tokio::test]
async fn log_index_is_the_position_in_the_block() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let users: Vec<_> = [7u8, 8u8].iter().map(|s| ed25519_dalek::SigningKey::from_bytes(&[*s; 32])).collect();
    let dir = std::env::temp_dir().join(format!("vera_logidx_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    for u in &users {
        let addr = vera_blockchain::chain_hash::hash256(&u.verifying_key().to_bytes());
        node.csmt.insert(addr, Account::new(10u128.pow(18)).to_bytes());
    }
    // block 1: two transactions; block 2: one
    for u in &users {
        node.submit_transaction(Transaction::new(&cfg.chain_id, u, 0, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
    }
    node.propose_and_commit_block().await.unwrap();
    node.submit_transaction(Transaction::new(&cfg.chain_id, &users[0], 1, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![])).unwrap();
    node.propose_and_commit_block().await.unwrap();

    // Logs as contracts would emit them: block 1 = [A, B] from tx 0 and [B] from tx 1,
    // block 2 = [B].
    let mut b1 = node.storage.load_block(1).unwrap().unwrap();
    assert_eq!(b1.transactions.len(), 2);
    b1.receipts[0].logs = vec![log(0xA), log(0xB)];
    b1.receipts[1].logs = vec![log(0xB)];
    node.storage.save_block(&b1).unwrap();
    let mut b2 = node.storage.load_block(2).unwrap().unwrap();
    b2.receipts[0].logs = vec![log(0xB)];
    node.storage.save_block(&b2).unwrap(); // also the latest-height pointer
    let tx_hashes: Vec<String> = b1.transactions.iter().map(|t| format!("0x{}", hex::encode(t.tx_hash()))).collect();
    drop(node);
    // reopened: the tx index is built from the stored blocks
    let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, None).unwrap()));

    let filtered = call(&node, "eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x2", "address": addr_hex(0xB) }])).await;
    let got: Vec<(String, String)> = filtered.as_array().unwrap().iter()
        .map(|l| (l["blockNumber"].as_str().unwrap().to_string(), l["logIndex"].as_str().unwrap().to_string()))
        .collect();
    println!("eth_getLogs for address B: {:?}", got);
    assert_eq!(got, vec![("0x1".into(), "0x1".into()), ("0x1".into(), "0x2".into()), ("0x2".into(), "0x0".into())],
        "block positions, not positions among the matches");

    let all = call(&node, "eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x2" }])).await;
    let indexes: Vec<&str> = all.as_array().unwrap().iter().map(|l| l["logIndex"].as_str().unwrap()).collect();
    assert_eq!(indexes, vec!["0x0", "0x1", "0x2", "0x0"], "counted again from 0 in each block");

    // The receipt of the second transaction reports the same index for its log.
    let receipt = call(&node, "eth_getTransactionReceipt", json!([tx_hashes[1]])).await;
    let r_indexes: Vec<&str> = receipt["logs"].as_array().unwrap().iter().map(|l| l["logIndex"].as_str().unwrap()).collect();
    println!("receipt of tx 1: logIndex {:?}", r_indexes);
    assert_eq!(r_indexes, vec!["0x2"]);
    let receipt0 = call(&node, "eth_getTransactionReceipt", json!([tx_hashes[0]])).await;
    let r0: Vec<&str> = receipt0["logs"].as_array().unwrap().iter().map(|l| l["logIndex"].as_str().unwrap()).collect();
    assert_eq!(r0, vec!["0x0", "0x1"]);
    let _ = std::fs::remove_dir_all(dir);
}
