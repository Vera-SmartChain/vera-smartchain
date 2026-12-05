//! Event queries do not read again the blocks already seen to have no events, and a client
//! repeating the same refused call does not repeat its log line. Local node, no network.

use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use vera_blockchain::account::Account;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::observe::RepeatFilter;
use vera_blockchain::rpc::{RpcHandler, RpcRequest};
use vera_blockchain::transaction::Transaction;

async fn logs(node: &Arc<RwLock<FullNode>>) -> Vec<Value> {
    let req = RpcRequest { jsonrpc: "2.0".into(), id: json!(1), method: "eth_getLogs".into(), params: json!([{ "fromBlock": "0x0", "toBlock": "latest" }]) };
    RpcHandler::handle(node, req).await.result.expect("answered").as_array().unwrap().clone()
}

#[tokio::test]
async fn blocks_without_events_are_remembered_and_events_are_still_found() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_logq_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key)).unwrap();
    node.csmt.insert(addr, Account::new(10u128.pow(18)).to_bytes());
    for nonce in 0..3 {
        let tx = Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        node.submit_transaction(tx).unwrap();
        node.propose_and_commit_block().await.unwrap();
    }
    // give block #2 an event, as a contract would
    let mut block = node.storage.load_block(2).unwrap().unwrap();
    block.receipts[0].logs.push(vera_blockchain::account::EvmLog { address: [5; 32], topics: vec![[6; 32]], data: vec![7] });
    node.storage.save_block(&block).unwrap();
    let latest = node.storage.load_block(3).unwrap().unwrap();
    node.storage.save_block(&latest).unwrap(); // saving also moves the latest-height pointer
    assert!(node.storage.known_without_events(1) && node.storage.known_without_events(3), "learned when saved");
    assert!(!node.storage.known_without_events(2));
    drop(node);

    // after a restart nothing is known until a query reads the blocks
    let node = FullNode::load_or_init(&dir, &cfg, None).unwrap();
    assert!(!node.storage.known_without_events(1));
    let storage = node.storage.clone();
    let node = Arc::new(RwLock::new(node));
    let first = logs(&node).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["blockNumber"], "0x2");
    assert!(storage.known_without_events(1) && storage.known_without_events(3) && !storage.known_without_events(2));
    assert_eq!(logs(&node).await, first);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_repeated_line_is_printed_once_and_then_counted() {
    let f = RepeatFilter::new(Duration::from_secs(60), 2);
    let t = Instant::now();
    let at = |s| t + Duration::from_secs(s);
    assert_eq!(f.admit("a", at(0)), Some(vec![]));
    assert_eq!(f.admit("a", at(1)), None);
    assert_eq!(f.admit("a", at(2)), None);
    assert_eq!(f.admit("b", at(3)), Some(vec![]));
    // full: a third kind of line is printed, just not tracked
    assert_eq!(f.admit("c", at(4)), Some(vec![]));
    assert_eq!(f.admit("c", at(5)), Some(vec![]));
    // the count comes out with the next line printed, whichever it is
    assert_eq!(f.admit("c", at(61)), Some(vec![("a".to_string(), 2)]));
    assert_eq!(f.admit("a", at(62)), Some(vec![]));
}
