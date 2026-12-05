//! Anonymous RPC requests must not stall the node or fill its incident log.
//! Local node, no network.

use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::rpc::{RpcHandler, RpcRequest, RpcResponse};

fn open(name: &str) -> (Arc<RwLock<FullNode>>, GenesisConfig, std::path::PathBuf) {
    let (cfg, _) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_rpclim_{name}_{}", rand::random::<u64>()));
    let node = FullNode::load_or_init(&dir, &cfg, None).unwrap();
    (Arc::new(RwLock::new(node)), cfg, dir)
}

async fn call(node: &Arc<RwLock<FullNode>>, method: &str, params: Value) -> RpcResponse {
    let req = RpcRequest { jsonrpc: "2.0".into(), id: json!(1), method: method.into(), params };
    RpcHandler::handle(node, req).await
}

/// Init code that jumps back forever: JUMPDEST PUSH1 0 JUMP.
const LOOP: &str = "0x5b600056";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_call_is_cut_short_and_does_not_hold_the_node() {
    for method in ["eth_call", "eth_estimateGas"] {
        let (node, _, dir) = open("call");
        let n2 = node.clone();
        let started = Instant::now();
        // 1.5 billion gas: seconds of work without a cap (u64::MAX would never end)
        let call_task = tokio::spawn(async move { call(&n2, method, json!([{ "data": LOOP, "gas": "0x59682f00" }])).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let w = Instant::now();
        drop(node.write().await);
        let waited = w.elapsed();
        let res = call_task.await.unwrap();
        let took = started.elapsed();
        println!("{method}: took {took:?}, writer waited {waited:?}, error={}", res.error.is_some());
        let _ = std::fs::remove_dir_all(dir);
        assert!(waited < Duration::from_millis(200), "{method} held the node for {waited:?}");
        assert!(took < Duration::from_secs(2), "{method} ran for {took:?}");
        assert!(res.error.is_some(), "an endless call must end in an error");
    }
}

#[tokio::test]
async fn ordinary_calls_still_answer() {
    let (node, _, dir) = open("ok");
    // init code returning the single byte 0x2a
    let res = call(&node, "eth_call", json!([{ "data": "0x602a60005360016000f3" }])).await;
    assert_eq!(res.result, Some(json!("0x2a")), "{:?}", res.error.map(|e| e.message));
    let res = call(&node, "eth_estimateGas", json!([{ "data": "0x602a60005360016000f3" }])).await;
    assert!(res.result.is_some(), "{:?}", res.error.map(|e| e.message));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rejected_payloads_are_not_published_or_kept_whole() {
    let (node, cfg, dir) = open("inc");
    // something a person might paste by mistake: 64 hex characters, then text that is not hex
    let secret = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d";
    for payload in [format!("{secret}zz"), secret.to_string()] {
        call(&node, "vera_sendRawTransaction", json!([payload])).await;
        call(&node, "eth_sendRawTransaction", json!([payload])).await;
    }
    let json_text = format!("{{\"chain_id\":\"{secret}\"}}");
    call(&node, "vera_sendRawTransaction", json!([hex::encode(json_text)])).await;
    // a transaction for another network with a very long network name
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let tx = vera_blockchain::transaction::Transaction::new(&"x".repeat(200_000), &key, 0, None, 0, 30_000, 1, vec![]);
    call(&node, "vera_sendRawTransaction", json!([hex::encode(tx.to_bytes())])).await;

    // the RPC gives counts by type and nothing of the records themselves
    let public = call(&node, "vera_getSecurityIncidents", json!([100])).await.result.unwrap();
    let mut fields: Vec<&String> = public.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["byType", "total"]);
    assert!(public["byType"]["CROSS_CHAIN_REPLAY_ATTEMPT"].as_u64().unwrap() >= 1, "{public}");
    let counted: u64 = public["byType"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
    assert_eq!(public["total"].as_u64().unwrap(), counted);
    assert!(public["byType"].as_object().unwrap().values().all(|v| v.is_u64()));
    drop(node);
    let saved = std::fs::read_to_string(dir.join("security_incidents.json")).unwrap();
    assert!(!saved.contains(&secret[..16]) && saved.len() < 20_000, "saved log: {} bytes", saved.len());
    // still persisted across a restart
    let again = FullNode::load_or_init(&dir, &cfg, None).unwrap();
    assert!(!again.security_incidents.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn an_old_incident_log_is_rewritten_at_startup() {
    let (cfg, _) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_rpclim_old_{}", rand::random::<u64>()));
    drop(FullNode::load_or_init(&dir, &cfg, None).unwrap());
    let path = dir.join("security_incidents.json");
    let old = json!([{ "id": "INC-1", "timestamp": 1, "date_time": "x", "threat_type": "INVALID_RPC_HEX_PAYLOAD",
        "vector": "old text with pasted-secret", "target": "/rpc", "expected_hash": "HEX",
        "detected_hash": "pasted-secret", "action_taken": "x", "status": "x", "mitigation_notes": "x" }]);
    std::fs::write(&path, old.to_string()).unwrap();
    drop(FullNode::load_or_init(&dir, &cfg, None).unwrap()); // no new incident happens
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("INC-1") && !saved.contains("pasted-secret"), "{saved}");
    let _ = std::fs::remove_dir_all(dir);
}
