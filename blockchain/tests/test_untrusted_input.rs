//! Regression tests: malformed input from the network must be answered with an error,
//! never end the process (the release profile aborts on panic).

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde_json::json;
use vera_blockchain::account::Account;
use vera_blockchain::evm::decode_revert_reason;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::decode_hashes;
use vera_blockchain::rpc::{parse_and_recover_evm_tx, RpcHandler, RpcRequest};
use vera_blockchain::state_transition::StateTransitionEngine;
use vera_blockchain::transaction::Transaction;
use vera_engine_v2::graph::MAX_GRAPH_NODES;
use vera_engine_v2::{canonical_encode, ComputationGraph, NodeId, Op};

const CHAIN: u64 = 83721;

/// `depth` lists, each holding only the next one.
fn nested_lists(depth: usize) -> Vec<u8> {
    let mut v = vec![0xc0u8];
    for _ in 1..depth {
        let n = v.len();
        let mut head = if n <= 55 {
            vec![0xc0 + n as u8]
        } else {
            let be = n.to_be_bytes();
            let skip = be.iter().take_while(|&&b| b == 0).count();
            let mut h = vec![0xf7 + (be.len() - skip) as u8];
            h.extend_from_slice(&be[skip..]);
            h
        };
        head.extend_from_slice(&v);
        v = head;
    }
    v
}

#[test]
fn rlp_string_length_near_max_is_an_error() {
    for tail in [0xffu8, 0xf8, 0xf7, 0x80] {
        let mut raw = vec![0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, tail, 0x00];
        assert!(parse_and_recover_evm_tx(&raw, CHAIN).is_err());
        raw.insert(0, 0x02);
        assert!(parse_and_recover_evm_tx(&raw, CHAIN).is_err());
    }
}

#[test]
fn rlp_list_length_near_max_is_an_error() {
    for tail in [0xffu8, 0xf8, 0xf7, 0x80] {
        let mut raw = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, tail, 0x00];
        assert!(parse_and_recover_evm_tx(&raw, CHAIN).is_err());
        raw.insert(0, 0x02);
        assert!(parse_and_recover_evm_tx(&raw, CHAIN).is_err());
    }
}

#[test]
fn deeply_nested_rlp_is_an_error() {
    // 2 MiB is the stack of a runtime worker thread.
    std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(|| {
        let legacy = nested_lists(30_000);
        assert!(parse_and_recover_evm_tx(&legacy, CHAIN).is_err());
        let mut typed = vec![0x02];
        typed.extend_from_slice(&legacy);
        assert!(parse_and_recover_evm_tx(&typed, CHAIN).is_err());
    }).unwrap().join().unwrap();
}

#[test]
fn rlp_nesting_limit_is_32_lists() {
    let err = |depth| parse_and_recover_evm_tx(&nested_lists(depth), CHAIN).unwrap_err();
    assert!(!err(32).contains("nested"), "{}", err(32));
    assert!(err(33).contains("nested"), "{}", err(33));
}

fn revert_output(len_word: u64, text: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08, 0xc3, 0x79, 0xa0];
    out.resize(60, 0);
    out.extend_from_slice(&len_word.to_be_bytes());
    out.extend_from_slice(text);
    out
}

#[test]
fn revert_reason_with_impossible_length_is_ignored() {
    for len in [u64::MAX, u64::MAX - 3, u64::MAX - 67, 1, 1000] {
        assert_eq!(decode_revert_reason(&revert_output(len, b"")), None);
    }
}

#[test]
fn revert_reason_still_decodes() {
    assert_eq!(decode_revert_reason(&revert_output(4, b"nope")), Some("nope".to_string()));
    assert_eq!(decode_revert_reason(&revert_output(0, b"")), Some(String::new()));
}

#[test]
fn hash_list_with_multibyte_characters_is_an_error() {
    let s = format!("{}é{}", "a".repeat(63), "a".repeat(63));
    assert_eq!(s.len() % 64, 0);
    assert!(decode_hashes(&s).is_err());
    assert_eq!(decode_hashes(&"ab".repeat(64)).unwrap().len(), 2);
}

#[tokio::test]
async fn non_hex_multibyte_payload_is_an_error() {
    let dir = std::env::temp_dir().join(format!("vera_input_{}", rand::random::<u64>()));
    let (genesis, key) = GenesisConfig::default_testnet();
    let node = Arc::new(tokio::sync::RwLock::new(FullNode::load_or_init(&dir, &genesis, Some(key)).unwrap()));
    let payload = format!("{}é{}", "a".repeat(63), "z".repeat(20));
    for method in ["vera_sendRawTransaction", "eth_sendRawTransaction"] {
        let req = RpcRequest { jsonrpc: "2.0".to_string(), id: json!(1), method: method.to_string(), params: json!([payload]) };
        let resp = RpcHandler::handle(&node, req).await;
        assert!(resp.error.is_some(), "{method} must answer with an error");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A graph program with one byte that is not UTF-8, inside a field the parser ignores.
fn graph_program(nodes: &str) -> Vec<u8> {
    let mut p = b"{\"x\":\"".to_vec();
    p.push(0xff);
    p.extend_from_slice(format!("\",\"nodes\":[{}]}}", nodes).as_bytes());
    p
}

fn out_of_range_graph() -> Vec<u8> {
    graph_program(r#"{"id":0,"op":{"Add":[0,999]}},{"id":1,"op":{"Output":0}}"#)
}

fn new_node(name: &str) -> (FullNode, SigningKey, std::path::PathBuf) {
    let (cfg, key) = GenesisConfig::default_testnet();
    let (node, dir) = open_node(name, &cfg, &key);
    (node, key, dir)
}

fn open_node(name: &str, cfg: &GenesisConfig, key: &SigningKey) -> (FullNode, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("vera_untrusted_{}_{}", name, rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, cfg, Some(key.clone())).unwrap();
    let addr = vera_blockchain::chain_hash::hash256(&key.verifying_key().to_bytes());
    node.csmt.insert(addr, Account::new(100_000_000_000_000_000_000).to_bytes());
    (node, dir)
}

fn graph_tx(node: &FullNode, key: &SigningKey, program: Vec<u8>) -> Transaction {
    Transaction::new(&node.chain_id, key, 0, Some([0x33u8; 32]), 100, 5_000_000, 1, program)
}

/// Runs `tx` the way a block does; returns whether it succeeded.
fn execute(node: &FullNode, tx: &Transaction) -> bool {
    let mut state = node.csmt.clone();
    StateTransitionEngine::execute_transaction_in_block_sync(&mut state, tx, node.address, 1, 1_700_000_000, CHAIN, None)
        .expect("a bad program fails the tx, not the block")
        .success
}

#[test]
fn graph_with_unknown_operand_is_rejected_at_admission() {
    let (mut node, key, dir) = new_node("admission");
    let tx = graph_tx(&node, &key, out_of_range_graph());
    assert!(tx.validate_static_dag().is_err());
    assert!(node.submit_transaction(tx).is_err());
    assert!(node.mempool.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn graph_with_unknown_operand_fails_in_execution() {
    let (node, key, dir) = new_node("execution");
    assert!(!execute(&node, &graph_tx(&node, &key, out_of_range_graph())));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn oversized_graph_fails_in_execution() {
    std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(|| {
        let (node, key, dir) = new_node("long");
        let mut nodes = vec![r#"{"id":0,"op":{"Input":0}}"#.to_string()];
        for i in 1..25_000 {
            nodes.push(format!("{{\"id\":{},\"op\":{{\"RotL\":[{},1]}}}}", i, i - 1));
        }
        nodes.push(r#"{"id":25000,"op":{"Output":24999}}"#.to_string());
        let program = graph_program(&nodes.join(","));
        assert!(program.len() < 1_000_000);
        let tx = Transaction::new(&node.chain_id, &key, 0, Some([0x33u8; 32]), 100, 30_000_000, 1, program);
        assert!(!execute(&node, &tx));
        let _ = std::fs::remove_dir_all(dir);
    }).unwrap().join().unwrap();
}

/// The largest graph the limits allow, as one chain, on a runtime-sized stack.
#[test]
fn largest_allowed_graph_still_executes() {
    std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(|| {
        let (node, key, dir) = new_node("largest");
        let mut g = ComputationGraph::new();
        let mut last = g.add_input(0);
        while g.nodes.len() < MAX_GRAPH_NODES - 1 {
            last = g.add_rotl(last, 1);
        }
        g.set_output(last);
        assert!(execute(&node, &graph_tx(&node, &key, g.to_json().into_bytes())));
        let _ = std::fs::remove_dir_all(dir);
    }).unwrap().join().unwrap();
}

/// Anything `validate_invariants` accepts must encode without panicking.
#[test]
fn valid_random_graphs_always_encode() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let mut checked = 0;
    for _ in 0..40_000 {
        let mut g = ComputationGraph::new();
        g.add_const(next(3) as i64 - 1);
        for _ in 0..1 + next(12) {
            let n = g.nodes.len();
            let (a, b, c, d) = (NodeId(next(n)), NodeId(next(n)), NodeId(next(n)), NodeId(next(n)));
            let op = match next(17) {
                0 => Op::Input(next(2) as u32),
                1 => Op::ConstI64(next(3) as i64 - 1),
                2 => Op::Add(a, b),
                3 => Op::Sub(a, b),
                4 => Op::Mul(a, b),
                5 => Op::Div(a, b),
                6 => Op::SaturatingAdd(a, b),
                7 => Op::SaturatingSub(a, b),
                8 => Op::RotL(a, next(70) as u32),
                9 => Op::RotR(a, next(70) as u32),
                10 => Op::And(a, b),
                11 => Op::Or(a, b),
                12 => Op::Xor(a, b),
                13 => Op::Select { cond: a, if_true: b, if_false: c },
                14 => Op::FusedARX { a, b, d: c, m: d, rot: next(70) as u32 },
                _ => Op::Output(a),
            };
            g.add_node(op);
        }
        let last = NodeId(next(g.nodes.len()));
        g.set_output(last);
        if g.validate_invariants().is_ok() {
            canonical_encode(&g);
            checked += 1;
        }
    }
    assert!(checked > 10_000);
}

/// A decided header sent with another body must be refused before anything runs it.
#[tokio::test]
async fn block_with_swapped_body_is_refused_before_execution() {
    let (cfg, key) = GenesisConfig::default_testnet();
    let (mut builder, dir_a) = open_node("builder", &cfg, &key);
    let (mut follower, dir_b) = open_node("follower", &cfg, &key);
    assert_eq!(follower.latest_block_hash, builder.latest_block_hash);
    let transfer = graph_tx(&builder, &key, vec![]);
    builder.submit_transaction(transfer).expect("transfer admitted");
    let block = builder.build_proposal().await.expect("build");
    let mut swapped = block.clone();
    swapped.transactions = vec![graph_tx(&builder, &key, out_of_range_graph())];

    let err = follower.apply_block(swapped.clone()).await.unwrap_err();
    assert!(err.contains("tx_root mismatch"), "{}", err);
    // The node that built the block still holds its execution, keyed by the header hash.
    let err = builder.apply_block(swapped.clone()).await.unwrap_err();
    assert!(err.contains("tx_root mismatch"), "{}", err);
    assert!(builder.storage.load_block(1).unwrap().is_none());
    assert_eq!(builder.height, 0);
    builder.apply_block(block).await.expect("the real block still applies");
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

#[tokio::test]
async fn proposal_with_swapped_body_is_refused_by_the_precheck() {
    let (mut builder, key, dir) = new_node("precheck");
    builder.tendermint_activation = Some(1);
    let transfer = graph_tx(&builder, &key, vec![]);
    builder.submit_transaction(transfer).expect("transfer admitted");
    let mut block = builder.build_proposal().await.expect("build");
    block.validator_signatures.clear();
    block.commit_round = 0;
    builder.tm_proposal_precheck(&block, 0).expect("own proposal passes");
    block.transactions = vec![graph_tx(&builder, &key, out_of_range_graph())];
    let err = builder.tm_proposal_precheck(&block, 0).map(|_| ()).unwrap_err();
    assert!(err.contains("tx_root mismatch"), "{}", err);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn cached_execution_does_not_accept_another_body() {
    let (mut builder, key, dir) = new_node("cached");
    let transfer = graph_tx(&builder, &key, vec![]);
    builder.submit_transaction(transfer).expect("transfer admitted");
    let block = builder.build_proposal().await.expect("build");
    let mut swapped = block.clone();
    swapped.transactions = Vec::new();
    assert!(builder.apply_block(swapped).await.is_err());
    assert!(builder.storage.load_block(1).unwrap().is_none());
    builder.apply_block(block).await.expect("the real block still applies");
    let _ = std::fs::remove_dir_all(dir);
}
