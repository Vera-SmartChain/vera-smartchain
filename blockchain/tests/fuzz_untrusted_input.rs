//! Bounded randomized robustness tests for the decoders and handlers that take data from
//! outside the node (RPC, P2P frames, signed transaction programs).
//!
//! Each target feeds generated and mutated inputs to the real functions and requires that
//! none of them panics (the release profile aborts on panic), overflows a 2 MiB stack
//! (a runtime worker thread) or blocks for long. No network, no node processes.
//!
//! Run (one target at a time: a stack overflow aborts the whole test binary):
//!   FUZZ_ITERS=200000 FUZZ_SEED=1 cargo test --release --test fuzz_untrusted_input \
//!       t1_ -- --test-threads=1 --nocapture
//! Targets: t1_rlp_tx, t2_hash_list, t3_revert_reason, t4_graph_program, t5_tx_json,
//!          t6_p2p_json, t7_rpc_methods.
//! Defaults: FUZZ_ITERS=5000, FUZZ_SEED=0x5eed.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use vera_blockchain::account::Account;
use vera_blockchain::block::Block;
use vera_blockchain::evm::decode_revert_reason;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{decode_hashes, P2PPayload, SyncRequest};
use vera_blockchain::rpc::{parse_and_recover_evm_tx, RpcHandler, RpcRequest};
use vera_blockchain::state_transition::StateTransitionEngine;
use vera_blockchain::transaction::Transaction;

const CHAIN: u64 = 83721;

// ---------------------------------------------------------------- generator helpers

struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Self {
        let seed = std::env::var("FUZZ_SEED").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0x5eed);
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ salt | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
        &s[self.below(s.len())]
    }
}

fn iters() -> usize {
    std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(5_000)
}

const EDGE_BYTES: [u8; 12] = [0x00, 0x01, 0x7f, 0x80, 0xb7, 0xb8, 0xbf, 0xc0, 0xf7, 0xf8, 0xfa, 0xff];
const EDGE_U64: [u64; 9] = [0, 1, 67, 68, 1 << 63, u64::MAX, u64::MAX - 1, u64::MAX - 67, u64::MAX - 68];

/// Panics of the guarded calls, deduplicated by message.
#[derive(Default)]
struct Findings(Vec<(String, String)>);

impl Findings {
    fn add(&mut self, target: &str, msg: String, input: &[u8]) {
        if self.0.iter().any(|(_, m)| *m == msg) {
            return;
        }
        let shown = &input[..input.len().min(160)];
        self.0.push((msg, format!("{} (input {} bytes, first 160: {})", target, input.len(), hex::encode(shown))));
    }
    fn finish(self, target: &str) {
        for (m, d) in &self.0 {
            eprintln!("FINDING [{}] {}\n    {}", target, m, d);
        }
        assert!(self.0.is_empty(), "{}: {} distinct panic(s), see FINDING lines above", target, self.0.len());
    }
}

fn guard<F: FnOnce()>(f: F) -> Option<String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => None,
        Err(e) => Some(if let Some(s) = e.downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = e.downcast_ref::<String>() {
            s.clone()
        } else {
            "panic".to_string()
        }),
    }
}

/// Runs `f` on a 2 MiB stack, like a runtime worker thread.
fn in_big_stack<F: FnOnce() + Send + 'static>(f: F) {
    let h = std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(f).unwrap();
    if let Err(e) = h.join() {
        std::panic::resume_unwind(e);
    }
}

fn open_node(name: &str) -> (FullNode, SigningKey, std::path::PathBuf) {
    let (cfg, key) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_fuzz_{}_{}", name, rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap();
    let addr = vera_blockchain::chain_hash::hash256(&key.verifying_key().to_bytes());
    node.csmt.insert(addr, Account::new(100_000_000_000_000_000_000).to_bytes());
    (node, key, dir)
}

fn signed_tx(node: &FullNode, key: &SigningKey, program: Vec<u8>) -> Transaction {
    Transaction::new(&node.chain_id, key, 0, Some([0x33u8; 32]), 100, 5_000_000, 1, program)
}

/// Mutates a byte string: flips, inserts non-UTF-8 bytes, deletes, swaps numbers for edge values.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        if v.is_empty() {
            v.push(rng.next() as u8);
            continue;
        }
        match rng.below(7) {
            0 => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            1 => {
                let i = rng.below(v.len() + 1);
                let b = *rng.pick(&[0xffu8, 0x80, 0xc3, 0xe2, 0x00, 0x22, 0x5c]);
                v.insert(i, b);
            }
            2 => {
                let i = rng.below(v.len());
                let n = 1 + rng.below(8);
                let end = (i + n).min(v.len());
                v.drain(i..end);
            }
            3 => {
                // replace the first digit run at or after a random position by an edge number
                let start = rng.below(v.len());
                if let Some(p) = v[start..].iter().position(|b| b.is_ascii_digit()).map(|p| p + start) {
                    let mut e = p;
                    while e < v.len() && v[e].is_ascii_digit() {
                        e += 1;
                    }
                    let repl: &[&str] = &["0", "1", "2", "999", "4294967295", "4294967296", "18446744073709551615", "18446744073709551616", "-1", "99999999999999999999"];
                    let r = rng.pick(repl).as_bytes().to_vec();
                    v.splice(p..e, r);
                }
            }
            4 => {
                let i = rng.below(v.len());
                let n = 1 + rng.below(16);
                let chunk: Vec<u8> = v[i..(i + n).min(v.len())].to_vec();
                let at = rng.below(v.len() + 1);
                for (k, b) in chunk.into_iter().enumerate() {
                    v.insert(at + k, b);
                }
            }
            5 => v.truncate(rng.below(v.len() + 1)),
            _ => {
                let i = rng.below(v.len() + 1);
                let extra_len = 1 + rng.below(6);
                let extra = rng.bytes(extra_len);
                for (k, b) in extra.into_iter().enumerate() {
                    v.insert(i + k, b);
                }
            }
        }
        if v.len() > 200_000 {
            v.truncate(200_000);
        }
    }
    v
}

// ---------------------------------------------------------------- T1: RLP / raw EVM tx

fn rlp_len_bytes(rng: &mut Rng, n: usize) -> Vec<u8> {
    match rng.below(4) {
        0 => vec![0xff; n],
        1 => {
            let mut v = vec![0xff; n.saturating_sub(1)];
            v.push(*rng.pick(&EDGE_BYTES));
            v
        }
        2 => rng.bytes(n),
        _ => {
            let mut v = vec![0u8; n];
            if let Some(last) = v.last_mut() {
                *last = 1 + rng.below(200) as u8;
            }
            v
        }
    }
}

fn rlp_like(rng: &mut Rng, depth: usize) -> Vec<u8> {
    let kind = if depth > 6 { rng.below(3) } else { rng.below(6) };
    match kind {
        0 => vec![*rng.pick(&EDGE_BYTES)],
        1 => {
            let n = rng.below(56);
            let mut v = vec![0x80 + n as u8];
            let extra_len = rng.below(n + 3);
            v.extend(rng.bytes(extra_len));
            v
        }
        2 => {
            // long string header with an extreme or random length
            let lol = 1 + rng.below(8);
            let mut v = vec![0xb7 + lol as u8];
            v.extend(rlp_len_bytes(rng, lol));
            let extra_len = rng.below(12);
            v.extend(rng.bytes(extra_len));
            v
        }
        3 => {
            let mut body = Vec::new();
            for _ in 0..rng.below(14) {
                body.extend(rlp_like(rng, depth + 1));
            }
            if body.len() <= 55 {
                let mut v = vec![0xc0 + body.len() as u8];
                v.extend(body);
                v
            } else {
                let be = body.len().to_be_bytes();
                let skip = be.iter().take_while(|&&b| b == 0).count();
                let mut v = vec![0xf7 + (be.len() - skip) as u8];
                v.extend_from_slice(&be[skip..]);
                v.extend(body);
                v
            }
        }
        4 => {
            // long list header with an extreme or random length
            let lol = 1 + rng.below(8);
            let mut v = vec![0xf7 + lol as u8];
            v.extend(rlp_len_bytes(rng, lol));
            let extra_len = rng.below(12);
            v.extend(rng.bytes(extra_len));
            v
        }
        _ => {
            // a structurally plausible EIP-1559 / legacy tx body with odd field sizes
            let mut body = Vec::new();
            for _ in 0..(9 + rng.below(6)) {
                let n = if rng.chance(4) { rng.below(40) } else { *rng.pick(&[0usize, 1, 4, 8, 20, 32]) };
                body.push(0x80 + n.min(55) as u8);
                body.extend(rng.bytes(n.min(55)));
            }
            let mut v = vec![0xf8, body.len() as u8];
            v.extend(body);
            v
        }
    }
}

#[test]
fn t1_rlp_tx() {
    in_big_stack(|| {
        let mut rng = Rng::new(1);
        let mut f = Findings::default();
        for i in 0..iters() {
            let mut raw = if i % 5 == 0 {
                let n = rng.below(300);
                rng.bytes(n)
            } else {
                rlp_like(&mut rng, 0)
            };
            match rng.below(3) {
                0 => raw.insert(0, 0x02),
                1 => raw.insert(0, 0x01),
                _ => {}
            }
            let input = raw.clone();
            if let Some(m) = guard(|| {
                let _ = parse_and_recover_evm_tx(&raw, CHAIN);
            }) {
                f.add("parse_and_recover_evm_tx", m, &input);
            }
        }
        f.finish("t1_rlp_tx");
    });
}

// ---------------------------------------------------------------- T2: hash list

#[test]
fn t2_hash_list() {
    in_big_stack(|| {
        let mut rng = Rng::new(2);
        let mut f = Findings::default();
        let alphabet: [&str; 8] = ["a", "f", "0", "9", "é", "日", "🙂", "Z"];
        for _ in 0..iters() {
            let mut s = String::new();
            for _ in 0..rng.below(140) {
                s.push_str(if rng.chance(6) { *rng.pick(&alphabet) } else { *rng.pick(&["a", "b", "0", "7"]) });
            }
            if rng.below(3) != 0 {
                while s.len() % 64 != 0 {
                    s.push('a');
                }
            }
            let input = s.clone().into_bytes();
            if let Some(m) = guard(|| {
                let _ = decode_hashes(&s);
            }) {
                f.add("decode_hashes", m, &input);
            }
        }
        f.finish("t2_hash_list");
    });
}

// ---------------------------------------------------------------- T3: revert reason

#[test]
fn t3_revert_reason() {
    in_big_stack(|| {
        let mut rng = Rng::new(3);
        let mut f = Findings::default();
        for _ in 0..iters() {
            let mut out = if rng.chance(5) { vec![0x4e, 0x48, 0x7b, 0x71] } else { vec![0x08, 0xc3, 0x79, 0xa0] };
            out.resize(60, 0);
            let word = if rng.chance(3) { rng.next() } else { *rng.pick(&EDGE_U64) };
            out.extend_from_slice(&word.to_be_bytes());
            let extra_len = rng.below(80);
            out.extend(rng.bytes(extra_len));
            if rng.chance(8) {
                out.truncate(rng.below(out.len() + 1));
            }
            let input = out.clone();
            if let Some(m) = guard(|| {
                let _ = decode_revert_reason(&out);
            }) {
                f.add("decode_revert_reason", m, &input);
            }
        }
        f.finish("t3_revert_reason");
    });
}

// ---------------------------------------------------------------- T4: graph program (admission + execution)

#[test]
fn t4_graph_program() {
    in_big_stack(|| {
        let (node, key, dir) = open_node("graph");
        let mut rng = Rng::new(4);
        let mut f = Findings::default();
        let seeds: Vec<Vec<u8>> = vec![
            br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"RotL":[0,1]}},{"id":2,"op":{"Output":1}}]}"#.to_vec(),
            br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"ConstI64":7}},{"id":2,"op":{"Add":[0,1]}},{"id":3,"op":{"Select":{"cond":0,"if_true":1,"if_false":2}}},{"id":4,"op":{"Output":3}}]}"#.to_vec(),
            br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"Input":1}},{"id":2,"op":{"FusedARX":{"a":0,"b":1,"d":0,"m":1,"rot":3}}},{"id":3,"op":{"Output":2}}]}"#.to_vec(),
            b"{\"x\":\"\xff\",\"nodes\":[]}".to_vec(),
        ];
        for _ in 0..iters() {
            let program = if rng.chance(10) {
                let n = rng.below(200);
                rng.bytes(n)
            } else {
                let base = rng.pick(&seeds).clone();
                mutate(&mut rng, &base)
            };
            let tx = signed_tx(&node, &key, program.clone());
            if let Some(m) = guard(|| {
                let _ = tx.validate_static_dag();
            }) {
                f.add("validate_static_dag (admission)", m, &program);
            }
            if let Some(m) = guard(|| {
                let mut state = node.csmt.clone();
                let _ = StateTransitionEngine::execute_transaction_in_block_sync(&mut state, &tx, node.address, 1, 1_700_000_000, CHAIN, None);
            }) {
                f.add("execute_transaction_in_block_sync", m, &program);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        f.finish("t4_graph_program");
    });
}

// ---------------------------------------------------------------- T5: transaction JSON

#[test]
fn t5_tx_json() {
    in_big_stack(|| {
        let (node, key, dir) = open_node("txjson");
        let mut rng = Rng::new(5);
        let mut f = Findings::default();
        let seeds = vec![
            signed_tx(&node, &key, vec![]).to_bytes(),
            signed_tx(&node, &key, br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"Output":0}}]}"#.to_vec()).to_bytes(),
            signed_tx(&node, &key, b"set_governance:0x00".to_vec()).to_bytes(),
        ];
        for _ in 0..iters() {
            let base = rng.pick(&seeds).clone();
            let bytes = mutate(&mut rng, &base);
            if let Some(m) = guard(|| {
                if let Ok(tx) = Transaction::from_bytes(&bytes) {
                    let _ = tx.tx_hash();
                    let _ = tx.verify_signature();
                    let _ = tx.validate_static_dag();
                }
            }) {
                f.add("Transaction::from_bytes + checks", m, &bytes);
            }
            let acct_len = rng.below(120);
            let acct = rng.bytes(acct_len);
            if let Some(m) = guard(|| {
                let _ = Account::from_bytes(&acct);
            }) {
                f.add("Account::from_bytes", m, &acct);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        f.finish("t5_tx_json");
    });
}

// ---------------------------------------------------------------- T6: P2P payload JSON

#[test]
fn t6_p2p_json() {
    in_big_stack(|| {
        let (node, key, dir) = open_node("p2p");
        let mut rng = Rng::new(6);
        let mut f = Findings::default();
        let tx = signed_tx(&node, &key, vec![]);
        let seeds: Vec<Vec<u8>> = vec![
            P2PPayload::Ping { nonce: 7 },
            P2PPayload::Pong { nonce: 7, height: 9 },
            P2PPayload::NewTransaction(tx.clone()),
            P2PPayload::SyncRequest(SyncRequest::new(1, 50)),
            P2PPayload::AddrHint { ip: "10.0.0.1".to_string() },
            P2PPayload::TmProposalRequest { height: 5, round: 0, missing: "ab".repeat(32) },
            P2PPayload::TmProposalTxs { height: 5, round: 0, txs: vec![tx] },
        ]
        .iter()
        .map(|p| serde_json::to_vec(p).unwrap())
        .collect();
        for _ in 0..iters() {
            let base = rng.pick(&seeds).clone();
            let bytes = mutate(&mut rng, &base);
            if let Some(m) = guard(|| {
                if let Ok(p) = serde_json::from_slice::<P2PPayload>(&bytes) {
                    let _ = p.msg_type();
                    let _ = p.type_name();
                    match p {
                        P2PPayload::NewTransaction(t) => {
                            let _ = t.verify_signature();
                            let _ = t.validate_static_dag();
                            let _ = t.tx_hash();
                        }
                        P2PPayload::TmProposalRequest { missing, .. } => {
                            let _ = decode_hashes(&missing);
                        }
                        P2PPayload::TmProposalTxs { txs, .. } => {
                            let _ = Block::compute_tx_root(&txs);
                            for t in txs.iter().take(4) {
                                let _ = t.verify_signature();
                                let _ = t.validate_static_dag();
                            }
                        }
                        P2PPayload::BlockCommit(b) | P2PPayload::BlockProposal(b) => {
                            let _ = Block::compute_tx_root(&b.transactions);
                            let _ = b.hash();
                        }
                        _ => {}
                    }
                }
            }) {
                f.add("P2PPayload JSON decode + handlers", m, &bytes);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        f.finish("t6_p2p_json");
    });
}

// ---------------------------------------------------------------- T7: RPC methods

fn rand_string(rng: &mut Rng) -> String {
    let pieces: [&str; 10] = ["0x", "a", "f", "0", "é", "日", "🙂", "z", "00", " "];
    let mut s = String::new();
    if rng.chance(2) {
        s.push_str("0x");
    }
    for _ in 0..rng.below(160) {
        s.push_str(if rng.chance(8) { *rng.pick(&pieces) } else { *rng.pick(&["a", "b", "1", "7", "f"]) });
    }
    s
}

fn rand_value(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth > 2 { 6 } else { 8 }) {
        0 => Value::Null,
        1 => json!(rand_string(rng)),
        2 => json!(*rng.pick(&EDGE_U64)),
        3 => json!(rng.next() as i64),
        4 => json!(format!("0x{:x}", rng.pick(&EDGE_U64))),
        5 => json!(rng.chance(2)),
        6 => Value::Array((0..rng.below(4)).map(|_| rand_value(rng, depth + 1)).collect()),
        _ => {
            let mut m = serde_json::Map::new();
            for k in ["from", "to", "data", "value", "gas", "topics", "address", "fromBlock", "toBlock"] {
                if rng.chance(2) {
                    m.insert(k.to_string(), rand_value(rng, depth + 1));
                }
            }
            Value::Object(m)
        }
    }
}

#[test]
fn t7_rpc_methods() {
    in_big_stack(|| {
        let (node, _key, dir) = open_node("rpc");
        let shared = Arc::new(tokio::sync::RwLock::new(node));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut rng = Rng::new(7);
        let mut f = Findings::default();
        let methods = [
            "eth_sendRawTransaction", "vera_sendRawTransaction", "eth_getBalance", "eth_getTransactionCount",
            "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash", "eth_getTransactionReceipt",
            "eth_getLogs", "eth_getCode", "eth_getStorageAt", "eth_call", "eth_estimateGas", "vera_getBalance",
            "vera_getRecentBlocks", "vera_getSecurityIncidents", "web3_clientVersion", "net_version",
        ];
        for _ in 0..iters().min(20_000) {
            let method = rng.pick(&methods).to_string();
            let mut params = if rng.chance(3) { rand_value(&mut rng, 0) } else { Value::Array((0..rng.below(4)).map(|_| rand_value(&mut rng, 0)).collect()) };
            // keep eth_call / eth_estimateGas bounded here: the missing gas cap is a separate item
            if method == "eth_call" || method == "eth_estimateGas" {
                if let Some(Value::Object(m)) = params.get_mut(0) {
                    m.insert("gas".to_string(), json!("0x30d40"));
                }
            }
            let desc = format!("{} {}", method, params.to_string().chars().take(160).collect::<String>());
            let req = RpcRequest { jsonrpc: "2.0".to_string(), id: json!(1), method, params };
            let shared2 = shared.clone();
            let res = guard(|| {
                let out = rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), RpcHandler::handle(&shared2, req)).await });
                if out.is_err() {
                    panic!("RPC call did not finish in 5 s");
                }
            });
            if let Some(m) = res {
                f.add("RpcHandler::handle", m, desc.as_bytes());
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        f.finish("t7_rpc_methods");
    });
}
