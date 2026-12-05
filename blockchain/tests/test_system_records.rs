//! A transaction on the EVM path must never replace the validator set record.
//! Local state only.

use k256::ecdsa::SigningKey as EvmKey;
use vera_blockchain::account::{keccak256, Account, VALIDATOR_SET_CSMT_KEY};
use vera_blockchain::consensus::ValidatorSet;
use vera_blockchain::csmt::CSMT;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::state_transition::StateTransitionEngine;
use vera_blockchain::transaction::Transaction;

const CHAIN: u64 = 83721;
#[allow(dead_code)]
const FUNDS: u128 = 100_000_000_000_000_000_000;
const GWEI: u64 = 1_000_000_000;

fn addr(last: u8) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[12] = 0xaa;
    a[31] = last;
    a
}

fn balance(s: &CSMT, a: &[u8; 32]) -> u128 {
    s.get(a).and_then(|b| Account::from_bytes(b).ok()).map_or(0, |x| x.balance)
}

fn supply(s: &CSMT) -> u128 {
    s.to_key_values().iter().filter_map(|(_, v)| Account::from_bytes(v).ok()).map(|a| a.balance).sum()
}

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


/// BALANCE(target) / EXTCODESIZE(target), result discarded.
fn reader_code(target: &[u8; 32], opcode: u8) -> Vec<u8> {
    let mut c = vec![0x73];
    c.extend_from_slice(&target[12..]);
    c.extend_from_slice(&[opcode, 0x50, 0x00]);
    c
}

/// STATICCALL / DELEGATECALL (no value) or CALLCODE into the target, result discarded;
/// EXTCODEHASH; EXTCODECOPY of one byte.
fn other_code(target: &[u8; 32], opcode: u8) -> Vec<u8> {
    let mut c = Vec::new();
    match opcode {
        0xfa | 0xf4 => c.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]),
        0xf2 => c.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]),
        0x3c => c.extend_from_slice(&[0x60, 1, 0x60, 0, 0x60, 0]),
        _ => {}
    }
    c.push(0x73);
    c.extend_from_slice(&target[12..]);
    match opcode {
        0xfa | 0xf4 | 0xf2 => c.extend_from_slice(&[0x5a, opcode, 0x00]),
        0x3c => c.extend_from_slice(&[0x3c, 0x00]),
        op => c.extend_from_slice(&[op, 0x50, 0x00]),
    }
    c
}

/// PUSH-only runtime code: CALL(target, value = callvalue) or SELFDESTRUCT(target).
fn caller_code(target: &[u8; 32], selfdestruct: bool) -> Vec<u8> {
    let mut c = Vec::new();
    if selfdestruct {
        c.push(0x73);
        c.extend_from_slice(&target[12..]);
        c.push(0xff);
    } else {
        c.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x34, 0x73]);
        c.extend_from_slice(&target[12..]);
        c.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    }
    c
}

#[test]
fn evm_transactions_keep_the_validator_set() {
    let (cfg, _) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_sysrec_{}", rand::random::<u64>()));
    let node = FullNode::load_or_init(&dir, &cfg, None).unwrap();
    let key = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let helper = addr(0x61);
    let probe = wallet_tx(&key, 0, GWEI, 21_000, Some(addr(1)), 0, &[]);
    let mut broken = Vec::new();
    let cases: [(&str, Option<u8>, u128); 13] = [
        ("wallet transfer with value", None, 1),
        ("wallet transfer, value 0", None, 0),
        ("contract CALL with value", Some(0u8), 1),
        ("contract CALL, value 0", Some(0u8), 0),
        ("contract SELFDESTRUCT with value", Some(1u8), 1),
        ("contract SELFDESTRUCT, value 0", Some(1u8), 0),
        ("contract reads its BALANCE", Some(0x31u8), 0),
        ("contract reads its EXTCODESIZE", Some(0x3bu8), 0),
        ("contract reads its EXTCODEHASH", Some(0x3fu8), 0),
        ("contract copies its code", Some(0x3cu8), 0),
        ("contract STATICCALL", Some(0xfau8), 0),
        ("contract DELEGATECALL", Some(0xf4u8), 0),
        ("contract CALLCODE", Some(0xf2u8), 0),
    ];
    for (name, contract, value) in cases {
        let mut s: CSMT = node.csmt.clone();
        s.insert(probe.sender, Account::new(FUNDS).to_bytes());
        let before = s.get(&VALIDATOR_SET_CSMT_KEY).unwrap().clone();
        let to = match contract {
            None => VALIDATOR_SET_CSMT_KEY,
            Some(kind) => {
                let code = match kind {
                    0 | 1 => caller_code(&VALIDATOR_SET_CSMT_KEY, kind == 1),
                    op @ (0x31 | 0x3b) => reader_code(&VALIDATOR_SET_CSMT_KEY, op),
                    op => other_code(&VALIDATOR_SET_CSMT_KEY, op),
                };
                let h = vera_blockchain::chain_hash::hash256(&code);
                s.insert(vera_blockchain::evm::CsmtDatabase::code_key(&h), code);
                let mut a = Account::new(0);
                a.code_hash = h;
                s.insert(helper, a.to_bytes());
                helper
            }
        };
        let tx = wallet_tx(&key, 0, GWEI, 200_000, Some(to), value, &[]);
        let r = StateTransitionEngine::execute_transaction_in_block_sync(&mut s, &tx, addr(9), 1, 1_700_000_000, CHAIN, None);
        let after = s.get(&VALIDATOR_SET_CSMT_KEY).unwrap();
        let intact = ValidatorSet::from_bytes(after).is_ok() && *after == before;
        let outcome = match r {
            Ok(rc) => format!("accepted, success={}", rc.success),
            Err(e) => format!("refused: {e}"),
        };
        println!("{name}: {outcome} | validator set intact={intact} ({} -> {} bytes)", before.len(), after.len());
        if !intact {
            broken.push(name);
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    assert!(broken.is_empty(), "validator set replaced by: {broken:?}");
}

/// Same transaction through a full local node: admission, then the blocks that follow.
#[tokio::test]
async fn node_keeps_producing_blocks_after_such_a_transaction() {
    let (cfg, val_key) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_sysrec_node_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(val_key)).unwrap();
    let key = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let tx = wallet_tx(&key, 0, GWEI, 21_000, Some(VALIDATOR_SET_CSMT_KEY), 0, &[]);
    node.csmt.insert(tx.sender, Account::new(FUNDS).to_bytes());
    let admitted = node.submit_transaction(tx);
    println!("admission: {:?}", admitted.as_ref().map(|_| "accepted").map_err(|e| e.to_string()));
    assert!(admitted.is_err(), "admission accepted it");
    // the chain goes on with a good transaction, and the record stays readable
    let other = EvmKey::from_slice(&[11u8; 32]).unwrap();
    for nonce in 0..3 {
        let good = wallet_tx(&other, nonce, GWEI, 21_000, Some(addr(1)), 1, &[]);
        if nonce == 0 {
            node.csmt.insert(good.sender, Account::new(FUNDS).to_bytes());
        }
        node.submit_transaction(good).unwrap();
        let block = node.propose_and_commit_block().await.unwrap();
        println!("block {} with {} tx committed", block.header.height, block.transactions.len());
        assert_eq!((block.header.height, block.transactions.len()), (nonce + 1, 1));
        assert!(node.csmt.get(&VALIDATOR_SET_CSMT_KEY).and_then(|b| ValidatorSet::from_bytes(b).ok()).is_some());
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A block that carries such a transaction (built by a node without the rule) is refused by
/// validation, and a proposer with the rule leaves it out of the blocks it builds.
#[tokio::test]
async fn blocks_with_such_a_transaction_are_not_produced_or_accepted() {
    use vera_blockchain::block::{Block, BlockHeader};
    let (mut cfg, _) = GenesisConfig::default_testnet();
    let key = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let bad = wallet_tx(&key, 0, GWEI, 21_000, Some(VALIDATOR_SET_CSMT_KEY), 0, &[]);
    let mut funded = cfg.initial_accounts[0].clone();
    funded.address = format!("0x{}", hex::encode(bad.sender));
    cfg.initial_accounts.push(funded);
    let dir = std::env::temp_dir().join(format!("vera_sysrec_block_{}", rand::random::<u64>()));
    let node = FullNode::load_or_init(&dir, &cfg, None).unwrap();
    let header = BlockHeader { height: 1, prev_hash: node.latest_block_hash, timestamp: 1_900_000_000, state_root: [0; 32], tx_root: [0; 32], receipts_root: [0; 32], proposer: addr(9), last_commit_hash: [0; 32] };

    let mut block = Block::new(header.clone(), vec![bad.clone()], Vec::new());
    block.header.tx_root = Block::compute_tx_root(&block.transactions);
    let mut s = node.csmt.clone();
    let verdict = StateTransitionEngine::validate_block_strict(&mut s, &block, CHAIN, Some(1)).await;
    println!("validation of a block carrying it: {:?}", verdict.as_ref().map(|_| "accepted"));
    assert!(verdict.is_err());

    let mut built = Block::new(header, vec![bad], Vec::new());
    let mut s = node.csmt.clone();
    StateTransitionEngine::execute_block(&mut s, &mut built, CHAIN, Some(1)).await.unwrap();
    println!("block built with it as candidate: {} transaction(s)", built.transactions.len());
    assert!(built.transactions.is_empty());
    assert!(ValidatorSet::from_bytes(s.get(&VALIDATOR_SET_CSMT_KEY).unwrap()).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

/// A contract that reaches the record only in some states passes admission and is refused
/// later: it must leave the mempool and not hold back other transactions.
#[tokio::test]
async fn a_conditionally_refused_transaction_leaves_the_mempool() {
    let (cfg, val_key) = GenesisConfig::default_testnet();
    let dir = std::env::temp_dir().join(format!("vera_sysrec_cond_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(val_key)).unwrap();
    // if storage[0] != 0 { BALANCE(record) }
    let mut code = vec![0x60, 0, 0x54, 0x15, 0x60, 30, 0x57, 0x73];
    code.extend_from_slice(&VALIDATOR_SET_CSMT_KEY[12..]);
    code.extend_from_slice(&[0x31, 0x50]);
    assert_eq!(code.len(), 30);
    code.extend_from_slice(&[0x5b, 0x00]);
    let contract = addr(0x62);
    let h = vera_blockchain::chain_hash::hash256(&code);
    node.csmt.insert(vera_blockchain::evm::CsmtDatabase::code_key(&h), code);
    let mut account = Account::new(0);
    account.code_hash = h;
    node.csmt.insert(contract, account.to_bytes());
    let slot = vera_blockchain::evm::CsmtDatabase::storage_slot_key(&contract, &[0; 32]);

    let (k1, k2) = (EvmKey::from_slice(&[9u8; 32]).unwrap(), EvmKey::from_slice(&[11u8; 32]).unwrap());
    let conditional = wallet_tx(&k1, 0, GWEI, 100_000, Some(contract), 0, &[]);
    node.csmt.insert(conditional.sender, Account::new(FUNDS).to_bytes());
    node.submit_transaction(conditional.clone()).expect("admitted while the condition is off");
    node.csmt.insert(slot, [1u8; 32].to_vec()); // the condition turns on

    // alone in the mempool: no block, and the prune removes it
    assert!(node.build_proposal().await.is_err());
    node.prune_mempool();
    assert!(node.mempool.is_empty(), "still pending after the prune");

    // next to a good transaction: the block carries only the good one
    node.csmt.insert(slot, [0u8; 32].to_vec());
    node.submit_transaction(conditional).unwrap();
    node.csmt.insert(slot, [1u8; 32].to_vec());
    let good = wallet_tx(&k2, 0, GWEI, 21_000, Some(addr(1)), 1, &[]);
    node.csmt.insert(good.sender, Account::new(FUNDS).to_bytes());
    node.submit_transaction(good.clone()).unwrap();
    let block = node.build_proposal().await.unwrap();
    assert_eq!(block.transactions.iter().map(|t| t.tx_hash()).collect::<Vec<_>>(), vec![good.tx_hash()]);
    assert!(node.full_prune_due(), "the build asks for a prune");
    node.prune_mempool();
    assert_eq!(node.mempool.len(), 1, "only the good one stays pending");
    assert!(ValidatorSet::from_bytes(node.csmt.get(&VALIDATOR_SET_CSMT_KEY).unwrap()).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}
