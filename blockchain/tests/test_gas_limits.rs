//! With the hardening rules: wallet calldata always reaches the contract, and a transaction
//! and a block have a gas ceiling. Local nodes, no network.

use k256::ecdsa::SigningKey as EvmKey;
use vera_blockchain::account::{keccak256, Account};
use vera_blockchain::csmt::CSMT;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::hardening::{MAX_BLOCK_EVM_GAS, MAX_BLOCK_GAS, MAX_TX_GAS};
use vera_blockchain::node::FullNode;
use vera_blockchain::state_transition::StateTransitionEngine;
use vera_blockchain::transaction::Transaction;

const CHAIN: u64 = 83721;
const GWEI: u64 = 1_000_000_000;
const FUNDS: u128 = 100_000_000_000_000_000_000;
const GRAPH: &[u8] = br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"Output":0}}]}"#;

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

fn contract(s: &mut CSMT, last: u8, code: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[12] = 0xaa;
    a[31] = last;
    let hash = vera_blockchain::chain_hash::hash256(code);
    s.insert(vera_blockchain::evm::CsmtDatabase::code_key(&hash), code.to_vec());
    let mut account = Account::new(0);
    account.code_hash = hash;
    s.insert(a, account.to_bytes());
    a
}

fn state(hardened: bool) -> CSMT {
    let mut s = CSMT::new();
    if hardened {
        vera_blockchain::hardening::activate_if_due(&mut s, 1, Some(1), vera_blockchain::chain_hash::hash256(b"vera-testnet-1"));
    }
    s
}

fn run(s: &mut CSMT, tx: &Transaction) -> Result<bool, String> {
    StateTransitionEngine::execute_transaction_in_block_sync(s, tx, [9u8; 32], 1, 1_700_000_000, CHAIN, None).map(|r| r.success)
}

fn balance(s: &CSMT, a: &[u8; 32]) -> u128 {
    s.get(a).and_then(|b| Account::from_bytes(b).ok()).map_or(0, |x| x.balance)
}

#[test]
fn graph_shaped_calldata_does_not_skip_the_contract() {
    let evm = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let native_sender = vera_blockchain::chain_hash::hash256(&ed.verifying_key().to_bytes());
    for hardened in [false, true] {
        // a contract that refuses everything
        let mut s = state(hardened);
        let refusing = contract(&mut s, 1, &[0x60, 0, 0x60, 0, 0xfd]);
        let wallet = wallet_tx(&evm, 0, GWEI, 100_000, Some(refusing), 1_000, GRAPH);
        s.insert(wallet.sender, Account::new(FUNDS).to_bytes());
        s.insert(native_sender, Account::new(FUNDS).to_bytes());
        let ok = run(&mut s, &wallet).unwrap();
        assert_eq!((ok, balance(&s, &refusing)), if hardened { (false, 0) } else { (true, 1_000) }, "wallet, hardened {hardened}");
        let native = Transaction::new("vera-testnet-1", &ed, 0, Some(refusing), 5, 100_000, GWEI, GRAPH.to_vec());
        assert_eq!(run(&mut s, &native).unwrap(), !hardened, "native graph into a contract, hardened {hardened}");
        // a graph sent to an ordinary account still works
        let plain = Transaction::new("vera-testnet-1", &ed, 1, Some([3u8; 32]), 5, 100_000, GWEI, GRAPH.to_vec());
        assert!(run(&mut s, &plain).unwrap());
    }
}

#[test]
fn a_transaction_has_a_gas_ceiling() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let sender = vera_blockchain::chain_hash::hash256(&ed.verifying_key().to_bytes());
    for hardened in [false, true] {
        let mut s = state(hardened);
        s.insert(sender, Account::new(FUNDS).to_bytes());
        let tx = Transaction::new("vera-testnet-1", &ed, 0, Some([3u8; 32]), 1, MAX_TX_GAS + 1, GWEI, vec![]);
        assert_eq!(run(&mut s, &tx).is_err(), hardened);
    }
}

#[tokio::test]
async fn a_block_has_a_gas_ceiling() {
    let (mut cfg, key) = GenesisConfig::default_testnet();
    cfg.hardening_activation_height = Some(1);
    let base = std::env::temp_dir().join(format!("vera_gas_{}", rand::random::<u64>()));
    let mut proposer = FullNode::load_or_init(base.join("p"), &cfg, Some(key)).unwrap();
    let mut follower = FullNode::load_or_init(base.join("f"), &cfg, None).unwrap();
    let stop = contract(&mut proposer.csmt, 2, &[0]);
    contract(&mut follower.csmt, 2, &[0]);
    let each = MAX_TX_GAS;
    let fit = (MAX_BLOCK_EVM_GAS / each) as usize;
    let txs: Vec<Transaction> = (0..fit as u8 + 2)
        .map(|i| wallet_tx(&EvmKey::from_slice(&[i + 1; 32]).unwrap(), 0, GWEI, each, Some(stop), 0, &[]))
        .collect();
    for tx in &txs {
        for n in [&mut proposer, &mut follower] {
            n.csmt.insert(tx.sender, Account::new(FUNDS).to_bytes());
        }
        proposer.submit_transaction(tx.clone()).unwrap();
    }
    // a proposer that ignores the ceiling builds a block the others refuse
    let mut greedy = proposer.build_proposal().await.unwrap();
    assert_eq!(greedy.transactions.len(), fit);
    greedy.transactions = txs.clone();
    greedy.header.tx_root = vera_blockchain::block::Block::compute_tx_root(&greedy.transactions);
    let refused = follower.validate_proposal(&greedy).await.unwrap_err();
    assert!(refused.contains("gas"), "{refused}");
    // the honest one is accepted and the rest wait for the next block
    let block = proposer.propose_and_commit_block().await.unwrap();
    assert_eq!(block.transactions.len(), fit);
    follower.apply_block(block).await.unwrap();
    assert_eq!(proposer.mempool.len(), 2);
    assert_eq!(proposer.propose_and_commit_block().await.unwrap().transactions.len(), 2);
    assert!(MAX_BLOCK_GAS > MAX_BLOCK_EVM_GAS);
    let _ = std::fs::remove_dir_all(base);
}

/// Signed transactions for the multi-node activation test (e2e/mixed_versions.py).
#[test]
#[ignore]
fn write_traffic_for_the_activation_test() {
    let out = std::env::var("VERA_TRAFFIC").expect("VERA_TRAFFIC");
    let keys: Vec<EvmKey> = (1u8..=4).map(|i| EvmKey::from_slice(&[i + 40; 32]).unwrap()).collect();
    let price = 500 * GWEI; // above the registry fee rules' minimum on the test network
    let hex20 = |a: &[u8; 32]| format!("0x{}", hex::encode(&a[12..]));
    let raw = |t: &Transaction| format!("0x{}", hex::encode(t.raw_evm.as_ref().unwrap()));
    // init code returning a contract that writes 1 into slot 0 when called
    let init = hex::decode("6006600c60003960066000f3600160005500").unwrap();
    let deploy = wallet_tx(&keys[0], 0, price, 200_000, None, 0, &init);
    let mut preimage = vec![0xd6, 0x94];
    preimage.extend_from_slice(&deploy.sender[12..]);
    preimage.push(0x80);
    let mut contract = [0u8; 32];
    contract[12..].copy_from_slice(&keccak256(&preimage)[12..]);
    let call = wallet_tx(&keys[0], 1, price, 200_000, Some(contract), 1_000, GRAPH);
    let mut plain = [0u8; 32];
    plain[31] = 3;
    let heavy: Vec<String> = keys[1..].iter().map(|k| raw(&wallet_tx(k, 0, price, MAX_TX_GAS, Some(plain), 7, &[]))).collect();
    let over = wallet_tx(&keys[1], 1, price, MAX_TX_GAS + 1, Some(plain), 7, &[]);
    let ed = ed25519_dalek::SigningKey::from_bytes(&[31u8; 32]);
    let native_sender = vera_blockchain::chain_hash::hash256(&ed.verifying_key().to_bytes());
    let graph = Transaction::new("vera-testnet-1", &ed, 0, Some(plain), 5, 100_000, price, GRAPH.to_vec());
    let mut accounts: Vec<String> = keys.iter().map(|k| hex20(&wallet_tx(k, 0, price, 21_000, Some(plain), 0, &[]).sender)).collect();
    accounts.push(format!("0x{}", hex::encode(native_sender)));
    let json = serde_json::json!({
        "accounts": accounts, "contract": hex20(&contract), "wallets": accounts[..4],
        "deploy": raw(&deploy), "graph_call": raw(&call), "heavy": heavy, "over": raw(&over),
        "native_graph": hex::encode(graph.to_bytes()), "native_sender": format!("0x{}", hex::encode(native_sender)),
    });
    std::fs::write(out, json.to_string()).unwrap();
}
