//! With the hardening rules, a transaction runs only on the chain it was signed for.
//! Local state only.

use k256::ecdsa::SigningKey as EvmKey;
use vera_blockchain::account::{keccak256, Account};
use vera_blockchain::csmt::CSMT;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::state_transition::{apply_next_block_activations, StateTransitionEngine};
use vera_blockchain::transaction::Transaction;

const TESTNET_EVM: u64 = 83721;
const OTHER_EVM: u64 = 9_999_001;
const OTHER: &str = "vera-elsewhere-1";
const FUNDS: u128 = 100_000_000_000_000_000_000;
const GWEI: u64 = 1_000_000_000;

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
fn num(n: u128) -> Vec<u8> {
    let b: Vec<u8> = n.to_be_bytes().iter().skip_while(|&&x| x == 0).cloned().collect();
    rlp_bytes(&b)
}
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let p = items.concat();
    let mut v = rlp_head(0xc0, p.len());
    v.extend(p);
    v
}

/// A wallet transfer signed for `signed_for`, carried with the chain label `label`.
fn wallet_tx(signed_for: u64, label: &str) -> Transaction {
    let key = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let body = vec![num(0), num(GWEI as u128), num(21_000), rlp_bytes(&[0x22; 20]), num(1_000), rlp_bytes(&[])];
    let mut signing = body.clone();
    signing.extend([num(signed_for as u128), num(0), num(0)]);
    let (sig, rec) = key.sign_prehash_recoverable(&keccak256(&rlp_list(&signing))).unwrap();
    let s = sig.to_bytes();
    let mut full = body;
    full.push(num((signed_for * 2 + 35 + rec.to_byte() as u64) as u128));
    full.push(rlp_bytes(&s[..32].iter().skip_while(|&&x| x == 0).cloned().collect::<Vec<_>>()));
    full.push(rlp_bytes(&s[32..].iter().skip_while(|&&x| x == 0).cloned().collect::<Vec<_>>()));
    let raw = rlp_list(&full);
    let r = vera_blockchain::rpc::parse_and_recover_evm_tx(&raw, signed_for).unwrap();
    Transaction {
        chain_id: label.into(),
        public_key: [0u8; 32],
        sender: r.from,
        nonce: r.nonce,
        to: Some(r.to),
        amount: r.value,
        gas_limit: r.gas_limit,
        gas_price: r.gas_price,
        program: r.data.clone(),
        witness: None,
        signature: [0u8; 64],
        raw_evm: Some(raw),
    }
}

fn native_tx(chain: &str) -> Transaction {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    Transaction::new(chain, &key, 0, Some([3u8; 32]), 1_000, 50_000, GWEI, vec![])
}

/// Whether `tx` is applied by chain (`chain`, `evm`) with the hardening rules.
fn runs(chain: &str, evm: u64, tx: &Transaction) -> bool {
    let mut cfg: GenesisConfig = GenesisConfig::default_testnet().0;
    cfg.chain_id = chain.into();
    cfg.hardening_activation_height = Some(1);
    let mut s = CSMT::new();
    apply_next_block_activations(&mut s, 1, 1_700_000_000, &cfg.fork_heights());
    s.insert(tx.sender, Account::new(FUNDS).to_bytes());
    StateTransitionEngine::execute_transaction_in_block_sync(&mut s, tx, [9u8; 32], 1, 1_700_000_000, evm, None)
        .map_or(false, |r| r.success)
}

#[test]
fn own_transactions_run() {
    assert!(runs("vera-testnet-1", TESTNET_EVM, &native_tx("vera-testnet-1")));
    assert!(runs("vera-testnet-1", TESTNET_EVM, &wallet_tx(TESTNET_EVM, "vera-testnet-1")));
    assert!(runs(OTHER, OTHER_EVM, &native_tx(OTHER)));
    assert!(runs(OTHER, OTHER_EVM, &wallet_tx(OTHER_EVM, &OTHER_EVM.to_string())));
}

#[test]
fn another_chains_transactions_do_not() {
    let replayed = [
        ("testnet native", native_tx("vera-testnet-1")),
        ("testnet wallet", wallet_tx(TESTNET_EVM, "vera-testnet-1")),
        ("testnet wallet, relabelled", wallet_tx(TESTNET_EVM, OTHER)),
    ];
    for (name, tx) in &replayed {
        assert!(!runs(OTHER, OTHER_EVM, tx), "{name} ran on another chain");
    }
    assert!(!runs("vera-testnet-1", TESTNET_EVM, &native_tx(OTHER)));
    assert!(!runs("vera-testnet-1", TESTNET_EVM, &wallet_tx(OTHER_EVM, &OTHER_EVM.to_string())));
}
