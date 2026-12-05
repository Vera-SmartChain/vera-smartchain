//! With the hardening rules active, a transaction keeps the sum of all account balances,
//! and a native sender never spends from the 20-byte account that shares its address tail.
//! Local state only.

use k256::ecdsa::SigningKey as EvmKey;
use vera_blockchain::account::{keccak256, Account};
use vera_blockchain::csmt::CSMT;
use vera_blockchain::state_transition::{FeeBatch, StateTransitionEngine, BURN_ADDRESS, STABILITY_POOL_ADDRESS};
use vera_blockchain::transaction::Transaction;

const CHAIN: u64 = 83721;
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

fn hardened() -> CSMT {
    let mut s = CSMT::new();
    vera_blockchain::hardening::activate_if_due(&mut s, 1, Some(1), vera_blockchain::chain_hash::hash256(b"vera-testnet-1"));
    s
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

/// Runs one transaction (v1: shares credited per tx; v2: batched, as in a block).
fn run(name: &str, state: &mut CSMT, tx: &Transaction, v2: bool) -> i128 {
    let proposer = addr(9);
    let watched: [(&str, [u8; 32]); 6] = [
        ("sender", tx.sender),
        ("recipient", tx.to.unwrap_or(addr(0xee))),
        ("proposer", proposer),
        ("pool", STABILITY_POOL_ADDRESS),
        ("burn", BURN_ADDRESS),
        ("zero", [0u8; 32]),
    ];
    let before: Vec<u128> = watched.iter().map(|(_, a)| balance(state, a)).collect();
    let total0 = supply(state);
    let mut batch = FeeBatch::default();
    let r = StateTransitionEngine::execute_transaction_in_block_sync(
        state, tx, proposer, 1, 1_700_000_000, CHAIN, if v2 { Some(&mut batch) } else { None },
    );
    batch.flush(state).unwrap();
    let delta = supply(state) as i128 - total0 as i128;
    match r {
        Ok(rc) => {
            print!("{name} v{}: success={} gas_used={} price={} supply_delta={delta}", if v2 { 2 } else { 1 }, rc.success, rc.gas_used, tx.gas_price);
            for (i, (n, a)) in watched.iter().enumerate() {
                let d = balance(state, a) as i128 - before[i] as i128;
                if d != 0 {
                    print!(" {n}={d}");
                }
            }
            println!(" | gas_used*price={}", rc.gas_used as u128 * tx.gas_price as u128);
        }
        Err(e) => println!("{name}: refused: {e} supply_delta={delta}"),
    }
    delta
}

#[test]
fn supply_is_conserved_per_transaction() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let native_sender = vera_blockchain::chain_hash::hash256(&ed.verifying_key().to_bytes());
    let evm = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let probe = wallet_tx(&evm, 0, GWEI, 21_000, Some(addr(1)), 1, &[]);

    // contracts: runtime code stored directly in the state
    let reverting = addr(0x51);
    let invalid = addr(0x52);
    let ok = addr(0x53);
    let fresh = || {
        let mut s = hardened();
        s.insert(native_sender, Account::new(FUNDS).to_bytes());
        s.insert(probe.sender, Account::new(FUNDS).to_bytes());
        for (a, code) in [(reverting, vec![0x60, 0, 0x60, 0, 0xfd]), (invalid, vec![0xfe]), (ok, vec![0x60, 1, 0x60, 0, 0x55, 0])] {
            let h = vera_blockchain::chain_hash::hash256(&code);
            s.insert(vera_blockchain::evm::CsmtDatabase::code_key(&h), code);
            let mut acc = Account::new(0);
            acc.code_hash = h;
            s.insert(a, acc.to_bytes());
        }
        s
    };
    let native = |to: Option<[u8; 32]>, amount: u128, gas: u64, price: u64, program: &[u8]| {
        Transaction::new("vera-testnet-1", &ed, 0, to, amount, gas, price, program.to_vec())
    };
    let graph = br#"{"nodes":[{"id":0,"op":{"Input":0}},{"id":1,"op":{"Output":0}}]}"#;
    let cases: Vec<(&str, Transaction)> = vec![
        ("wallet transfer, 1 gwei", wallet_tx(&evm, 0, GWEI, 21_000, Some(addr(1)), 1_000, &[])),
        ("wallet transfer, 2 gwei", wallet_tx(&evm, 0, 2 * GWEI, 21_000, Some(addr(1)), 1_000, &[])),
        ("wallet contract call", wallet_tx(&evm, 0, GWEI, 100_000, Some(ok), 0, &[])),
        ("wallet deploy", wallet_tx(&evm, 0, GWEI, 200_000, None, 0, &[0x60, 0, 0x60, 0, 0xf3])),
        ("wallet call that reverts", wallet_tx(&evm, 0, GWEI, 100_000, Some(reverting), 0, &[])),
        ("wallet call, invalid opcode", wallet_tx(&evm, 0, GWEI, 100_000, Some(invalid), 0, &[])),
        ("native tx, EVM calldata", native(Some(addr(1)), 1_000, 100_000, 2 * GWEI, &[1, 2, 3, 4])),
        ("native tx, EVM calldata, price 1 wei", native(Some(addr(1)), 1_000, 100_000, 1, &[1, 2, 3, 4])),
        ("native tx, EVM calldata, price 0", native(Some(addr(1)), 1_000, 100_000, 0, &[1, 2, 3, 4])),
        ("control: native transfer", native(Some(addr(1)), 1_000, 50_000, 2 * GWEI, &[])),
        ("control: native graph", native(Some(addr(1)), 1_000, 50_000, 2 * GWEI, graph)),
    ];
    let mut broken = Vec::new();
    for (name, tx) in &cases {
        for v2 in [false, true] {
            let d = run(name, &mut fresh(), tx, v2);
            if d != 0 {
                broken.push(format!("{name} v{}: {d}", if v2 { 2 } else { 1 }));
            }
        }
    }
    assert!(broken.is_empty(), "supply changed in {} case(s):\n{}", broken.len(), broken.join("\n"));
}

/// A native sender cannot run the EVM: nothing leaves the short account, its own nonce is
/// used, and the same signed transaction cannot charge it again.
#[test]
fn a_native_sender_cannot_act_on_the_short_account() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let sender = vera_blockchain::chain_hash::hash256(&ed.verifying_key().to_bytes());
    let mut short = sender;
    short[..12].fill(0);
    let mut s = hardened();
    s.insert(sender, Account::new(FUNDS).to_bytes());
    s.insert(short, Account::new(FUNDS).to_bytes());
    let tx = Transaction::new("vera-testnet-1", &ed, 0, Some(addr(1)), 1_000, 100_000, 2 * GWEI, vec![1, 2, 3, 4]);
    let acc = |s: &CSMT, a: &[u8; 32]| Account::from_bytes(s.get(a).unwrap()).unwrap();
    assert_eq!(run("native, EVM calldata", &mut s, &tx, true), 0);
    assert_eq!((acc(&s, &short).balance, acc(&s, &short).nonce), (FUNDS, 0), "the short account is untouched");
    assert_eq!(balance(&s, &addr(1)), 0);
    let after = acc(&s, &sender);
    assert_eq!(after.nonce, 1);
    assert!(after.balance < FUNDS);
    assert_eq!(run("the same again", &mut s, &tx, true), 0);
    assert_eq!((acc(&s, &sender).balance, acc(&s, &sender).nonce), (after.balance, 1), "charged once");
}

/// Value really sent to the zero address stays there; only the duplicated fee is gone.
#[test]
fn value_sent_to_the_zero_address_arrives() {
    let evm = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let tx = wallet_tx(&evm, 0, GWEI, 21_000, Some([0u8; 32]), 1_000, &[]);
    let mut s = hardened();
    s.insert(tx.sender, Account::new(FUNDS).to_bytes());
    assert_eq!(run("to zero", &mut s, &tx, true), 0);
    assert_eq!(balance(&s, &[0u8; 32]), 1_000);
}

/// Without the switch, execution is what it was (history must replay identically).
#[test]
fn before_activation_nothing_changes() {
    let evm = EvmKey::from_slice(&[9u8; 32]).unwrap();
    let tx = wallet_tx(&evm, 0, GWEI, 21_000, Some(addr(1)), 1_000, &[]);
    let mut s = CSMT::new();
    s.insert(tx.sender, Account::new(FUNDS).to_bytes());
    assert_eq!(run("old rules", &mut s, &tx, true), 21_000 * GWEI as i128);
}
