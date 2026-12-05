//! Copying the state (done under the node's write lock by every admission) must not cost in
//! proportion to the accounts changed since the last compaction: a compaction is skipped
//! while any copy is alive (an RPC call, a block being validated), so that set can grow.

use std::time::{Duration, Instant};
use vera_blockchain::account::Account;
use vera_blockchain::csmt::CSMT;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;
use vera_blockchain::transaction::Transaction;

fn key(i: u64) -> [u8; 32] {
    vera_blockchain::chain_hash::hash256(&i.to_le_bytes())
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

#[test]
fn copies_are_cheap_and_independent() {
    let mut s = CSMT::new();
    for i in 0..300_000u64 {
        s.insert(key(i), Account::new(i as u128).to_bytes());
    }
    let times: Vec<Duration> = (0..21).map(|_| {
        let t = Instant::now();
        let c = s.clone();
        let d = t.elapsed();
        drop(c);
        d
    }).collect();
    let m = median(times);
    println!("copy of a state with 300000 uncompacted entries: {:?}", m);
    assert!(m < Duration::from_millis(2), "copy took {:?}", m);

    // independent both ways, same roots
    let root = s.root();
    let mut c = s.clone();
    c.insert(key(1), Account::new(7).to_bytes());
    c.insert(key(999_999), Account::new(8).to_bytes());
    assert_eq!(s.root(), root);
    assert_eq!(s.get(&key(1)), Some(&Account::new(1).to_bytes()));
    assert!(s.get(&key(999_999)).is_none());
    s.insert(key(2), Account::new(9).to_bytes());
    assert_eq!(c.get(&key(2)), Some(&Account::new(2).to_bytes()));
    assert_ne!(c.root(), s.root());
    let mut fresh = CSMT::new();
    for (k, v) in c.iter() {
        fresh.insert(*k, v.clone());
    }
    assert_eq!(fresh.root(), c.root(), "the copy is a complete state");
    // compaction once the copies are gone keeps the content
    drop(c);
    let before: Vec<_> = { let mut v: Vec<_> = s.iter().map(|(k, v)| (*k, v.clone())).collect(); v.sort(); v };
    let root_before = s.root();
    s.compact();
    let after: Vec<_> = { let mut v: Vec<_> = s.iter().map(|(k, v)| (*k, v.clone())).collect(); v.sort(); v };
    assert_eq!(before, after);
    assert_eq!(s.root(), root_before);
    assert_eq!(s.delta_entries().len(), 0, "folded into the shared base");
}

#[test]
fn admission_does_not_copy_the_uncompacted_state() {
    let (cfg, key0) = GenesisConfig::default_testnet();
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    let dir = std::env::temp_dir().join(format!("vera_clone_{}", rand::random::<u64>()));
    let mut node = FullNode::load_or_init(&dir, &cfg, Some(key0)).unwrap();
    node.csmt.insert(addr, Account::new(10u128.pow(21)).to_bytes());
    // Accounts changed since the last compaction (e.g. blocks applied while a copy was held).
    for i in 0..300_000u64 {
        node.csmt.insert(key(i), Account::new(1).to_bytes());
    }
    let times: Vec<Duration> = (0..11u64).map(|nonce| {
        let tx = Transaction::new(&cfg.chain_id, &user, nonce, Some([3u8; 32]), 1, 30_000, 1_000_000_000, vec![]);
        let t = Instant::now();
        node.submit_transaction(tx).unwrap();
        t.elapsed()
    }).collect();
    let m = median(times);
    println!("admission with 300000 uncompacted entries: {:?}", m);
    assert!(m < Duration::from_millis(5), "admission took {:?}", m);
    let _ = std::fs::remove_dir_all(dir);
}

/// Random inserts, compactions with and without live copies: contents, root, the changes
/// since the last compaction and the address index always match a plain model.
#[test]
fn layered_state_matches_a_plain_model() {
    use std::collections::{BTreeMap, HashMap};
    let mut s = CSMT::new();
    let mut model: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut since: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut held: Vec<(CSMT, BTreeMap<[u8; 32], Vec<u8>>)> = Vec::new();
    let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
    for step in 0..60_000u64 {
        let r = next();
        let k = key(r % 20_000);
        let v = Account::new((r >> 20) as u128).to_bytes();
        s.insert(k, v.clone());
        model.insert(k, v.clone());
        since.insert(k, v);
        match next() % 1000 {
            0..=3 => { held.push((s.clone(), model.clone())); }
            4..=6 => { held.clear(); }
            7..=12 => {
                assert_eq!(s.delta_entries(), since.iter().map(|(k, v)| (*k, v.clone())).collect::<Vec<_>>(), "step {step}");
                s.compact();
                since.clear();
            }
            _ => {}
        }
    }
    let check = |s: &CSMT, m: &BTreeMap<[u8; 32], Vec<u8>>| {
        let got: BTreeMap<_, _> = s.iter().map(|(k, v)| (*k, v.clone())).collect();
        assert_eq!(s.len(), got.len(), "each key once");
        assert_eq!(&got, m);
        let mut fresh = CSMT::new();
        for (k, v) in m {
            fresh.insert(*k, v.clone());
        }
        assert_eq!(s.root(), fresh.root());
        let mut by_suffix: HashMap<[u8; 20], usize> = HashMap::new();
        for k in m.keys() {
            *by_suffix.entry(k[12..].try_into().unwrap()).or_default() += 1;
        }
        for (suffix, n) in by_suffix.iter().take(200) {
            assert_eq!(s.keys_with_suffix20(suffix).len(), *n);
        }
    };
    check(&s, &model);
    for (c, m) in &held {
        check(c, m);
    }
    held.clear();
    s.compact();
    check(&s, &model);
    assert!(s.delta_entries().is_empty());
}
