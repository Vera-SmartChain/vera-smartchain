//! Measurement (ignored): how long RPC_GAS_CAP of gas takes for costly kinds of work,
//! and how long a state copy takes. Run in release.
use std::time::Instant;
use vera_blockchain::account::Account;
use vera_blockchain::csmt::CSMT;

/// JUMPDEST <body> PUSH1 0 JUMP, with `setup` run once before the loop.
fn looping(setup: &[u8], body: &[u8]) -> Vec<u8> {
    let mut c = setup.to_vec();
    let start = c.len() as u8;
    c.push(0x5b);
    c.extend_from_slice(body);
    c.extend_from_slice(&[0x60, start, 0x56]);
    c
}

/// STATICCALL(gas, precompile, 0, in_len, 0, 32) POP
fn call_pre(pre: u8, in_len: u16) -> Vec<u8> {
    let [h, l] = in_len.to_be_bytes();
    vec![0x60, 0, 0x60, 0, 0x61, h, l, 0x60, 0, 0x60, pre, 0x5a, 0xfa, 0x50]
}

/// MSTORE(offset, 32-byte word)
fn store(offset: u16, word: [u8; 32]) -> Vec<u8> {
    let mut c = vec![0x7f];
    c.extend_from_slice(&word);
    let [h, l] = offset.to_be_bytes();
    c.extend_from_slice(&[0x61, h, l, 0x52]);
    c
}

fn num(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn hex32(s: &str) -> [u8; 32] {
    let mut w = [0u8; 32];
    w.copy_from_slice(&hex::decode(format!("{s:0>64}")).unwrap());
    w
}

#[test]
#[ignore]
fn measure_gas_cap() {
    let cap = vera_blockchain::rpc::RPC_GAS_CAP;
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("plain jump loop".into(), looping(&[], &[])),
        ("keccak 32 B".into(), looping(&[], &[0x60, 32, 0x60, 0, 0x20, 0x50])),
        ("keccak 64 KiB".into(), looping(&[], &[0x62, 1, 0, 0, 0x60, 0, 0x20, 0x50])),
        ("memory expansion 3 MiB".into(), looping(&[], &[0x60, 1, 0x62, 0x30, 0, 0, 0x52])),
        ("MCOPY/CODECOPY 64 KiB".into(), looping(&[], &[0x62, 1, 0, 0, 0x60, 0, 0x60, 0, 0x39])),
        ("EXP big exponent".into(), looping(&[], &[0x60, 0, 0x19, 0x60, 3, 0x0a, 0x50])),
        ("SLOAD same slot".into(), looping(&[], &[0x60, 0, 0x54, 0x50])),
    ];
    // ecrecover with a well-formed signature input
    let mut s = store(0, hex32("18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c"));
    s.extend(store(32, num(28)));
    s.extend(store(64, hex32("73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f")));
    s.extend(store(96, hex32("eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549")));
    cases.push(("ecrecover".into(), looping(&s, &call_pre(1, 128))));
    for len in [32u16, 4096] {
        cases.push((format!("sha256 {len} B"), looping(&[], &call_pre(2, len))));
        cases.push((format!("ripemd {len} B"), looping(&[], &call_pre(3, len))));
    }
    // modexp: base/exp/mod lengths, all bytes 0xff in base, exponent and modulus
    for (blen, elen, mlen) in [(32u64, 32u64, 32u64), (1, 32, 32), (256, 32, 256), (1024, 1, 1024), (8, 512, 8)] {
        let mut s = store(0, num(blen));
        s.extend(store(32, num(elen)));
        s.extend(store(64, num(mlen)));
        let total = blen + elen + mlen;
        for i in 0..total.div_ceil(32) {
            s.extend(store(96 + (i * 32) as u16, [0xff; 32]));
        }
        // the loop start must fit PUSH1: put the setup behind a 2-byte jump target
        let mut c = s;
        let start = c.len() as u16;
        c.push(0x5b);
        c.extend(call_pre(5, (96 + total) as u16));
        let [h, l] = start.to_be_bytes();
        c.extend_from_slice(&[0x61, h, l, 0x56]);
        cases.push((format!("modexp {blen}/{elen}/{mlen}"), c));
    }
    // bn128: points at infinity and the generator
    let mut g = store(0, num(1));
    g.extend(store(32, num(2)));
    g.extend(store(64, num(1)));
    g.extend(store(96, num(2)));
    cases.push(("bn128 add".into(), looping(&g, &call_pre(6, 128))));
    let mut m = store(0, num(1));
    m.extend(store(32, num(2)));
    m.extend(store(64, [0x2f; 32]));
    cases.push(("bn128 mul".into(), looping(&m, &call_pre(7, 96))));
    // pairing of (G1, G2) pairs
    let g2 = [
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    ];
    let mut p = Vec::new();
    for pair in 0u16..2 {
        let at = pair * 192;
        p.extend(store(at, num(1)));
        p.extend(store(at + 32, num(2)));
        for (i, v) in g2.iter().enumerate() {
            p.extend(store(at + 64 + i as u16 * 32, hex32(v)));
        }
    }
    let mut c = p;
    let start = c.len() as u16;
    c.push(0x5b);
    c.extend(call_pre(8, 384));
    let [h, l] = start.to_be_bytes();
    c.extend_from_slice(&[0x61, h, l, 0x56]);
    cases.push(("bn128 pairing x2".into(), c));
    // blake2f with many rounds: gas = rounds
    let mut b = store(0, {
        let mut w = [0u8; 32];
        w[..4].copy_from_slice(&1_000_000u32.to_be_bytes());
        w
    });
    b.extend(store(192, [0u8; 32]));
    let start = b.len() as u8;
    b.push(0x5b);
    b.extend(call_pre(9, 213));
    b.extend_from_slice(&[0x60, start, 0x56]);
    cases.push(("blake2f 1M rounds".into(), b));

    let from = [1u8; 32];
    let run = |code: Vec<u8>, gas: u64| {
        let mut state = CSMT::new();
        state.insert(from, Account::new(10u128.pow(24)).to_bytes());
        vera_blockchain::evm::execute_evm(&mut state, from, None, 0, code, gas, 1_000_000_000, 0, 1, 1, 83721, true)
    };
    // control: every precompile call used below must succeed once, or its timing means nothing
    for (name, code) in &cases {
        if let Some(at) = code.windows(2).position(|w| w == [0xfa, 0x50]) {
            let jumpdest = code[..at].iter().rposition(|b| *b == 0x5b).unwrap();
            let mut once = code[..at + 1].to_vec();
            once[jumpdest] = 0x5b;
            once.extend_from_slice(&[0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3]); // return the flag
            let ok = run(once, 20_000_000).map(|o| o.success && o.output.last() == Some(&1)).unwrap_or(false);
            println!("MEASURE control {name:<24} call succeeds: {ok}");
        }
    }
    for (name, code) in cases {
        let mut state = CSMT::new();
        state.insert(from, Account::new(10u128.pow(24)).to_bytes());
        let t = Instant::now();
        let r = vera_blockchain::evm::execute_evm(&mut state, from, None, 0, code, cap, 1_000_000_000, 0, 1, 1, 83721, true);
        let (used, why) = match &r {
            Ok(o) => (o.gas_used, if o.success { "ok".to_string() } else { format!("{:?}", o.revert_reason) }),
            Err(e) => (0, e.clone()),
        };
        println!("MEASURE {name:<24} {:>8.0} ms  gas_used {used:>10}  {why:.60}", t.elapsed().as_secs_f64() * 1000.0);
    }
    for n in [10_000u64, 100_000] {
        let mut state = CSMT::new();
        for i in 0..n {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&i.to_be_bytes());
            state.insert(k, Account::new(1).to_bytes());
        }
        let t = Instant::now();
        let copy = state.clone();
        println!("MEASURE state copy, {n} uncompacted entries {:.1} ms", t.elapsed().as_secs_f64() * 1000.0);
        drop(copy);
    }
}
