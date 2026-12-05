//! A lying validator against full consensus drivers: four validators (the smallest set
//! that tolerates one), one of which runs as two instances with the same key that see
//! different halves of the network and propose different blocks ("twins"), plus tampered
//! copies of messages and random loss between everyone. The three honest validators must
//! keep deciding, and never decide different blocks at one height.
//! In process, no network. Run time grows with HEIGHTS (env BYZ_HEIGHTS, BYZ_SEED).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};
use vera_blockchain::account::{address_to_hex, Account};
use vera_blockchain::consensus::VoteType;
use vera_blockchain::genesis::{GenesisConfig, GenesisValidator};
use vera_blockchain::node::FullNode;
use vera_blockchain::p2p::{P2PPayload, PeerManager, FEATURE_PEER_DISCOVERY, FEATURE_TENDERMINT};
use vera_blockchain::tm_driver::{TmDriver, TmTimeout};
use vera_blockchain::transaction::Transaction;

const HONEST: usize = 3;
const TWIN_A: usize = 3;
const TWIN_B: usize = 4;

struct Instance {
    node: Arc<RwLock<FullNode>>,
    driver: TmDriver,
    pm: Arc<Mutex<PeerManager>>,
    out: mpsc::Receiver<P2PPayload>,
    timers: mpsc::Receiver<TmTimeout>,
    dir: std::path::PathBuf,
    behind_since: Option<Instant>,
}

fn next(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

/// Copies of a message altered after signing: none may be accepted.
fn tampered(msg: &P2PPayload, r: u64) -> Option<P2PPayload> {
    Some(match msg.clone() {
        P2PPayload::TmVote(mut v) => {
            match r % 4 {
                0 => v.block_hash[0] ^= 1,
                1 => v.round += 1,
                2 => v.height += 1,
                _ => v.vote_type = if v.vote_type == VoteType::PreVote { VoteType::PreCommit } else { VoteType::PreVote },
            }
            P2PPayload::TmVote(v)
        }
        P2PPayload::TmProposal(mut p) => {
            match r % 4 {
                0 => p.block.header.state_root[0] ^= 1,
                1 => p.round += 1,
                2 => p.block.transactions.clear(),
                _ => p.valid_round = Some(0),
            }
            P2PPayload::TmProposal(p)
        }
        _ => return None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn honest_validators_agree_despite_a_lying_one() {
    let target: u64 = std::env::var("BYZ_HEIGHTS").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let mut seed: u64 = std::env::var("BYZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let (mut cfg, first) = GenesisConfig::default_testnet();
    let mut keys = vec![first];
    for s in [21u8, 22, 23] {
        let key = ed25519_dalek::SigningKey::from_bytes(&[s; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let address = address_to_hex(&vera_blockchain::chain_hash::hash256(&pubkey));
        cfg.validator_allowlist.push(address.clone());
        cfg.initial_validators.push(GenesisValidator { address, stake: "32000000000000000000".into(), public_key: hex::encode(pubkey) });
        keys.push(key);
    }
    cfg.validator_count = 4;
    cfg.max_missed_blocks = 1_000_000;
    cfg.tendermint_activation_height = Some(1);
    let user = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let user_addr = vera_blockchain::chain_hash::hash256(&user.verifying_key().to_bytes());
    cfg.initial_accounts.push(vera_blockchain::genesis::GenesisAccount {
        address: address_to_hex(&user_addr), balance: "1000000000000000000000".to_string(),
    });

    // The liar (both twins) holds the fourth key.
    let key_of = |i: usize| keys[i.min(HONEST)].clone();
    let mut net = Vec::new();
    for i in 0..5 {
        let dir = std::env::temp_dir().join(format!("vera_byz_{}_{}", i, rand::random::<u64>()));
        let node = FullNode::load_or_init(&dir, &cfg, Some(key_of(i))).unwrap();
        let (timer_tx, timers) = mpsc::channel(1024);
        let driver = TmDriver::new(&cfg.chain_id, Some(key_of(i)), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let mut pm = PeerManager::new(&cfg.chain_id, Arc::new(ed25519_dalek::SigningKey::from_bytes(&[40 + i as u8; 32])), vec![]);
        // One fake peer that collects everything this instance sends out.
        let addr: std::net::SocketAddr = format!("127.0.0.{}:1", 50 + i).parse().unwrap();
        let (tx, out) = mpsc::channel(4096);
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        std::mem::forget(cancelled);
        pm.add_peer(addr, [200 + i as u8; 32], 0, true, tx, cancel, i as u64);
        pm.set_features(&addr, FEATURE_TENDERMINT | FEATURE_PEER_DISCOVERY);
        net.push(Instance { node: Arc::new(RwLock::new(node)), driver, pm: Arc::new(Mutex::new(pm)), out, timers, dir, behind_since: None });
    }

    // Everything sent for the current heights, to deliver (and later re-deliver by gossip).
    let mut proposals: HashMap<(u64, u64), (HashSet<[u8; 32]>, HashSet<[u8; 32]>)> = HashMap::new();
    let (mut delivered, mut forged, mut lagged) = (0u64, 0u64, 0u64);
    let started = Instant::now();
    loop {
        let mut heights = Vec::new();
        for i in 0..5 {
            heights.push(net[i].node.read().await.height);
        }
        let low = heights[..HONEST].iter().copied().min().unwrap();
        let high = heights[..HONEST].iter().copied().max().unwrap();
        if low >= target {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(60 + 20 * target), "no progress: heights {heights:?} (seed {seed})");

        for i in 0..5 {
            // A transaction waiting, different for each twin so their blocks differ.
            {
                let mut n = net[i].node.write().await;
                if n.mempool.is_empty() {
                    let nonce = n.csmt.get(&user_addr).map_or(0, |b| Account::from_bytes(b).unwrap().nonce);
                    let to = [if i == TWIN_B { 9u8 } else { 3 }; 32];
                    let _ = n.submit_transaction(Transaction::new(&cfg.chain_id, &user, nonce, Some(to), 1, 21_000, 1_000_000_000, vec![]));
                }
            }
            // Block sync, for an instance left behind for a while.
            if heights[i] < high {
                let since = *net[i].behind_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_millis(1500) {
                    let ahead = (0..HONEST).max_by_key(|&j| heights[j]).unwrap();
                    let block = net[ahead].node.read().await.storage.load_block(heights[i] + 1).unwrap().unwrap();
                    net[i].node.write().await.apply_block(block).await.expect("a decided block applies on every node");
                    net[i].behind_since = None;
                    lagged += 1;
                }
            } else {
                net[i].behind_since = None;
            }
            let x = &mut net[i];
            x.driver.tick(&x.node, &x.pm).await;
            while let Ok(t) = x.timers.try_recv() {
                x.driver.on_timeout(&x.node, &x.pm, t).await;
            }
        }

        // Deliver. Honest instances reach everyone; each twin reaches only its side
        // (twin A: honest 0 and 1; twin B: honest 2), and hears only that side.
        let mut queue = Vec::new();
        for i in 0..5 {
            while let Ok(msg) = net[i].out.try_recv() {
                if let P2PPayload::TmProposal(p) = &msg {
                    if i >= HONEST && p.proposer_pubkey == keys[HONEST].verifying_key().to_bytes() {
                        let e = proposals.entry((p.height, p.round)).or_default();
                        if i == TWIN_A { e.0.insert(p.block.hash()) } else { e.1.insert(p.block.hash()) };
                    }
                }
                queue.push((i, msg));
            }
        }
        for (from, msg) in queue {
            for to in 0..5 {
                let side = |twin: usize, other: usize| if twin == TWIN_A { other < 2 } else { other == 2 };
                let linked = match (from >= HONEST, to >= HONEST) {
                    (false, false) => from != to,
                    (true, false) => side(from, to),
                    (false, true) => side(to, from),
                    (true, true) => false,
                };
                let r = next(&mut seed);
                if !linked || r % 10 == 0 {
                    continue;
                }
                let peer = Some(format!("127.0.0.{}:1", 50 + from).parse().unwrap());
                let x = &mut net[to];
                if from >= HONEST && r % 7 == 1 {
                    if let Some(bad) = tampered(&msg, r >> 8) {
                        forged += 1;
                        x.driver.on_message(&x.node, &x.pm, bad, peer).await;
                    }
                }
                x.driver.on_message(&x.node, &x.pm, msg.clone(), peer).await;
                delivered += 1;
            }
        }

        // Agreement, checked as the chain grows.
        for h in 1..=low {
            let mut seen = HashSet::new();
            for j in 0..HONEST {
                seen.insert(net[j].node.read().await.storage.load_block(h).unwrap().unwrap().hash());
            }
            assert_eq!(seen.len(), 1, "FORK at height {h} (seed {seed})");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let split = proposals.values().filter(|(a, b)| !a.is_empty() && !b.is_empty() && a.is_disjoint(b)).count();
    println!("heights {target}: {delivered} messages delivered, {forged} tampered copies, {split} rounds with two different proposals from the liar, {lagged} blocks synced, {:.0}s", started.elapsed().as_secs_f64());
    assert!(forged > 0, "the tampering never happened");
    for x in net {
        let _ = std::fs::remove_dir_all(x.dir);
    }
}
