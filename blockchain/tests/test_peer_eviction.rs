//! Known validators get in even when strangers hold every slot open to them, wherever they
//! connect from. Loopback only.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
mod common;
use common::from;
use vera_blockchain::p2p::transport::Connected;
use vera_blockchain::p2p::{P2PService, PeerAnnounce, MAX_TOTAL_PEERS};

async fn handshake(s: TcpStream, key: &SigningKey) -> Option<Connected> {
    common::join(s, key, 1).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_validator_gets_in_from_an_address_nobody_announced() {
    let (event_tx, rx) = mpsc::channel(1024);
    std::mem::forget(rx);
    let (service, pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(1)));
    let addr = Arc::new(service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();

    // Strangers from a dozen addresses take every slot open to them.
    let mut held = Vec::new();
    for i in 10..22 {
        for _ in 0..4 {
            let s = from(&format!("127.0.0.{i}"), addr).await;
            if let Some(s) = handshake(s, &SigningKey::generate(&mut OsRng)).await {
                held.push(s);
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!("strangers connected: {}", held.len());

    // A validator whose announce we hold, connecting from another address (NAT, new IP).
    let validator = SigningKey::generate(&mut OsRng);
    let announce = PeerAnnounce::new("vera-testnet-1", "10.0.0.5:26656".parse().unwrap(), &validator);
    assert!(pm.lock().await.store_announce(announce, "10.0.0.5:26656".parse().unwrap()));
    let s = from("127.0.0.30", addr).await;
    let held_validator = handshake(s, &validator).await;
    let admitted = held_validator.is_some();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let pm = pm.lock().await;
    let connected = pm.peers.values().any(|p| p.info.node_pubkey == validator.verifying_key().to_bytes());
    println!("validator admitted: {admitted}, registered: {connected}, peers: {}", pm.peers.len());
    assert!(admitted && connected, "the validator was kept out by strangers");
    assert!(pm.peers.len() <= MAX_TOTAL_PEERS);
}

fn fill(pm: &mut vera_blockchain::p2p::PeerManager, n: usize, ip: impl Fn(usize) -> String) {
    for i in 0..n {
        let (tx, rx) = mpsc::channel(1);
        std::mem::forget(rx);
        let (cancel, _) = tokio::sync::watch::channel(false);
        let mut pk = [0u8; 32];
        pk[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        pm.add_peer(ip(i).parse().unwrap(), pk, 1, false, tx, cancel, i as u64);
    }
}

#[test]
fn eviction_and_misbehaviour_scores() {
    use vera_blockchain::p2p::{PeerManager, BAN_SCORE, MAX_PEERS_PER_NETGROUP, RESERVED_PEER_SLOTS};
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec!["9.9.9.9:26656".parse().unwrap()]);
    let strangers = MAX_TOTAL_PEERS - RESERVED_PEER_SLOTS;
    fill(&mut pm, strangers, |i| format!("{}.{}.0.1:5000", 20 + i / 4, i % 4));
    // A stranger finds no room and no misbehaving or crowding peer to displace.
    assert!(pm.admit_identified(&"200.1.0.1:1".parse().unwrap(), &[0xAA; 32], false).is_err());
    // A validator from an unknown address, a seed, and a peer we dial all get in.
    pm.validator_keys.insert([0xBB; 32]);
    assert!(pm.admit_identified(&"201.1.0.1:1".parse().unwrap(), &[0xBB; 32], false).is_ok());
    assert!(pm.admit_identified(&"9.9.9.9:2".parse().unwrap(), &[0xCC; 32], false).is_ok());
    assert!(pm.admit_identified(&"202.1.0.1:1".parse().unwrap(), &[0xDD; 32], true).is_ok());
    // Misbehaviour: the scored peer is the first displaced, and at BAN_SCORE it is banned.
    let bad: std::net::SocketAddr = "21.1.0.1:5000".parse().unwrap();
    assert!(!pm.penalize(&bad, None, BAN_SCORE / 2, "test"));
    assert!(pm.admit_identified(&"203.1.0.1:1".parse().unwrap(), &[0xEE; 32], false).is_ok());
    assert!(!pm.peers.contains_key(&bad), "the misbehaving peer made room");
    // A connected stranger reaching BAN_SCORE is banned ...
    let worse: std::net::SocketAddr = "22.1.0.1:5000".parse().unwrap();
    assert!(pm.peers.contains_key(&worse));
    assert!(pm.penalize(&worse, None, BAN_SCORE, "test"));
    assert!(pm.check_admission(&worse).is_err(), "banned");
    // ... but points for a connection that never identified itself never ban its address
    // (it may be shared with a validator connecting from an address it did not announce).
    assert!(!pm.penalize(&bad, None, 10 * BAN_SCORE, "test"));
    assert!(pm.check_admission(&bad).is_ok(), "not banned for unidentified handshakes");
    // A protected peer is only disconnected, never banned.
    let seed: std::net::SocketAddr = "9.9.9.9:26656".parse().unwrap();
    let (tx, rx) = mpsc::channel(1);
    std::mem::forget(rx);
    let (cancel, _) = tokio::sync::watch::channel(false);
    pm.add_peer(seed, [0xCC; 32], 1, true, tx, cancel, 999);
    assert!(pm.penalize(&seed, None, BAN_SCORE, "test"));
    assert!(pm.check_admission(&seed).is_ok());
    // One network group cannot take every slot open to unknown addresses.
    let mut pm2 = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![]);
    fill(&mut pm2, MAX_PEERS_PER_NETGROUP, |i| format!("30.30.{}.1:5000", i));
    assert!(pm2.admit_identified(&"30.30.200.1:1".parse().unwrap(), &[0x11; 32], false).is_err());
    assert!(pm2.admit_identified(&"31.30.200.1:1".parse().unwrap(), &[0x12; 32], false).is_ok());
    // ... but a validator from that crowded group still gets in.
    pm2.validator_keys.insert([0x13; 32]);
    assert!(pm2.check_admission(&"30.30.201.1:1".parse().unwrap()).is_ok());
    assert!(pm2.admit_identified(&"30.30.201.1:1".parse().unwrap(), &[0x13; 32], false).is_ok());
}

fn connect_peer(pm: &mut vera_blockchain::p2p::PeerManager, addr: &str, key: [u8; 32], outbound: bool, id: u64) -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = mpsc::channel(1);
    std::mem::forget(rx);
    let (cancel, cancelled) = tokio::sync::watch::channel(false);
    pm.add_peer(addr.parse().unwrap(), key, 1, outbound, tx, cancel, id);
    cancelled
}

/// Which of two connections of one key stays depends only on who started them, so both
/// ends decide alike whatever order they saw them in.
#[test]
fn of_two_sessions_with_one_key_both_ends_keep_the_same() {
    use vera_blockchain::p2p::PeerManager;
    let (a, b) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    let (low, high) = if a.verifying_key().to_bytes() < b.verifying_key().to_bytes() { (a, b) } else { (b, a) };
    for (own, other) in [(&low, &high), (&high, &low)] {
        let other_key = other.verifying_key().to_bytes();
        let own_is_low = own.verifying_key().to_bytes() < other_key;
        for first_outbound in [true, false] {
            let mut pm = PeerManager::new("vera-testnet-1", Arc::new(own.clone()), vec![]);
            let first = connect_peer(&mut pm, "10.0.0.5:1000", other_key, first_outbound, 1);
            // the connection started by the lower key: ours if we are it, theirs otherwise
            let wins = !first_outbound == own_is_low;
            let second: SocketAddr = "10.0.0.5:2000".parse().unwrap();
            let admitted = pm.admit_identified(&second, &other_key, !first_outbound);
            assert_eq!(admitted.is_ok(), !first_outbound == own_is_low, "crossed dials");
            assert!(!*first.borrow(), "nothing is dropped before the new one is registered");
            if wins {
                connect_peer(&mut pm, "10.0.0.5:2000", other_key, !first_outbound, 2);
                assert!(*first.borrow());
            }
            assert_eq!(pm.peers.len(), 1);
        }
        // the same side dialing again replaces its old connection, from any address
        for outbound in [true, false] {
            let mut pm = PeerManager::new("vera-testnet-1", Arc::new(own.clone()), vec![]);
            let _first = connect_peer(&mut pm, "10.0.0.5:1000", other_key, outbound, 1);
            assert!(pm.admit_identified(&"10.7.7.7:1".parse().unwrap(), &other_key, outbound).is_ok());
        }
    }
}

/// The channel proves the key, so a validator is protected from whatever address.
#[test]
fn a_validator_key_protects_its_session() {
    use vera_blockchain::p2p::PeerManager;
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![]);
    let addr: SocketAddr = "10.7.7.7:1".parse().unwrap();
    assert!(!pm.is_protected(&addr, &[5; 32], false));
    pm.validator_keys.insert([5; 32]);
    assert!(pm.is_protected(&addr, &[5; 32], false));
}

/// Announces of keys that left the active set, or that went stale, protect nothing.
#[test]
fn old_announces_protect_nothing() {
    use vera_blockchain::p2p::PeerManager;
    let v = SigningKey::generate(&mut OsRng);
    let vpk = v.verifying_key().to_bytes();
    let ip: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![]);
    pm.validator_keys.insert(vpk);
    pm.store_announce(PeerAnnounce::new("vera-testnet-1", "10.0.0.5:26656".parse().unwrap(), &v), "10.0.0.5:26656".parse().unwrap());
    assert!(pm.is_known(&ip) && pm.is_validator_key(&vpk));
    // Left the active set.
    pm.validator_keys = std::iter::once([1u8; 32]).collect();
    assert!(!pm.is_known(&ip) && !pm.is_validator_key(&vpk));
    pm.prune_discovered();
    assert!(pm.discovered.is_empty());
    // Stale announce (signed long ago).
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![]);
    let mut old = PeerAnnounce::new("vera-testnet-1", "10.0.0.5:26656".parse().unwrap(), &v);
    old.timestamp -= 10 * 24 * 3600;
    pm.store_announce(old, "10.0.0.5:26656".parse().unwrap());
    assert!(!pm.is_known(&ip) && !pm.is_validator_key(&vpk));
}

/// A validator connecting from an address it did not announce is not the peer dropped to
/// make room for another connection.
#[test]
fn a_validator_from_an_unannounced_address_is_not_evicted() {
    use vera_blockchain::p2p::PeerManager;
    let seed: SocketAddr = "9.9.9.9:26656".parse().unwrap();
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![seed]);
    // Strangers of one network group fill every slot; the validator is the newest of them.
    fill(&mut pm, MAX_TOTAL_PEERS - 1, |i| format!("20.1.{}.1:5000", i));
    pm.validator_keys.insert([0xBB; 32]);
    let v = "20.1.200.1:5000";
    let _cancel = connect_peer(&mut pm, v, [0xBB; 32], false, 999);
    pm.peers.get_mut(&v.parse().unwrap()).unwrap().info.connected_at = u64::MAX;
    assert!(pm.admit_identified(&"9.9.9.9:2".parse().unwrap(), &[0xCC; 32], false).is_ok(), "the seed gets in");
    assert!(pm.peers.contains_key(&v.parse().unwrap()), "the validator was dropped to make room");
}
