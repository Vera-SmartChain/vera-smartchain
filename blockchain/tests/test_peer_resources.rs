//! Strangers must not take every peer slot, steer our announced address or fill memory
//! with queued transactions. Loopback only.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
mod common;
use vera_blockchain::p2p::transport::Connected;
use vera_blockchain::p2p::{P2PPayload, P2PService, PeerManager, MAX_TOTAL_PEERS};
use vera_blockchain::transaction::Transaction;

#[test]
fn strangers_leave_room_for_seeds() {
    use vera_blockchain::p2p::RESERVED_PEER_SLOTS;
    // The slot decision is taken once the peer is identified (check_admission before the
    // handshake, admit_identified after it), as the P2P service does, so that a validator
    // connecting from an unannounced address is not refused by its IP alone.
    let seed: SocketAddr = "10.9.9.9:26656".parse().unwrap();
    let mut pm = PeerManager::new("vera-testnet-1", Arc::new(SigningKey::generate(&mut OsRng)), vec![seed]);
    let mut held = Vec::new();
    let mut accepted = 0;
    // Strangers from one network group, then from many groups.
    let addrs = (0..MAX_TOTAL_PEERS as u32 + 10).map(|i| format!("10.1.{}.{}:5000", i / 250, i % 250 + 1))
        .chain((0..MAX_TOTAL_PEERS as u32 + 10).map(|i| format!("{}.{}.0.1:5000", 20 + i / 200, i % 200)));
    for (i, a) in addrs.enumerate() {
        let addr: SocketAddr = a.parse().unwrap();
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&(i as u32).to_le_bytes());
        if pm.check_admission(&addr).is_ok() && pm.admit_identified(&addr, &key, false).is_ok() {
            let (tx, rx) = mpsc::channel(1);
            let (cancel, cancel_rx) = tokio::sync::watch::channel(false);
            held.push((rx, cancel_rx));
            pm.add_peer(addr, key, 1, false, tx, cancel, i as u64);
            accepted += 1;
        }
    }
    // Some admissions displace a peer of the crowded group, so count who holds a slot.
    pm.peers.retain(|_, h| !*h.cancel_tx.borrow());
    println!("strangers admitted: {accepted}, holding slots: {} of {MAX_TOTAL_PEERS}", pm.peers.len());
    assert!(pm.peers.len() <= MAX_TOTAL_PEERS - RESERVED_PEER_SLOTS, "strangers took reserved slots");
    assert!(pm.check_admission(&seed).is_ok(), "a seed must still get in");
    assert!(pm.admit_identified(&seed, &[0xFE; 32], false).is_ok(), "a seed must still get in");
}

async fn server(events: usize) -> (SocketAddr, vera_blockchain::p2p::SharedPeerManager, mpsc::Receiver<Transaction>) {
    let (event_tx, rx) = mpsc::channel(events);
    std::mem::forget(rx);
    let (mut service, pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(1)));
    let (tx_tx, tx_rx) = mpsc::channel(20_000);
    service.tx_event_tx = Some(tx_tx);
    let addr = Arc::new(service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();
    (addr, pm, tx_rx)
}

async fn connect(addr: SocketAddr) -> Connected {
    common::connect(addr, &SigningKey::generate(&mut OsRng), 1).await
}

#[tokio::test]
async fn strangers_do_not_outvote_a_trusted_address_report() {
    let (addr, pm, _rx) = server(64).await;
    pm.lock().await.record_observed_ip("198.51.100.1".parse().unwrap(), true);
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = connect(addr).await;
        s.writer.send(&P2PPayload::AddrHint { ip: "203.0.113.7".into() }).await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pm.lock().await.best_observed_ip(), Some("198.51.100.1".parse().unwrap()));
}

/// A validator that nobody it knows has reached still learns its address.
#[tokio::test]
async fn with_nothing_better_an_inbound_report_is_used() {
    let (addr, pm, _rx) = server(64).await;
    let mut s = connect(addr).await;
    s.writer.send(&P2PPayload::AddrHint { ip: "203.0.113.7".into() }).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pm.lock().await.best_observed_ip(), Some("203.0.113.7".parse().unwrap()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_gossip_transactions_are_bounded_in_bytes() {
    let (addr, _pm, mut rx) = server(64).await;
    let mut s = connect(addr).await;
    // drain what the server sends us, so it keeps the connection
    let key = SigningKey::generate(&mut OsRng);
    for nonce in 0..300u64 {
        let tx = Transaction::new("vera-testnet-1", &key, nonce, None, 0, 30_000, 1, vec![7u8; 120_000]);
        s.writer.send(&P2PPayload::NewTransaction(tx)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (mut count, mut bytes) = (0usize, 0usize);
    while let Ok(tx) = rx.try_recv() {
        count += 1;
        bytes += tx.program.len();
    }
    println!("queued with nobody reading: {count} transactions, {} MiB of programs", bytes / (1 << 20));
    assert!(count > 0 && bytes <= 16 * 1024 * 1024, "{count} transactions, {bytes} bytes queued");
}

/// Copies of one transaction that differ only in the unsigned witness are one message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_differing_in_unsigned_data_are_queued_once_and_the_count_returns_to_zero() {
    let (event_tx, rx) = mpsc::channel(64);
    std::mem::forget(rx);
    let (mut service, _pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(1)));
    let (tx_tx, mut queued) = mpsc::channel(20_000);
    service.tx_event_tx = Some(tx_tx);
    let counter = Arc::clone(&service.tx_queue_bytes);
    let addr = Arc::new(service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut s = connect(addr).await;
    let key = SigningKey::generate(&mut OsRng);
    let tx = Transaction::new("vera-testnet-1", &key, 0, None, 0, 30_000, 1, vec![7u8; 1_000]);
    for pad in 0..20usize {
        let mut copy = tx.clone();
        copy.witness = Some(vera_blockchain::csmt::MerkleProof {
            key: [0; 32], value_hash: None, siblings: vec![(false, [9; 32]); pad], non_existence_leaf: None,
        });
        s.writer.send(&P2PPayload::NewTransaction(copy)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    let mut got = Vec::new();
    while let Ok(t) = queued.try_recv() {
        vera_blockchain::p2p::dequeued(&counter, &t);
        got.push(t);
    }
    assert_eq!(got.len(), 1, "one transaction, whatever travels beside it");
    assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 0);
}
