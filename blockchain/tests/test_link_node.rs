//! VERA Link inside the node. Loopback only.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use vera_blockchain::p2p::link::{self, Initiator, LinkError, Network};
use vera_blockchain::p2p::transport::{dial, HandshakeError, Status};
use vera_blockchain::p2p::{
    HelloRate, P2PEvent, P2PPayload, P2PService, PeerAnnounce, SharedPeerManager, HELLO_BURST_PER_IP,
    HELLO_BURST_PER_NETGROUP,
};
use vera_blockchain::transaction::Transaction;

mod common;
use common::{connect, from, join, net};

struct Node {
    service: Arc<P2PService>,
    pm: SharedPeerManager,
    addr: SocketAddr,
    events: mpsc::Receiver<P2PEvent>,
    key: [u8; 32],
}

async fn node_with(key: SigningKey, genesis: [u8; 32]) -> Node {
    let (event_tx, events) = mpsc::channel(65_536);
    let public = key.verifying_key().to_bytes();
    let (mut service, pm) = P2PService::new("vera-testnet-1", key, vec![], event_tx, Arc::new(AtomicU64::new(7)));
    service.genesis = genesis;
    let service = Arc::new(service);
    let addr = Arc::clone(&service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();
    Node { service, pm, addr, events, key: public }
}

async fn node() -> Node {
    node_with(SigningKey::generate(&mut OsRng), [0; 32]).await
}

fn new_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

async fn sessions(n: &Node) -> Vec<([u8; 32], bool, u64)> {
    let pm = n.pm.lock().await;
    pm.peers.values().filter(|p| !*p.cancel_tx.borrow()).map(|p| (p.info.node_pubkey, p.info.is_outbound, p.conn_id)).collect()
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

async fn closed_within(s: &mut TcpStream, wait: Duration) -> bool {
    let mut b = [0u8; 256];
    tokio::time::timeout(wait, async {
        loop {
            match s.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_registered_before_the_status_of_the_peer() {
    let n = node().await;
    let key = new_key();
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    let (initiator, hello) = Initiator::start(&net(), None).unwrap();
    s.write_all(&hello).await.unwrap();
    let mut reply = [0u8; link::REPLY_LEN];
    s.read_exact(&mut reply).await.unwrap();
    let (finish, status, _pending) = initiator.finish(&key, &reply, &Status { height: 3, features: 0 }.encode()).unwrap();
    s.write_all(&finish).await.unwrap();
    settle().await;
    assert!(sessions(&n).await.is_empty(), "signed but not confirmed");
    s.write_all(&status).await.unwrap();
    settle().await;
    assert_eq!(sessions(&n).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unconfirmed_connection_does_not_replace_a_session() {
    let n = node().await;
    let key = new_key();
    let _held = connect(n.addr, &key, 1).await;
    settle().await;
    let before = sessions(&n).await;
    assert_eq!(before.len(), 1);
    // the same key negotiates again and stops before its status
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    let (initiator, hello) = Initiator::start(&net(), None).unwrap();
    s.write_all(&hello).await.unwrap();
    let mut reply = [0u8; link::REPLY_LEN];
    s.read_exact(&mut reply).await.unwrap();
    let (finish, ..) = initiator.finish(&key, &reply, &[0; 12]).unwrap();
    s.write_all(&finish).await.unwrap();
    settle().await;
    assert_eq!(sessions(&n).await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crossed_dials_end_in_one_stable_session() {
    for round in 0..12 {
        let a = node().await;
        let b = node().await;
        let (ra, rb) = tokio::join!(a.service.connect_to_seed(b.addr), b.service.connect_to_seed(a.addr));
        settle().await;
        let (sa, sb) = (sessions(&a).await, sessions(&b).await);
        assert_eq!((sa.len(), sb.len()), (1, 1), "round {round}: {ra:?} {rb:?}");
        assert_ne!(sa[0].1, sb[0].1, "both ends hold the same connection");
        assert_eq!(sa[0].1, a.key < b.key, "the one started by the lower key");
        // dialing again, as the maintenance loop does, changes nothing
        for _ in 0..3 {
            let _ = a.service.connect_to_seed(b.addr).await;
            let _ = b.service.connect_to_seed(a.addr).await;
        }
        settle().await;
        assert_eq!(sessions(&a).await, sa, "round {round}: replaced after settling");
        assert_eq!(sessions(&b).await, sb, "round {round}: replaced after settling");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_node_is_not_dialed_again() {
    let a = node().await;
    let b = node().await;
    assert!(a.service.connect_to_seed(b.addr).await.unwrap());
    settle().await;
    // b learned a's address and dials it once; the answer tells it the key is connected
    let first = b.service.connect_to_seed(a.addr).await;
    settle().await;
    let held = sessions(&b).await;
    assert_eq!(held.len(), 1, "{first:?}");
    assert!(matches!(b.service.connect_to_seed(a.addr).await, Ok(false)));
    settle().await;
    assert_eq!(sessions(&b).await, held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_node_replaces_its_old_session() {
    let n = node().await;
    let key = new_key();
    let _old = connect(n.addr, &key, 1).await;
    settle().await;
    let before = sessions(&n).await;
    let _new = connect(n.addr, &key, 2).await;
    settle().await;
    let after = sessions(&n).await;
    assert_eq!(after.len(), 1);
    assert_ne!(after[0].2, before[0].2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_forged_proofs_cost_points_and_none_bans() {
    let n = node().await;
    // another chain, another genesis: refused at the first message, no points
    for other in [Network { chain_id: "vera-mainnet".into(), ..net() }, Network { genesis: [1; 32], ..net() }] {
        let s = from("127.0.0.2", n.addr).await;
        let result = dial(s, &other, &new_key(), None, Status { height: 0, features: 0 }).await;
        assert!(matches!(result, Err(HandshakeError::Io(_))));
    }
    // a dialer expecting another key stops before revealing its own
    let s = from("127.0.0.2", n.addr).await;
    let result = dial(s, &net(), &new_key(), Some(new_key().verifying_key().to_bytes()), Status { height: 0, features: 0 }).await;
    assert_eq!(result.err(), Some(HandshakeError::Link(LinkError::UnexpectedKey)));
    settle().await;
    assert_eq!(n.pm.lock().await.score(&"127.0.0.2".parse().unwrap()), 0);

    // an unreadable third message
    let mut s = from("127.0.0.3", n.addr).await;
    let (_, hello) = Initiator::start(&net(), None).unwrap();
    s.write_all(&hello).await.unwrap();
    s.read_exact(&mut [0u8; link::REPLY_LEN]).await.unwrap();
    let mut junk = [0u8; link::FINISH_LEN];
    OsRng.fill_bytes(&mut junk);
    s.write_all(&junk).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(1)).await);
    let ip = "127.0.0.3".parse().unwrap();
    let mut pm = n.pm.lock().await;
    assert!(pm.score(&ip) > 0);
    assert!(pm.check_admission(&SocketAddr::new(ip, 1)).is_ok(), "scored, not banned");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_different_genesis_never_connects() {
    let a = node_with(new_key(), [1; 32]).await;
    let b = node_with(new_key(), [2; 32]).await;
    assert!(a.service.connect_to_seed(b.addr).await.is_err());
    settle().await;
    assert!(sessions(&a).await.is_empty() && sessions(&b).await.is_empty());
}

#[tokio::test]
async fn a_peer_on_the_previous_protocol_is_closed_at_once_and_not_scored() {
    let n = node().await;
    for _ in 0..3 {
        let mut s = from("127.0.0.4", n.addr).await;
        // the previous protocol starts with a four-byte frame length
        s.write_all(&[0, 0, 1, 0x40, 0x01]).await.unwrap();
        assert!(closed_within(&mut s, Duration::from_secs(1)).await);
    }
    assert_eq!(n.pm.lock().await.score(&"127.0.0.4".parse().unwrap()), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_handshake_ends_after_five_seconds_whatever_its_stage() {
    let n = node().await;
    let started = Instant::now();
    let mut silent = from("127.0.0.5", n.addr).await;
    let mut halfway = from("127.0.0.6", n.addr).await;
    let (_, hello) = Initiator::start(&net(), None).unwrap();
    halfway.write_all(&hello).await.unwrap();
    for s in [&mut silent, &mut halfway] {
        assert!(closed_within(s, Duration::from_secs(8)).await);
    }
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(7), "{elapsed:?}");
}

#[test]
fn handshakes_of_one_address_and_of_one_group_are_rationed() {
    let mut rate = HelloRate::default();
    let start = Instant::now();
    let one: std::net::IpAddr = "20.1.1.1".parse().unwrap();
    let allowed = (0..100).filter(|_| rate.allow(one, start)).count();
    assert_eq!(allowed, HELLO_BURST_PER_IP as usize);
    // the rest of the group gets what is left of the group's allowance, no more
    let others = (2..100).filter(|i| rate.allow(format!("20.1.{i}.1").parse().unwrap(), start)).count();
    assert_eq!(others, (HELLO_BURST_PER_NETGROUP - HELLO_BURST_PER_IP) as usize);
    assert!(rate.allow("21.1.1.1".parse().unwrap(), start), "another group is not affected");
    // and it refills
    assert!(rate.allow(one, start + Duration::from_secs(30)));
    // many addresses do not grow the table without limit, nor get a free pass when it is full
    let mut rate = HelloRate::default();
    let granted = (0..20_000u32)
        .filter(|i| rate.allow(std::net::IpAddr::from((0x1e00_0000u32 + (i << 16)).to_be_bytes()), start))
        .count();
    assert!(granted <= 4096, "{granted}");
}

/// Strangers hammer the listener with complete first messages; a validator at its
/// announced address still gets in, and the work done for them stays bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_handshakes_is_rationed_and_a_validator_still_gets_in() {
    let n = node().await;
    let validator = new_key();
    let announced: SocketAddr = "127.0.0.50:26656".parse().unwrap();
    assert!(n.pm.lock().await.store_announce(PeerAnnounce::new("vera-testnet-1", announced, &validator), announced));

    let answered = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let stop = Instant::now() + Duration::from_secs(3);
    let mut tasks = Vec::new();
    for i in 0..16u8 {
        let (addr, answered, sent) = (n.addr, Arc::clone(&answered), Arc::clone(&sent));
        tasks.push(tokio::spawn(async move {
            while Instant::now() < stop {
                let mut s = from(&format!("127.0.0.{}", 100 + i), addr).await;
                let (_, hello) = Initiator::start(&net(), None).unwrap();
                sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if s.write_all(&hello).await.is_ok()
                    && matches!(tokio::time::timeout(Duration::from_millis(500), s.read_exact(&mut [0u8; link::REPLY_LEN])).await, Ok(Ok(_)))
                {
                    answered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let started = Instant::now();
    let admitted = join(from("127.0.0.50", n.addr).await, &validator, 1).await;
    println!("validator handshake during the burst: {:?}", started.elapsed());
    assert!(admitted.is_some(), "the validator was kept out");
    for t in tasks {
        t.await.unwrap();
    }
    let (sent, answered) = (sent.load(std::sync::atomic::Ordering::Relaxed), answered.load(std::sync::atomic::Ordering::Relaxed));
    println!("{sent} first messages, {answered} answered");
    let ceiling = 16.0 * (HELLO_BURST_PER_IP + 3.0);
    assert!(sent > 500 && (answered as f64) <= ceiling, "{answered} of {sent} answered");
}

/// Both queues of a connection carry load in both directions: every frame opens, in the
/// order the writer sealed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_queues_under_load_keep_the_connection() {
    let n = node().await;
    let mut peer = connect(n.addr, &new_key(), 1).await;
    settle().await;
    let before = sessions(&n).await;
    let pm = Arc::clone(&n.pm);
    let producer = tokio::spawn(async move {
        for i in 0..3000u64 {
            let pm = pm.lock().await;
            for h in pm.peers.values() {
                let _ = h.tx.try_send(P2PPayload::Ping { nonce: 1_000_000 + i });
                if let Some(prio) = &h.prio_tx {
                    let _ = prio.try_send(P2PPayload::TmProposalRequest { height: i, round: 0, missing: String::new() });
                }
            }
            drop(pm);
            if i % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    let key = new_key();
    let writer = tokio::spawn(async move {
        for nonce in 0..2000u64 {
            let tx = Transaction::new("vera-testnet-1", &key, nonce, None, 0, 30_000, 1, vec![7u8; 500]);
            peer.writer.send(&P2PPayload::NewTransaction(tx)).await.unwrap();
        }
        peer.writer
    });
    let (mut priority, mut ordinary, mut last) = (0u64, 0u64, None);
    while let Ok(received) = tokio::time::timeout(Duration::from_secs(2), peer.reader.recv()).await {
        match received.expect("a frame did not open") {
            P2PPayload::TmProposalRequest { height, .. } => {
                assert!(last.map_or(true, |l| height > l), "order within a queue");
                last = Some(height);
                priority += 1;
            }
            P2PPayload::Ping { nonce } if nonce >= 1_000_000 => ordinary += 1,
            _ => {}
        }
    }
    producer.await.unwrap();
    let _held = writer.await.unwrap();
    println!("received {priority} priority and {ordinary} ordinary messages");
    assert!(priority > 500 && ordinary > 0);
    assert_eq!(sessions(&n).await, before);
}

/// A message too large for a frame is left out without spending a counter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_message_is_dropped_and_the_connection_goes_on() {
    let mut n = node().await;
    let mut peer = connect(n.addr, &new_key(), 1).await;
    settle().await;
    let key = new_key();
    let big = Transaction::new("vera-testnet-1", &key, 0, None, 0, 30_000, 1, vec![7u8; link::MAX_PAYLOAD]);
    peer.writer.send(&P2PPayload::NewTransaction(big)).await.unwrap();
    let small = Transaction::new("vera-testnet-1", &key, 1, None, 0, 30_000, 1, vec![]);
    peer.writer.send(&P2PPayload::NewTransaction(small.clone())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(P2PEvent::NewTransaction(tx)) = n.events.recv().await {
                return tx;
            }
        }
    })
    .await
    .expect("nothing arrived after the oversized message");
    assert_eq!(got.tx_hash(), small.tx_hash());
    assert_eq!(sessions(&n).await.len(), 1);
}

/// Bytes put on the wire by someone who is not the peer end the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_bytes_close_the_connection() {
    let n = node().await;
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    let key = new_key();
    let (initiator, hello) = Initiator::start(&net(), None).unwrap();
    s.write_all(&hello).await.unwrap();
    let mut reply = [0u8; link::REPLY_LEN];
    s.read_exact(&mut reply).await.unwrap();
    let (finish, status, _p) = initiator.finish(&key, &reply, &[0; 12]).unwrap();
    s.write_all(&finish).await.unwrap();
    s.write_all(&status).await.unwrap();
    settle().await;
    assert_eq!(sessions(&n).await.len(), 1);
    let body = serde_json::to_vec(&P2PPayload::Ping { nonce: 1 }).unwrap();
    let mut forged = ((body.len() + 33) as u32).to_be_bytes().to_vec();
    forged.push(0x03);
    forged.extend(body);
    forged.extend([0u8; 32]);
    s.write_all(&forged).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(1)).await);
    settle().await;
    assert!(sessions(&n).await.is_empty());
}

/// A correctly sealed frame whose type does not match its body ends the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_type_that_does_not_match_its_body_closes_the_connection() {
    let n = node().await;
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    let key = new_key();
    let (initiator, hello) = Initiator::start(&net(), None).unwrap();
    s.write_all(&hello).await.unwrap();
    let mut reply = [0u8; link::REPLY_LEN];
    s.read_exact(&mut reply).await.unwrap();
    let (finish, status, mut pending) = initiator.finish(&key, &reply, &[0; 12]).unwrap();
    s.write_all(&finish).await.unwrap();
    s.write_all(&status).await.unwrap();
    let mut prefix = [0u8; 4];
    s.read_exact(&mut prefix).await.unwrap();
    let mut first = vec![0u8; 4 + pending.body_len(prefix).unwrap()];
    first[..4].copy_from_slice(&prefix);
    s.read_exact(&mut first[4..]).await.unwrap();
    let (mut session, _) = pending.confirm(&first).unwrap();
    settle().await;
    let ping = serde_json::to_vec(&P2PPayload::Ping { nonce: 1 }).unwrap();
    s.write_all(&session.sealer.seal(P2PPayload::Ping { nonce: 1 }.msg_type(), &ping).unwrap()).await.unwrap();
    settle().await;
    assert_eq!(sessions(&n).await.len(), 1, "a matching type is accepted");
    let other = P2PPayload::Pong { nonce: 1, height: 1 }.msg_type();
    s.write_all(&session.sealer.seal(other, &ping).unwrap()).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(1)).await);
}

/// Dialing an address announced for another key stops at the second message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_to_an_announced_address_expects_the_announced_key() {
    let a = node().await;
    let b = node().await;
    let other = new_key();
    assert!(a.pm.lock().await.store_announce(PeerAnnounce::new("vera-testnet-1", b.addr, &other), b.addr));
    let refused = a.service.connect_to_seed(b.addr).await.expect_err("another key answered");
    assert!(refused.contains("UnexpectedKey"), "{refused}");
    settle().await;
    assert!(sessions(&a).await.is_empty() && sessions(&b).await.is_empty());
    assert_eq!(b.pm.lock().await.score(&"127.0.0.1".parse().unwrap()), 0);
}
