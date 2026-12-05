//! The handshake allowance: when it is charged, who it does not apply to, and the limits of
//! its tables. Loopback only.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use vera_blockchain::p2p::link::{self, Initiator};
use vera_blockchain::p2p::{netgroup, HelloRate, P2PService, PeerAnnounce, SharedPeerManager, HELLO_BURST_PER_IP};

mod common;
use common::{from, net};

async fn node() -> (Arc<P2PService>, SharedPeerManager, SocketAddr) {
    let (event_tx, events) = mpsc::channel(1024);
    std::mem::forget(events);
    let (service, pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(0)));
    let service = Arc::new(service);
    let addr = Arc::clone(&service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();
    (service, pm, addr)
}

/// How many of `tries` first messages from `ip`, one after another, get the reply.
async fn replies(addr: SocketAddr, ip: &str, tries: usize) -> usize {
    let mut answered = 0;
    for _ in 0..tries {
        let mut s = from(ip, addr).await;
        let (_, hello) = Initiator::start(&net(), None).unwrap();
        if s.write_all(&hello).await.is_ok()
            && matches!(tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut [0u8; link::REPLY_LEN])).await, Ok(Ok(_)))
        {
            answered += 1;
        }
        drop(s);
        // the place of the dropped connection is freed
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    answered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_allowance_is_charged_before_any_reply() {
    let (_s, _pm, addr) = node().await;
    let started = Instant::now();
    let answered = replies(addr, "127.0.0.61", 30).await;
    let refilled = (started.elapsed().as_secs_f64() * 0.5).ceil() as usize;
    assert!(answered >= HELLO_BURST_PER_IP as usize && answered <= HELLO_BURST_PER_IP as usize + refilled, "{answered} answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_announced_validator_address_is_not_rationed() {
    let (_s, pm, addr) = node().await;
    let announced: SocketAddr = "127.0.0.62:26656".parse().unwrap();
    let validator = SigningKey::generate(&mut OsRng);
    assert!(pm.lock().await.store_announce(PeerAnnounce::new("vera-testnet-1", announced, &validator), announced));
    assert_eq!(replies(addr, "127.0.0.62", 30).await, 30);
}

/// The n-th address of a run in which every address is in its own network group.
fn nth(n: u32) -> IpAddr {
    IpAddr::from((0x1e00_0000u32 + (n << 16)).to_be_bytes())
}

#[test]
fn a_full_table_refuses_new_addresses_until_entries_are_idle_again() {
    let mut rate = HelloRate::default();
    let start = Instant::now();
    for n in 0..4096 {
        assert!(rate.allow(nth(n), start), "{n}");
    }
    assert!(!rate.allow(nth(5000), start), "full of busy entries");
    assert!(rate.allow(nth(7), start), "an address already in the table keeps its allowance");
    // a minute later every entry has refilled, so it can be dropped to make room
    let later = start + Duration::from_secs(60);
    assert!(rate.allow(nth(5000), later), "idle entries make room");
    assert!(rate.allow(nth(5001), later));
}

#[test]
fn network_groups_of_ipv4_and_ipv6() {
    let group = |a: &str| netgroup(&a.parse().unwrap());
    assert_eq!(group("20.1.2.3"), group("20.1.200.9"));
    assert_ne!(group("20.1.2.3"), group("20.2.2.3"));
    assert_eq!(group("2001:db8::1"), group("2001:db8:ffff:ffff::2"), "one /32");
    assert_ne!(group("2001:db8::1"), group("2001:db9::1"));
    assert_eq!(group("::ffff:20.1.2.3"), group("20.1.9.9"), "a mapped address counts as IPv4");
    assert_ne!(group("127.0.0.1"), group("127.0.0.2"), "loopback counts per address");
}
