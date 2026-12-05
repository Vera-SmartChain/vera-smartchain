//! Connections that have not identified themselves yet are bounded. Loopback only.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use vera_blockchain::p2p::P2PService;
mod common;
use common::{from, join};

async fn server() -> SocketAddr {
    let (event_tx, rx) = mpsc::channel(64);
    std::mem::forget(rx);
    let (service, _pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(1)));
    Arc::new(service).start("127.0.0.1:0".parse().unwrap()).await.unwrap()
}

/// True if the other side closed the connection within `wait`.
async fn closed_within(s: &mut TcpStream, wait: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(tokio::time::timeout(wait, s.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
}

async fn handshake(s: TcpStream) -> bool {
    join(s, &SigningKey::generate(&mut OsRng), 1).await.is_some()
}

#[tokio::test]
async fn silent_connections_are_bounded_and_others_still_get_in() {
    let addr = server().await;
    // one address opening many silent connections
    let mut one = Vec::new();
    for _ in 0..40 {
        one.push(from("127.0.0.1", addr).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut open = 0;
    for s in &mut one {
        if !closed_within(s, Duration::from_millis(10)).await {
            open += 1;
        }
    }
    println!("one address: {open} of 40 silent connections kept");
    assert!(open <= 4, "{open} connections of one address kept before identification");
    assert!(handshake(from("127.0.0.2", addr).await).await, "another address must still get in");

    // many addresses
    let mut many = Vec::new();
    for i in 10..60 {
        many.push(from(&format!("127.0.0.{i}"), addr).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut open = 0;
    for s in one.iter_mut().chain(many.iter_mut()) {
        if !closed_within(s, Duration::from_millis(10)).await {
            open += 1;
        }
    }
    println!("many addresses: {open} silent connections kept in total");
    assert!(open <= 32, "{open} unidentified connections kept");
}

#[tokio::test]
async fn an_oversized_first_message_is_refused_at_once() {
    let addr = server().await;
    let mut s = from("127.0.0.1", addr).await;
    s.write_all(&(4u32 * 1024 * 1024).to_be_bytes()).await.unwrap();
    s.write_all(&[1]).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(1)).await, "a 4 MiB handshake frame was accepted for reading");
}
