//! A test peer: the node's own handshake and sealed connection, over loopback.
#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use std::net::SocketAddr;
use tokio::net::{TcpSocket, TcpStream};
use vera_blockchain::p2p::link::Network;
use vera_blockchain::p2p::transport::{dial, Connected, Status};
use vera_blockchain::p2p::OWN_FEATURES;

/// What `P2PService::new("vera-testnet-1", ..)` uses until a genesis is set.
pub fn net() -> Network {
    Network { chain_id: "vera-testnet-1".into(), genesis: [0; 32] }
}

pub async fn from(ip: &str, addr: SocketAddr) -> TcpStream {
    let s = TcpSocket::new_v4().unwrap();
    s.bind(format!("{ip}:0").parse().unwrap()).unwrap();
    s.connect(addr).await.unwrap()
}

pub async fn join(socket: TcpStream, key: &SigningKey, height: u64) -> Option<Connected> {
    dial(socket, &net(), key, None, Status { height, features: OWN_FEATURES }).await.ok()
}

pub async fn connect(addr: SocketAddr, key: &SigningKey, height: u64) -> Connected {
    join(TcpStream::connect(addr).await.unwrap(), key, height).await.expect("handshake")
}
