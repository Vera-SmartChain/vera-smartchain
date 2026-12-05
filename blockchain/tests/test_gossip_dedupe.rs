//! A bad copy of a gossiped message, arriving first, must not make the node discard the
//! genuine one. Loopback only.

use rand::rngs::OsRng;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use vera_blockchain::block::{Block, BlockHeader};
use vera_blockchain::consensus::{Vote, VoteType};
use vera_blockchain::p2p::{recv_p2p_message, send_p2p_message, HandshakeMsg, P2PEvent, P2PPayload, P2PService};
use vera_blockchain::transaction::Transaction;
use ed25519_dalek::SigningKey;

#[tokio::test]
async fn an_altered_copy_does_not_hide_the_genuine_message() {
    let (event_tx, mut events) = mpsc::channel(64);
    let (service, _pm) = P2PService::new("vera-testnet-1", SigningKey::generate(&mut OsRng), vec![], event_tx, Arc::new(AtomicU64::new(1)));
    let addr = Arc::new(service).start("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut peer = TcpStream::connect(addr).await.unwrap();
    let key = SigningKey::generate(&mut OsRng);
    send_p2p_message(&mut peer, &P2PPayload::Handshake(HandshakeMsg::new("vera-testnet-1", 1, &key))).await.unwrap();
    recv_p2p_message(&mut peer).await.unwrap();

    let tx = Transaction::new("vera-testnet-1", &key, 0, Some([3; 32]), 5, 30_000, 1, vec![]);
    let mut bad_tx = tx.clone();
    // the witness is carried with the transaction but is not part of its hash
    bad_tx.witness = Some(vera_blockchain::csmt::CSMT::new().proof_of_non_existence(&[7; 32]).unwrap());
    assert_eq!(bad_tx.tx_hash(), tx.tx_hash(), "the case under test: same hash, other content");

    let header = BlockHeader { height: 2, prev_hash: [1; 32], timestamp: 5, state_root: [2; 32], tx_root: Block::compute_tx_root(&[tx.clone()]), receipts_root: [0; 32], proposer: [4; 32], last_commit_hash: [0; 32] };
    let block = Block::new(header, vec![tx.clone()], Vec::new());
    let mut bad_block = block.clone();
    bad_block.transactions.clear();
    assert_eq!(bad_block.hash(), block.hash());

    let vote = Vote::new("vera-testnet-1", 2, 0, block.hash(), VoteType::PreCommit, &key);
    let mut bad_vote = vote.clone();
    bad_vote.signature[63] ^= 1;

    let pairs = [
        (P2PPayload::NewTransaction(bad_tx), P2PPayload::NewTransaction(tx.clone())),
        (P2PPayload::BlockCommit(bad_block.clone()), P2PPayload::BlockCommit(block.clone())),
        (P2PPayload::TmVote(bad_vote), P2PPayload::TmVote(vote)),
    ];
    let mut missing = Vec::new();
    for (bad, good) in pairs {
        let name = good.type_name();
        for message in [&bad, &good, &good, &bad] {
            send_p2p_message(&mut peer, message).await.unwrap();
        }
        let mut delivered = 0;
        while let Ok(Some(event)) = tokio::time::timeout(Duration::from_millis(300), events.recv()).await {
            if let P2PEvent::NewTransaction(got) = &event {
                assert_eq!(got.to_bytes(), tx.to_bytes(), "delivered without the added data");
            }
            if !matches!(event, P2PEvent::PeerConnected { .. }) {
                delivered += 1;
            }
        }
        println!("{name}: sent bad, good, good, bad -> {delivered} delivered");
        // each distinct message once: exact repeats are still dropped. A transaction's
        // unsigned witness is removed on arrival, so those two copies are one message.
        let distinct = if matches!(good, P2PPayload::NewTransaction(_)) { 1 } else { 2 };
        if delivered != distinct {
            missing.push((name, delivered));
        }
    }
    assert!(missing.is_empty(), "wrong number of deliveries: {missing:?}");
}
