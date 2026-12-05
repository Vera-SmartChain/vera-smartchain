//! `vera_cli syncwait` reports a node as synced only when it has the network's
//! height and is connected to peers.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

/// A minimal RPC endpoint answering the two methods syncwait calls.
fn rpc(height: u64, peers: Option<u64>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                // The method name is in the body, which ends the request.
                while !String::from_utf8_lossy(&request).contains("\"method\"")
                    || !request.ends_with(b"}")
                {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&request);
                let body = match (text.contains("net_peerCount"), peers) {
                    (false, _) => format!(r#"{{"jsonrpc":"2.0","id":1,"result":{height}}}"#),
                    (true, Some(n)) => format!(r#"{{"jsonrpc":"2.0","id":2,"result":"0x{n:x}"}}"#),
                    (true, None) => {
                        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no"}}"#.into()
                    }
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            });
        }
    });
    url
}

fn syncwait(local: &str, remote: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vera_cli"))
        .args(["syncwait", "--timeout", "2", "--local", local, "--remote", remote])
        .args(extra)
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap()
}

#[test]
fn a_node_at_the_network_height_with_a_peer_is_synced() {
    let out = syncwait(&rpc(7, Some(1)), &rpc(7, Some(0)), &[]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("SYNCED at block #7"));
}

#[test]
fn a_node_without_peers_is_not_synced() {
    for peers in [Some(0), None] {
        let out = syncwait(&rpc(7, peers), &rpc(7, Some(2)), &[]);
        assert!(!out.status.success(), "{peers:?}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("Waiting for peers"));
    }
}

#[test]
fn the_number_of_peers_required_can_be_chosen() {
    let remote = rpc(7, Some(2));
    assert!(!syncwait(&rpc(7, Some(1)), &remote, &["--min-peers", "2"]).status.success());
    assert!(syncwait(&rpc(7, Some(2)), &remote, &["--min-peers", "2"]).status.success());
    assert!(syncwait(&rpc(7, Some(0)), &remote, &["--min-peers", "0"]).status.success());
}

#[test]
fn a_node_behind_the_network_is_not_synced_whatever_its_peers() {
    let out = syncwait(&rpc(6, Some(5)), &rpc(7, Some(2)), &[]);
    assert!(!out.status.success(), "{out:?}");
}
