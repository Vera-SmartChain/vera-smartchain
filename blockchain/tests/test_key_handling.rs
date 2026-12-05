//! Private keys must not be echoed, a malformed key must not crash the node, and two nodes
//! must not run on one data directory. Local processes, loopback only.

use ed25519_dalek::SigningKey;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::validator_application::ValidatorApplication;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vera_key_{name}_{}", rand::random::<u64>()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn genesis(d: &PathBuf) -> String {
    let path = d.join("genesis.json");
    GenesisConfig::default_testnet().0.save_to_file(&path).unwrap();
    path.to_string_lossy().into_owned()
}

fn node(d: &PathBuf, genesis: &str, extra: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_vera_node"))
        .args(["--genesis", genesis, "--data-dir"]).arg(d.join("data"))
        .args(["--rpc-port", "0", "--p2p-port", "0"])
        .args(extra)
        .stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap()
}

/// The process's output once it ends; killed after `limit`.
fn finish(mut child: Child, limit: Duration) -> (Output, bool) {
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() && started.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(50));
    }
    let ended = child.try_wait().unwrap().is_some();
    let _ = child.kill();
    (child.wait_with_output().unwrap(), ended)
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn a_key_of_the_wrong_length_is_an_error_not_a_crash() {
    let d = dir("len");
    let g = genesis(&d);
    for bad in ["abcd", &"11".repeat(40)] {
        let (out, ended) = finish(node(&d, &g, &["--validator", "--key", bad]), Duration::from_secs(20));
        let t = text(&out);
        assert!(ended && out.status.code() == Some(1), "status {:?}: {t}", out.status);
        assert!(!t.contains("panicked") && t.contains("32 bytes"), "{t}");
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_mistyped_key_is_not_quoted_back() {
    let d = dir("typo");
    let g = genesis(&d);
    let bad = format!("{}Q", "1".repeat(63));
    let file = d.join("key.hex");
    std::fs::write(&file, &bad).unwrap();
    for args in [["--key", bad.as_str()], ["--key-file", file.to_str().unwrap()]] {
        let (out, _) = finish(node(&d, &g, &["--validator", args[0], args[1]]), Duration::from_secs(20));
        let t = text(&out);
        assert!(!out.status.success() && !t.contains("'Q'") && !t.contains("InvalidHexCharacter"), "{t}");
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn approving_a_validator_does_not_print_the_keys_given() {
    // A node that answers every request with an empty result.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { break };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#;
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        }
    });
    let app = ValidatorApplication::new(&SigningKey::from_bytes(&[5u8; 32]), "vera-testnet-1", "someone").to_block_text();
    let gov = "a1".repeat(32);
    let treasury = "b2".repeat(32);
    let child = Command::new(env!("CARGO_BIN_EXE_vera_cli"))
        .args(["approve-validator", &app, "--gov-key", &gov, "--treasury-key", &treasury])
        .env("VERA_RPC_URL", &url)
        .stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    let (out, _) = finish(child, Duration::from_secs(30));
    let t = text(&out);
    assert!(t.contains("governance key"), "the command did not reach the key: {t}");
    assert!(!t.contains(&gov) && !t.contains(&treasury), "a private key was printed: {t}");
}

#[test]
fn a_second_node_on_the_same_data_directory_refuses_to_start() {
    let d = dir("lock");
    let g = genesis(&d);
    let mut first = node(&d, &g, &[]);
    let mut lines = BufReader::new(first.stdout.take().unwrap()).lines();
    assert!(lines.any(|l| l.unwrap().contains("Node initialized")), "first node did not start");
    std::thread::spawn(move || for _ in lines {});
    let (out, ended) = finish(node(&d, &g, &[]), Duration::from_secs(10));
    let t = text(&out);
    let _ = first.kill();
    let _ = first.wait();
    assert!(ended && !out.status.success() && t.contains("already in use"), "{t}");
    // the lock goes with the process
    let mut again = node(&d, &g, &[]);
    let mut lines = BufReader::new(again.stdout.take().unwrap()).lines();
    assert!(lines.any(|l| l.unwrap().contains("Node initialized")), "could not start after the first ended");
    let _ = again.kill();
    let _ = again.wait();
    let _ = std::fs::remove_dir_all(d);
}
