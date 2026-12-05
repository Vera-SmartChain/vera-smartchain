//! Review harness (Claude-VPS): replays the dumped testnet history and reports every block
//! where the sum of all account balances changes. Offline; reads VERA_REPLAY_DIR.

use std::io::BufRead;
use vera_blockchain::account::Account;
use vera_blockchain::block::Block;
use vera_blockchain::csmt::CSMT;
use vera_blockchain::genesis::GenesisConfig;
use vera_blockchain::node::FullNode;

fn supply(s: &CSMT) -> u128 {
    s.to_key_values().iter().filter_map(|(_, v)| Account::from_bytes(v).ok()).map(|a| a.balance).sum()
}
fn balance(s: &CSMT, a: &[u8; 32]) -> u128 {
    s.get(a).and_then(|b| Account::from_bytes(b).ok()).map_or(0, |x| x.balance)
}

#[tokio::test]
#[ignore]
async fn replay_supply_history() {
    let dir = std::path::PathBuf::from(std::env::var("VERA_REPLAY_DIR").expect("VERA_REPLAY_DIR"));
    let cfg: GenesisConfig = serde_json::from_str(&std::fs::read_to_string(dir.join("genesis.json")).unwrap()).unwrap();
    let data = std::env::temp_dir().join(format!("vera_replay_supply_{}", std::process::id()));
    let mut n = FullNode::load_or_init(&data, &cfg, None).unwrap();
    let zero = [0u8; 32];
    let genesis = supply(&n.csmt);
    println!("genesis supply {genesis}, zero address {}", balance(&n.csmt, &zero));
    let (mut changed, mut txs_total, mut evm_ok, mut other_ok, mut failed) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut expected_mint, mut to_zero_value, mut last) = (0u128, 0u128, genesis);
    let mut unexplained: Vec<(u64, i128, u128)> = Vec::new();
    for line in std::io::BufReader::new(std::fs::File::open(dir.join("blocks.jsonl")).unwrap()).lines() {
        let b: Block = serde_json::from_str(&line.unwrap()).unwrap();
        let h = b.header.height;
        if h == 0 {
            continue;
        }
        // Which transactions took the EVM path, judged on the state before the block
        // (contracts created earlier in the same block are covered by their calldata).
        let mut predicted = 0u128;
        for (tx, rc) in b.transactions.iter().zip(b.receipts.iter()) {
            txs_total += 1;
            let to_code = tx.to.and_then(|d| n.csmt.get(&d).and_then(|x| Account::from_bytes(x).ok())).map_or(false, |a| a.code_hash != [0u8; 32]);
            let system = tx.to.map_or(false, |d| d[..30].iter().all(|&x| x == 0) && (d == vera_blockchain::account::STAKING_SYSTEM_ADDRESS));
            let graph = vera_blockchain::transaction::parse_graph_program(&tx.program).is_some();
            let evm = !system && !graph && (tx.raw_evm.is_some() || !tx.program.is_empty() || to_code);
            if !rc.success {
                failed += 1;
            } else if evm {
                evm_ok += 1;
                predicted += rc.gas_used as u128 * tx.gas_price as u128;
                if tx.to == Some(zero) {
                    to_zero_value += tx.amount;
                }
            } else {
                other_ok += 1;
                if tx.to == Some(zero) {
                    to_zero_value += tx.amount;
                }
            }
        }
        let root = b.header.state_root;
        n.apply_block(b).await.unwrap_or_else(|e| panic!("apply #{h}: {e}"));
        assert_eq!(n.csmt.root(), root, "state root differs at #{h}");
        let now = supply(&n.csmt);
        let delta = now as i128 - last as i128;
        if delta != 0 {
            changed += 1;
        }
        if delta != predicted as i128 {
            unexplained.push((h, delta, predicted));
        }
        expected_mint += predicted;
        last = now;
    }
    println!("height {} | transactions {txs_total}: successful on EVM path {evm_ok}, other successful {other_ok}, failed {failed}", n.height);
    println!("supply now {last} | created since genesis {}", last as i128 - genesis as i128);
    println!("predicted from successful EVM txs (gas_used*price) {expected_mint}");
    println!("zero address balance {} | value sent to it by successful txs {to_zero_value}", balance(&n.csmt, &zero));
    println!("blocks with supply change {changed} | blocks where change != prediction {}", unexplained.len());
    for (h, d, p) in unexplained.iter().take(20) {
        println!("  #{h}: delta {d} predicted {p}");
    }
    let _ = std::fs::remove_dir_all(&data);
}
