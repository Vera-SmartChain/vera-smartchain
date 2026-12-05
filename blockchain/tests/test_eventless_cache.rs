//! The storage's memory of "blocks without events" (used to skip blocks in eth_getLogs) stays
//! small however long the chain is, and never claims "no events" for a block that has some.
//! Run one at a time (--test-threads=1): the memory test reads this process's RSS.

use vera_blockchain::account::{EvmLog, ExecutionReceipt};
use vera_blockchain::block::{Block, BlockHeader};
use vera_blockchain::storage::PersistentStorage;

fn block(height: u64, events: bool) -> Block {
    let header = BlockHeader {
        height, prev_hash: [0; 32], timestamp: 0, state_root: [0; 32], tx_root: [0; 32],
        receipts_root: [0; 32], proposer: [0; 32], last_commit_hash: [0; 32],
    };
    let logs = if events { vec![EvmLog { address: [1; 32], topics: vec![], data: vec![] }] } else { vec![] };
    let receipt = ExecutionReceipt { tx_hash: [0; 32], success: true, gas_used: 0, state_root: [0; 32], trace_root: [0; 32], logs };
    Block::new(header, vec![], vec![receipt])
}

fn rss_kib() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4
}

fn storage() -> (PersistentStorage, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("vera_eventless_{}", rand::random::<u64>()));
    (PersistentStorage::open(&dir).unwrap(), dir)
}

#[test]
fn a_long_chain_of_blocks_without_events_takes_little_memory() {
    let (s, dir) = storage();
    let heights = 3_000_000u64;
    let before = rss_kib();
    for h in 0..heights {
        s.note_events(&block(h, false));
    }
    let grown_mib = rss_kib().saturating_sub(before) / 1024;
    println!("{} blocks without events noted: memory grew {} MiB", heights, grown_mib);
    assert!(s.known_without_events(0) && s.known_without_events(heights / 2) && s.known_without_events(heights - 1));
    assert!(grown_mib < 8, "memory grew {} MiB for {} heights", grown_mib, heights);
    // The worst case for a range set (events in every other block) is bounded too.
    let (s2, dir2) = storage();
    let before = rss_kib();
    for h in 0..heights {
        s2.note_events(&block(h, h % 2 == 1));
    }
    let grown_mib = rss_kib().saturating_sub(before) / 1024;
    println!("alternating events over {} blocks: memory grew {} MiB", heights, grown_mib);
    assert!(grown_mib < 16, "memory grew {} MiB", grown_mib);
    for h in (heights - 1000)..heights {
        assert!(!(h % 2 == 1 && s2.known_without_events(h)), "height {} has events", h);
    }
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir2);
}

#[test]
fn never_says_no_events_for_a_block_with_events() {
    // Random notes and rewrites over a few thousand heights, against a plain model.
    let (s, dir) = storage();
    let mut model: std::collections::HashMap<u64, bool> = Default::default(); // height -> has events
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..200_000u64 {
        let h = next() % 4_000;
        let events = next() % 3 == 0;
        s.note_events(&block(h, events));
        model.insert(h, events);
        if i % 1_000 == 0 {
            for h in 0..4_000u64 {
                let expect = model.get(&h) == Some(&false);
                assert_eq!(s.known_without_events(h), expect, "height {} after {} notes", h, i);
            }
        }
    }
    // save_block forgets the old verdict before rewriting
    s.save_block(&block(10, true)).unwrap();
    assert!(!s.known_without_events(10));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_range_set_is_bounded_and_merges_runs() {
    use vera_blockchain::storage::{HeightRanges, MAX_HEIGHT_RANGES};
    let mut r = HeightRanges::default();
    for h in (0..1_000).rev() {
        r.insert(h);
    }
    assert_eq!(r.range_count(), 1);
    r.remove(500);
    assert_eq!(r.range_count(), 2);
    assert!(!r.contains(500) && r.contains(499) && r.contains(501));
    r.insert(500);
    assert_eq!(r.range_count(), 1);
    let mut alt = HeightRanges::default();
    for h in (0..200_000u64).step_by(2) {
        alt.insert(h);
    }
    assert_eq!(alt.range_count(), MAX_HEIGHT_RANGES);
    assert!(alt.contains(199_998) && !alt.contains(199_999) && !alt.contains(0), "the lowest ranges are forgotten first");
}
