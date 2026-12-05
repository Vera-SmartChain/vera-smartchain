//! Validator penalty history.
//!
//! Every block that changes a validator's standing (liveness slash, jail, unjail, stake
//! change, join, removal, allowlist change) gets one record here, with the validator
//! address, the amounts and the block it happened in. The events are derived from the
//! validator set before and after the block, so nothing in consensus changes: the state
//! root, the block format and the execution rules are the same with or without this log.
//!
//! Storage: one append-only JSON-lines file per calendar month (`YYYY-MM.jsonl`) under
//! `<data-dir>/penalty_log/`. Every record carries `roll`, a BLAKE3 hash chained over all
//! earlier records, so two operators can compare their logs by comparing one value.
//! Raw months older than the retention window, or the oldest ones once the size cap is
//! hit, are folded into `summary.json` (per-validator monthly totals) and deleted.
//!
//! The log is a convenience for people and tools. A failure to write it never stops block
//! processing: the node counts the failure and carries on.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::consensus::ValidatorSet;

/// Raw monthly files are kept this long (by block time) before being folded into the summary.
pub const DEFAULT_RAW_DAYS: u64 = 180;
/// Hard cap on the raw files. The oldest months are folded first.
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Monthly summaries older than this many months are dropped.
pub const SUMMARY_MONTHS: usize = 60;
/// Most events one query returns.
pub const MAX_QUERY_EVENTS: usize = 100;

const SUMMARY_FILE: &str = "summary.json";
const META_FILE: &str = "meta.json";

pub type Address = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenaltyEvent {
    pub kind: &'static str,
    pub address: Address,
    pub amount_wei: u128,
    pub stake_before: u128,
    pub stake_after: u128,
}

/// Events between two validator sets, in a fixed order (address, then kind).
///
/// `liveness_slash` is a validator that went from not jailed to jailed in this block; its
/// amount is the stake it lost in the block (the engine slashes 1% at that moment). A block
/// that also unbonds the same validator's stake would be folded into that number: the
/// amount is the net change of stake in the block.
pub fn derive_events(old: &ValidatorSet, new: &ValidatorSet) -> Vec<PenaltyEvent> {
    let mut before: BTreeMap<Address, (u128, bool)> = BTreeMap::new();
    for v in &old.validators {
        before.insert(v.address, (v.stake, v.is_jailed));
    }
    let mut after: BTreeMap<Address, (u128, bool)> = BTreeMap::new();
    for v in &new.validators {
        after.insert(v.address, (v.stake, v.is_jailed));
    }
    let mut out = Vec::new();
    for (addr, &(stake_after, jailed_after)) in &after {
        match before.get(addr) {
            None => out.push(PenaltyEvent { kind: "validator_joined", address: *addr, amount_wei: stake_after, stake_before: 0, stake_after }),
            Some(&(stake_before, jailed_before)) => {
                if !jailed_before && jailed_after {
                    out.push(PenaltyEvent {
                        kind: "liveness_slash",
                        address: *addr,
                        amount_wei: stake_before.saturating_sub(stake_after),
                        stake_before,
                        stake_after,
                    });
                } else if jailed_before && !jailed_after {
                    out.push(PenaltyEvent { kind: "unjail", address: *addr, amount_wei: 0, stake_before, stake_after });
                }
                if stake_after > stake_before {
                    out.push(PenaltyEvent { kind: "stake_increase", address: *addr, amount_wei: stake_after - stake_before, stake_before, stake_after });
                } else if stake_after < stake_before && !(!jailed_before && jailed_after) {
                    out.push(PenaltyEvent { kind: "stake_decrease", address: *addr, amount_wei: stake_before - stake_after, stake_before, stake_after });
                }
            }
        }
    }
    for (addr, &(stake_before, _)) in &before {
        if !after.contains_key(addr) {
            out.push(PenaltyEvent { kind: "validator_removed", address: *addr, amount_wei: stake_before, stake_before, stake_after: 0 });
        }
    }
    for a in &new.allowlist {
        if !old.allowlist.contains(a) {
            out.push(PenaltyEvent { kind: "allowlist_added", address: *a, amount_wei: 0, stake_before: 0, stake_after: 0 });
        }
    }
    for a in &old.allowlist {
        if !new.allowlist.contains(a) {
            out.push(PenaltyEvent { kind: "allowlist_removed", address: *a, amount_wei: 0, stake_before: 0, stake_after: 0 });
        }
    }
    out.sort_by(|a, b| (a.address, a.kind).cmp(&(b.address, b.kind)));
    out
}

fn hx(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn event_json(e: &PenaltyEvent) -> Value {
    json!({
        "kind": e.kind,
        "address": hx(&e.address),
        "amountWei": e.amount_wei.to_string(),
        "stakeBeforeWei": e.stake_before.to_string(),
        "stakeAfterWei": e.stake_after.to_string(),
    })
}

/// Calendar month `YYYY-MM` of a unix time (UTC).
pub fn month_of(ts: u64) -> String {
    let z = (ts / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}", y, m)
}

/// First second of a `YYYY-MM` month.
fn month_start(month: &str) -> Option<u64> {
    let (y, m) = month.split_once('-')?;
    let (y, m): (i64, i64) = (y.parse().ok()?, m.parse().ok()?);
    if !(1..=12).contains(&m) {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days).ok().map(|d| d * 86_400)
}

fn month_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut v: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let stem = name.strip_suffix(".jsonl")?;
            month_start(stem)?;
            Some((stem.to_string(), e.path()))
        })
        .collect();
    v.sort();
    v
}

fn read_records(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

pub struct PenaltyLog {
    dir: PathBuf,
    roll: [u8; 32],
    last_month: String,
    raw_days: u64,
    max_bytes: u64,
    /// Highest block height written (0: nothing yet).
    pub last_height: u64,
    /// First block the log covers. 1 means the whole chain; a node that started the log after
    /// it already had blocks covers only what came after. Kept in `meta.json`.
    pub coverage_from: u64,
    /// Highest block the log has been told about (saved every 256 blocks and with each record).
    tip: u64,
    /// Block ranges the log may have missed (the node ran without it). Kept in `meta.json`.
    gaps: Vec<(u64, u64)>,
    /// Writes that failed since the node started.
    pub write_failures: u64,
}

impl PenaltyLog {
    /// Opens (or creates) the log. Records above `node_height` are cut off: the node may
    /// have stopped between writing the log and saving the block.
    pub fn open(dir: impl AsRef<Path>, node_height: u64) -> Result<Self, String> {
        Self::open_with(dir, node_height, DEFAULT_RAW_DAYS, DEFAULT_MAX_BYTES)
    }

    pub fn open_with(dir: impl AsRef<Path>, node_height: u64, raw_days: u64, max_bytes: u64) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| format!("penalty log: cannot create {}: {}", dir.display(), e))?;
        let mut roll = [0u8; 32];
        let mut last_month = String::new();
        let mut last_height = 0u64;
        let files = month_files(&dir);
        for (month, path) in files.iter().rev() {
            let records = read_records(path);
            let kept: Vec<&Value> = records.iter().filter(|r| r["height"].as_u64().unwrap_or(u64::MAX) <= node_height).collect();
            if kept.len() != records.len() {
                if kept.is_empty() {
                    fs::remove_file(path).map_err(|e| format!("penalty log: {}", e))?;
                    continue;
                }
                let mut text = String::new();
                for r in &kept {
                    text.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
                    text.push('\n');
                }
                let tmp = path.with_extension("tmp");
                fs::write(&tmp, text).map_err(|e| format!("penalty log: {}", e))?;
                fs::rename(&tmp, path).map_err(|e| format!("penalty log: {}", e))?;
            }
            if let Some(last) = kept.last() {
                if let Some(r) = last["roll"].as_str().and_then(|s| hex::decode(s.trim_start_matches("0x")).ok()) {
                    if r.len() == 32 {
                        roll.copy_from_slice(&r);
                    }
                }
                last_height = last["height"].as_u64().unwrap_or(0);
                last_month = month.clone();
                break;
            }
        }
        // Coverage metadata, written when the log is first created and kept up to date after.
        let meta = fs::read(dir.join(META_FILE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let fresh = meta.is_none() && files.is_empty() && !dir.join(SUMMARY_FILE).exists();
        let coverage_from = match meta.as_ref().and_then(|v| v["coverageFrom"].as_u64()) {
            Some(c) => c,
            None => if fresh { node_height + 1 } else { 1 },
        };
        let mut gaps: Vec<(u64, u64)> = meta.as_ref().and_then(|v| v["gaps"].as_array().cloned()).unwrap_or_default().iter()
            .filter_map(|g| Some((g[0].as_u64()?, g[1].as_u64()?))).collect();
        // The last block the log was told about: without it, the last record (or the creation height).
        let mut tip = meta.as_ref().and_then(|v| v["tip"].as_u64()).unwrap_or(if fresh { node_height } else { last_height });
        if tip > node_height {
            tip = node_height; // the node's data is older than the log: records above were cut
        } else if node_height > tip {
            // The node moved on without this log (another version, or a stop before the log was saved):
            // those blocks may have had events.
            match gaps.last_mut() {
                Some(g) if g.1 + 1 >= tip + 1 => g.1 = node_height,
                _ => gaps.push((tip + 1, node_height)),
            }
            tip = node_height;
        }
        let mut log = Self { dir, roll, last_month, raw_days, max_bytes, last_height, coverage_from, tip, gaps, write_failures: 0 };
        log.write_meta();
        let now = log.latest_timestamp();
        log.prune(now);
        Ok(log)
    }

    fn write_meta(&mut self) {
        let meta = json!({"coverageFrom": self.coverage_from, "tip": self.tip, "gaps": self.gaps.iter().map(|g| json!([g.0, g.1])).collect::<Vec<_>>()});
        let tmp = self.dir.join("meta.tmp");
        let ok = serde_json::to_vec(&meta).ok().map(|b| fs::write(&tmp, b).and_then(|_| fs::rename(&tmp, self.dir.join(META_FILE))).is_ok()).unwrap_or(false);
        if !ok {
            self.write_failures += 1;
        }
    }

    /// Tells the log a block was applied (with or without events), so a later start can tell
    /// whether blocks went by without it. Saved for every block: a position saved less often
    /// would turn the quiet blocks before any restart into a false gap.
    pub fn observe(&mut self, height: u64) {
        if height > self.tip {
            self.tip = height;
            self.write_meta();
        }
    }

    /// Block ranges the log may have missed.
    pub fn gaps(&self) -> &[(u64, u64)] {
        &self.gaps
    }

    /// True when the log covers every block from the first one without a known gap.
    pub fn complete(&self) -> bool {
        self.coverage_from == 1 && self.gaps.is_empty()
    }

    /// Coverage description for RPC answers.
    pub fn coverage_json(&self) -> Value {
        json!({
            "coverageFromHeight": self.coverage_from,
            "gaps": self.gaps.iter().map(|g| json!([g.0, g.1])).collect::<Vec<_>>(),
            "complete": self.complete(),
        })
    }

    fn latest_timestamp(&self) -> u64 {
        month_files(&self.dir)
            .last()
            .map(|(_, p)| read_records(p).last().and_then(|r| r["timestamp"].as_u64()).unwrap_or(0))
            .unwrap_or(0)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Rolling hash over every record written so far (all zeros when empty).
    pub fn checkpoint(&self) -> ([u8; 32], u64) {
        (self.roll, self.last_height)
    }

    /// Appends one record for a block that has events. Blocks without events write nothing.
    pub fn record(&mut self, height: u64, block_hash: [u8; 32], timestamp: u64, events: &[PenaltyEvent]) -> Result<(), String> {
        self.observe(height);
        if events.is_empty() {
            return Ok(());
        }
        if height <= self.last_height {
            return Ok(()); // already written (replay of a block the log has)
        }
        // A closed month is never reopened, even if a block's clock ran backwards.
        let month = std::cmp::max(self.last_month.clone(), month_of(timestamp));
        let mut body = Map::new();
        body.insert("v".into(), json!(1));
        body.insert("height".into(), json!(height));
        body.insert("blockHash".into(), json!(hx(&block_hash)));
        body.insert("timestamp".into(), json!(timestamp));
        body.insert("events".into(), Value::Array(events.iter().map(event_json).collect()));
        let body_text = serde_json::to_string(&Value::Object(body.clone())).map_err(|e| e.to_string())?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.roll);
        hasher.update(body_text.as_bytes());
        let roll = *hasher.finalize().as_bytes();
        body.insert("roll".into(), json!(hx(&roll)));
        let line = serde_json::to_string(&Value::Object(body)).map_err(|e| e.to_string())?;
        let path = self.dir.join(format!("{}.jsonl", month));
        let new_month = month != self.last_month;
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&path).map_err(|e| format!("penalty log: {}", e))?;
        f.write_all(line.as_bytes()).and_then(|_| f.write_all(b"\n")).map_err(|e| format!("penalty log: {}", e))?;
        f.sync_all().map_err(|e| format!("penalty log: {}", e))?;
        self.roll = roll;
        self.last_height = height;
        self.last_month = month;
        self.write_meta();
        if new_month {
            self.prune(timestamp);
        }
        Ok(())
    }

    fn dir_bytes(files: &[(String, PathBuf)]) -> u64 {
        files.iter().filter_map(|(_, p)| fs::metadata(p).ok()).map(|m| m.len()).sum()
    }

    /// Folds raw months older than the window, and the oldest ones over the size cap, into
    /// the summary. The newest month is always kept.
    pub fn prune(&mut self, now: u64) {
        let mut files = month_files(&self.dir);
        if files.len() <= 1 {
            return;
        }
        let horizon = now.saturating_sub(self.raw_days * 86_400);
        while files.len() > 1 {
            let (month, path) = files[0].clone();
            let end = month_start(&month).map(|s| s + 31 * 86_400).unwrap_or(u64::MAX);
            let expired = end < horizon;
            let over = Self::dir_bytes(&files) > self.max_bytes;
            if !(expired || over) {
                break;
            }
            if fold_into_summary(&self.dir, &month, &path).is_err() {
                self.write_failures += 1;
                break;
            }
            let _ = fs::remove_file(&path);
            files.remove(0);
        }
    }
}

fn fold_into_summary(dir: &Path, month: &str, path: &Path) -> Result<(), String> {
    let mut summary = read_summary(dir);
    let months = summary["months"].as_object_mut().ok_or("bad summary")?;
    let entry = months.entry(month.to_string()).or_insert_with(|| json!({}));
    let per = entry.as_object_mut().ok_or("bad summary month")?;
    for rec in read_records(path) {
        for ev in rec["events"].as_array().cloned().unwrap_or_default() {
            let addr = ev["address"].as_str().unwrap_or("").to_string();
            let kind = ev["kind"].as_str().unwrap_or("");
            let amount: u128 = ev["amountWei"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            let v = per.entry(addr).or_insert_with(|| json!({"livenessSlashWei": "0", "livenessSlashes": 0, "unjails": 0, "events": 0}));
            let o = v.as_object_mut().ok_or("bad summary entry")?;
            o.insert("events".into(), json!(o["events"].as_u64().unwrap_or(0) + 1));
            match kind {
                "liveness_slash" => {
                    let prev: u128 = o["livenessSlashWei"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
                    o.insert("livenessSlashWei".into(), json!((prev + amount).to_string()));
                    o.insert("livenessSlashes".into(), json!(o["livenessSlashes"].as_u64().unwrap_or(0) + 1));
                }
                "unjail" => {
                    o.insert("unjails".into(), json!(o["unjails"].as_u64().unwrap_or(0) + 1));
                }
                _ => {}
            }
        }
    }
    // Oldest summaries beyond the retention are dropped.
    while months.len() > SUMMARY_MONTHS {
        let first = months.keys().next().cloned();
        match first {
            Some(k) => {
                months.remove(&k);
            }
            None => break,
        }
    }
    let tmp = dir.join("summary.tmp");
    fs::write(&tmp, serde_json::to_vec(&summary).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, dir.join(SUMMARY_FILE)).map_err(|e| e.to_string())
}

/// Monthly totals of the months already folded out of the raw files.
pub fn read_summary(dir: &Path) -> Value {
    fs::read(dir.join(SUMMARY_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(|v| v["months"].is_object())
        .unwrap_or_else(|| json!({"months": {}}))
}

/// Events from the raw files, oldest first. `address` filters; `from_height` skips earlier
/// blocks; at most `limit` (capped at `MAX_QUERY_EVENTS`) events come back.
/// Returns `(events, more)`; `more` means the limit cut the answer short.
pub fn query(dir: &Path, address: Option<&Address>, from_height: u64, limit: usize) -> (Vec<Value>, bool) {
    let limit = limit.clamp(1, MAX_QUERY_EVENTS);
    let want = address.map(|a| hx(a));
    let mut out = Vec::new();
    for (_, path) in month_files(dir) {
        for rec in read_records(&path) {
            let height = rec["height"].as_u64().unwrap_or(0);
            if height < from_height {
                continue;
            }
            for ev in rec["events"].as_array().cloned().unwrap_or_default() {
                if let Some(w) = &want {
                    if ev["address"].as_str() != Some(w.as_str()) {
                        continue;
                    }
                }
                if out.len() >= limit {
                    return (out, true);
                }
                let mut e = ev.clone();
                if let Some(o) = e.as_object_mut() {
                    o.insert("height".into(), rec["height"].clone());
                    o.insert("blockHash".into(), rec["blockHash"].clone());
                    o.insert("timestamp".into(), rec["timestamp"].clone());
                }
                out.push(e);
            }
        }
    }
    (out, false)
}

/// Parameters of the penalty history RPC methods.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct QueryParams {
    pub address: Option<Address>,
    pub from_height: u64,
    pub limit: usize,
}

/// Reads `params` strictly. Anything that cannot be honoured is an error: dropping a filter would
/// answer with every validator's history, which the caller would read as the one asked for.
/// `filters` is false for the summary and the checkpoint, which take no address; they still accept
/// `fromHeight: 0` and `limit: 100`, the defaults the 0.3.7 `vera_cli` sends with every request.
pub fn parse_query_params(params: &Value, filters: bool) -> Result<QueryParams, &'static str> {
    let mut out = QueryParams { address: None, from_height: 0, limit: MAX_QUERY_EVENTS };
    let options = match params {
        Value::Null => return Ok(out),
        Value::Array(list) => match list.as_slice() {
            [] => return Ok(out),
            [Value::Object(options)] => options,
            _ => return Err("params must be [] or one object: [{address, fromHeight, limit}]"),
        },
        _ => return Err("params must be [] or one object: [{address, fromHeight, limit}]"),
    };
    for (key, value) in options {
        match key.as_str() {
            "address" if filters => {
                let text = value.as_str().ok_or("address must be 32 bytes of hex")?;
                let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
                    .map_err(|_| "address must be 32 bytes of hex")?;
                out.address = Some(bytes.try_into().map_err(|_| "address must be 32 bytes of hex")?);
            }
            "fromHeight" => out.from_height = value.as_u64().ok_or("fromHeight must be a whole number")?,
            "limit" => out.limit = value.as_u64().ok_or("limit must be a whole number")? as usize,
            _ => return Err("unknown parameter for this method"),
        }
    }
    if !filters && (out.from_height != 0 || out.limit != MAX_QUERY_EVENTS) {
        return Err("this method takes no parameters");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::Validator;

    fn val(addr: u8, stake: u128, jailed: bool) -> Validator {
        Validator { address: [addr; 32], public_key: [addr; 32], stake, missed_blocks: 0, is_jailed: jailed }
    }

    fn set(v: Vec<Validator>) -> ValidatorSet {
        ValidatorSet::new(v)
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vera-penalty-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn liveness_slash_and_unjail_are_derived() {
        let old = set(vec![val(1, 32_000, false), val(2, 32_000, false)]);
        let jailed = set(vec![val(1, 31_680, true), val(2, 32_000, false)]);
        let e = derive_events(&old, &jailed);
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].kind, e[0].amount_wei, e[0].stake_before, e[0].stake_after), ("liveness_slash", 320, 32_000, 31_680));
        let back = set(vec![val(1, 32_000, false), val(2, 32_000, false)]);
        let e = derive_events(&jailed, &back);
        let kinds: Vec<_> = e.iter().map(|x| x.kind).collect();
        assert_eq!(kinds, vec!["stake_increase", "unjail"]);
    }

    #[test]
    fn join_remove_and_allowlist() {
        let old = set(vec![val(1, 32_000, false)]);
        let mut new = set(vec![val(1, 32_000, false), val(3, 32_000, false)]);
        new.allowlist = vec![[3; 32]];
        let e = derive_events(&old, &new);
        let kinds: Vec<_> = e.iter().map(|x| x.kind).collect();
        assert_eq!(kinds, vec!["allowlist_added", "validator_joined"]);
        let e = derive_events(&new, &old);
        let kinds: Vec<_> = e.iter().map(|x| x.kind).collect();
        assert_eq!(kinds, vec!["allowlist_removed", "validator_removed"]);
    }

    #[test]
    fn no_change_no_events() {
        let a = set(vec![val(1, 32_000, false)]);
        assert!(derive_events(&a, &a.clone()).is_empty());
    }

    #[test]
    fn months_round_trip() {
        assert_eq!(month_of(0), "1970-01");
        assert_eq!(month_of(1_796_169_600), "2026-12"); // 2026-12-02
        assert_eq!(month_of(1_795_996_800), "2026-11"); // 2026-11-30
        assert_eq!(month_start("2026-12"), Some(1_796_083_200));
        assert_eq!(month_of(month_start("2024-02").unwrap()), "2024-02");
    }

    #[test]
    fn record_reopen_chain_and_cut_above_height() {
        let d = tmpdir("reopen");
        let ev = vec![PenaltyEvent { kind: "liveness_slash", address: [7; 32], amount_wei: 320, stake_before: 32_000, stake_after: 31_680 }];
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        log.record(10, [1; 32], 1_796_169_600, &ev).unwrap();
        log.record(20, [2; 32], 1_796_169_700, &ev).unwrap();
        let (r20, h20) = log.checkpoint();
        assert_eq!(h20, 20);
        // Same height twice does not duplicate.
        log.record(20, [2; 32], 1_796_169_700, &ev).unwrap();
        assert_eq!(query(&d, None, 0, 100).0.len(), 2);
        drop(log);
        // Reopen at the node's real height: same chain value.
        let log = PenaltyLog::open(&d, 25).unwrap();
        assert_eq!(log.checkpoint(), (r20, 20));
        drop(log);
        // The node only reached 15: the record for 20 is cut and the chain value goes back.
        let log = PenaltyLog::open(&d, 15).unwrap();
        assert_eq!(log.checkpoint().1, 10);
        assert_ne!(log.checkpoint().0, r20);
        assert_eq!(query(&d, None, 0, 100).0.len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn two_logs_with_same_input_have_same_checkpoint() {
        let (a, b) = (tmpdir("a"), tmpdir("b"));
        let ev = vec![PenaltyEvent { kind: "unjail", address: [9; 32], amount_wei: 0, stake_before: 32_000, stake_after: 32_000 }];
        let mut la = PenaltyLog::open(&a, 0).unwrap();
        let mut lb = PenaltyLog::open(&b, 0).unwrap();
        for h in [5u64, 9, 12] {
            la.record(h, [h as u8; 32], 1_796_169_600 + h, &ev).unwrap();
            lb.record(h, [h as u8; 32], 1_796_169_600 + h, &ev).unwrap();
        }
        assert_eq!(la.checkpoint(), lb.checkpoint());
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn query_filters_by_address_and_limits() {
        let d = tmpdir("query");
        let mk = |a: u8| vec![PenaltyEvent { kind: "liveness_slash", address: [a; 32], amount_wei: 1, stake_before: 10, stake_after: 9 }];
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        for h in 1..=5u64 {
            log.record(h, [h as u8; 32], 1_796_169_600 + h, &mk(if h % 2 == 0 { 2 } else { 1 })).unwrap();
        }
        let (all, more) = query(&d, None, 0, 100);
        assert_eq!((all.len(), more), (5, false));
        let (one, _) = query(&d, Some(&[2; 32]), 0, 100);
        assert_eq!(one.len(), 2);
        let (cut, more) = query(&d, None, 0, 3);
        assert_eq!((cut.len(), more), (3, true));
        let (late, _) = query(&d, None, 4, 100);
        assert_eq!(late.len(), 2);
        assert_eq!(late[0]["height"], 4);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn old_months_fold_into_summary_and_cap_is_kept() {
        let d = tmpdir("prune");
        let ev = vec![PenaltyEvent { kind: "liveness_slash", address: [4; 32], amount_wei: 320, stake_before: 32_000, stake_after: 31_680 }];
        let mut log = PenaltyLog::open_with(&d, 0, 30, DEFAULT_MAX_BYTES).unwrap();
        let t = |month: &str| month_start(month).unwrap() + 100;
        log.record(1, [1; 32], t("2026-06"), &ev).unwrap();
        log.record(2, [2; 32], t("2026-07"), &ev).unwrap();
        log.record(3, [3; 32], t("2026-12"), &ev).unwrap(); // opens December: June and July are older than 30 days
        let files = month_files(&d);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "2026-12");
        let s = read_summary(&d);
        assert_eq!(s["months"]["2026-06"][hx(&[4; 32])]["livenessSlashes"], 1);
        assert_eq!(s["months"]["2026-07"][hx(&[4; 32])]["livenessSlashWei"], "320");
        // Size cap: a cap of 1 byte folds everything but the newest month.
        let d2 = tmpdir("cap");
        let mut log = PenaltyLog::open_with(&d2, 0, 100_000, 1).unwrap();
        log.record(1, [1; 32], t("2026-10"), &ev).unwrap();
        log.record(2, [2; 32], t("2026-11"), &ev).unwrap();
        log.record(3, [3; 32], t("2026-12"), &ev).unwrap();
        assert_eq!(month_files(&d2).len(), 1);
        assert_eq!(read_summary(&d2)["months"].as_object().unwrap().len(), 2);
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn coverage_starts_where_the_log_was_created() {
        let d = tmpdir("coverage");
        // A node that already has 2299 blocks starts a log: it covers from 2300.
        let log = PenaltyLog::open(&d, 2299).unwrap();
        assert_eq!(log.coverage_from, 2300);
        drop(log);
        // Reopened later at a higher height: still 2300.
        assert_eq!(PenaltyLog::open(&d, 2500).unwrap().coverage_from, 2300);
        // A log created at genesis covers the whole chain.
        let d2 = tmpdir("coverage0");
        assert_eq!(PenaltyLog::open(&d2, 0).unwrap().coverage_from, 1);
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn blocks_that_went_by_without_the_log_are_a_gap() {
        let d = tmpdir("gap");
        let ev = vec![PenaltyEvent { kind: "unjail", address: [1; 32], amount_wei: 0, stake_before: 1, stake_after: 1 }];
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        assert!(log.complete());
        log.record(10, [1; 32], 1_796_169_600, &ev).unwrap();
        log.record(20, [2; 32], 1_796_169_700, &ev).unwrap(); // tip 20 saved with the record
        drop(log);
        // Same height: no gap.
        let log = PenaltyLog::open(&d, 20).unwrap();
        assert!(log.complete() && log.gaps().is_empty());
        drop(log);
        // The node ran on to 50 with a version that did not log: possible gap 21..=50.
        let mut log = PenaltyLog::open(&d, 50).unwrap();
        assert_eq!(log.gaps(), &[(21, 50)]);
        assert!(!log.complete());
        assert_eq!(log.coverage_json()["complete"], false);
        log.record(60, [3; 32], 1_796_169_800, &ev).unwrap();
        drop(log);
        // Reopened at the same height: the gap stays, no new one.
        let log = PenaltyLog::open(&d, 60).unwrap();
        assert_eq!(log.gaps(), &[(21, 50)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_after_blocks_without_events_is_not_a_gap() {
        let d = tmpdir("restart");
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        // Quiet blocks only, none on a round number; then the process is killed.
        for height in 1..=300 {
            log.record(height, [1; 32], 1_796_169_600, &[]).unwrap();
        }
        drop(log);
        let log = PenaltyLog::open(&d, 300).unwrap();
        assert!(log.complete(), "false gap: {:?}", log.gaps());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_gap_next_to_an_older_one_is_merged() {
        let d = tmpdir("gapmerge");
        let ev = vec![PenaltyEvent { kind: "unjail", address: [1; 32], amount_wei: 0, stake_before: 1, stake_after: 1 }];
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        log.record(10, [1; 32], 1_796_169_600, &ev).unwrap();
        drop(log);
        let log = PenaltyLog::open(&d, 30).unwrap();
        assert_eq!(log.gaps(), &[(11, 30)]);
        drop(log);
        // 30 was the tip written at open; running on to 40 without the log extends the same stretch.
        let log = PenaltyLog::open(&d, 40).unwrap();
        assert_eq!(log.gaps(), &[(11, 40)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_month_is_never_reopened_when_the_clock_goes_back() {
        let d = tmpdir("clock");
        let ev = vec![PenaltyEvent { kind: "unjail", address: [1; 32], amount_wei: 0, stake_before: 1, stake_after: 1 }];
        let mut log = PenaltyLog::open(&d, 0).unwrap();
        log.record(1, [1; 32], month_start("2026-12").unwrap() + 5, &ev).unwrap();
        log.record(2, [2; 32], month_start("2026-11").unwrap() + 5, &ev).unwrap();
        assert_eq!(month_files(&d).len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn query_params_never_drop_a_filter() {
        use serde_json::json;
        let addr = format!("0x{}", "19".repeat(32));
        let ok = parse_query_params(&json!([{"address": addr, "fromHeight": 150, "limit": 1}]), true).unwrap();
        assert_eq!(ok, QueryParams { address: Some([0x19; 32]), from_height: 150, limit: 1 });
        for empty in [json!(null), json!([]), json!([{}])] {
            assert_eq!(parse_query_params(&empty, true).unwrap().address, None);
        }
        for bad in [json!([{"adress": addr}]), json!([{"address": "zz"}]), json!([{"address": "0x19"}]),
                    json!([{"address": 5}]), json!([{"address": null}]), json!([{"limit": "1"}]),
                    json!([{"fromHeight": -1}]), json!([addr]), json!({"address": addr}),
                    json!([{}, {"address": addr}])] {
            assert!(parse_query_params(&bad, true).is_err(), "{bad}");
        }
        assert!(parse_query_params(&json!([{"fromHeight": 0, "limit": 100}]), false).is_ok());
        for bad in [json!([{"address": addr}]), json!([{"limit": 1}]), json!([{"fromHeight": 5}])] {
            assert!(parse_query_params(&bad, false).is_err(), "{bad}");
        }
    }
}
