//! Host of the Tendermint engine (`crate::tendermint`) inside the node (v0.2.6).
//!
//! Turns engine outputs into signed P2P messages, timers, block building and block
//! commits, and feeds verified network messages back into the engine. One height at a
//! time; the height after the latest applied block.
//!
//! Idle heights: like CometBFT with `create_empty_blocks = false`, a height starts only
//! when the mempool has transactions or a consensus message for it arrives, so an idle
//! chain sends no consensus traffic and its rounds do not grow while nobody transacts.
//!
//! Crash safety (WAL): every input of the current height is appended to
//! `<data-dir>/tm_wal/<height>.wal`, and every message this validator signs is recorded
//! there and fsynced BEFORE it is broadcast. After a restart the engine is rebuilt by
//! replaying the WAL (the engine is deterministic), so locks survive restarts and the
//! validator never signs two different messages for the same (height, round, step).

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::block::{Block, ValidatorCommit};
use crate::transaction::Transaction;
use crate::consensus::{Vote, VoteType};
use crate::node::{FullNode, SharedNode};
use crate::p2p::{P2PPayload, SharedPeerManager, TmCompactProposal, TmProposal};
use crate::tendermint::{NodeId, Output, Tendermint, TimeoutKind, Value, ValueId, VoteKind};

/// Votes for nil carry the zero hash.
const NIL: [u8; 32] = [0u8; 32];
/// Bounds against a peer flooding messages for far-away heights or rounds.
const MAX_FUTURE_MESSAGES: usize = 5_000;
const MAX_ROUND_AHEAD: u64 = 1_000;
const MAX_GOSSIP_MESSAGES: usize = 4_000;
/// Re-gossip interval (the paper's liveness proof assumes reliable gossip).
const GOSSIP_EVERY: std::time::Duration = std::time::Duration::from_secs(2);
/// A decision needs only a quorum of precommits; the others arrive a little later. Before
/// building the next block the proposer waits up to this long (from the decision) for the
/// precommits of validators it heard from recently, so its last_commit credits them
/// (like CometBFT's timeout_commit, but only while someone live is missing).
const LATE_PRECOMMIT_WAIT: std::time::Duration = std::time::Duration::from_millis(300);
/// A validator counts as live for that wait if one of its votes arrived this recently.
const LIVE_VALIDATOR_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Where the time of one height goes (for the `⏱️ [TM]` log line). Only measures.
#[derive(Default)]
struct HeightTiming {
    started: Option<std::time::Instant>,
    build_ms: Option<f64>,
    proposal_at_ms: Option<f64>,
    validate_ms: Option<f64>,
    wal_ms: f64,
    precommit_at_ms: Option<f64>,
}

impl HeightTiming {
    fn since(&self) -> f64 {
        self.started.map_or(0.0, |t| t.elapsed().as_secs_f64() * 1000.0)
    }
}

fn opt_ms(v: Option<f64>) -> String {
    v.map_or("-".to_string(), |v| format!("{:.0}", v))
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockValue(pub Block);

impl Value for BlockValue {
    fn id(&self) -> ValueId {
        self.0.hash()
    }
}

/// Timer expirations, delivered back to the node event loop.
#[derive(Debug, Clone, Copy)]
pub struct TmTimeout {
    pub kind: TimeoutKind,
    pub height: u64,
    pub round: u64,
}

/// Round-dependent timeouts (the paper's timeoutX(round): must grow with the round).
pub fn timeout_duration(kind: TimeoutKind, round: u64) -> std::time::Duration {
    let ms = match kind {
        TimeoutKind::Propose => 3_000 + 1_000 * round.min(60),
        TimeoutKind::Prevote | TimeoutKind::Precommit => 1_000 + 500 * round.min(60),
    };
    std::time::Duration::from_millis(ms)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Input {
    Proposal { proposal: TmProposal, valid: bool },
    Vote(Vote),
    Value { round: u64, block: Block },
    Timeout { kind: u8, round: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum WalEntry {
    Input(Input),
    /// A message this validator signed: (step, round, block id). 0 = proposal,
    /// 1 = prevote, 2 = precommit.
    Signed { step: u8, round: u64, id: [u8; 32] },
}

/// Makes sure the log ends at a line boundary before more is appended: a complete last
/// record only gets its newline, a partial one is cut off.
fn end_last_wal_line(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        return Ok(());
    }
    let start = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let mut f = std::fs::OpenOptions::new().append(true).open(path)?;
    if serde_json::from_slice::<WalEntry>(&bytes[start..]).is_ok() {
        std::io::Write::write_all(&mut f, b"\n")?;
    } else {
        f.set_len(start as u64)?;
    }
    f.sync_data()
}

fn kind_code(kind: TimeoutKind) -> u8 {
    match kind {
        TimeoutKind::Propose => 0,
        TimeoutKind::Prevote => 1,
        TimeoutKind::Precommit => 2,
    }
}

fn kind_from(code: u8) -> TimeoutKind {
    match code {
        0 => TimeoutKind::Propose,
        1 => TimeoutKind::Prevote,
        _ => TimeoutKind::Precommit,
    }
}

pub struct TmDriver {
    chain_id: String,
    key: Option<SigningKey>,
    wal_dir: PathBuf,
    timer_tx: mpsc::Sender<TmTimeout>,
    local_height: Arc<AtomicU64>,

    /// Height being decided (latest applied + 1).
    height: u64,
    sm: Option<Tendermint<BlockValue, [u8; 64]>>,
    wal: Option<std::fs::File>,
    replaying: bool,
    signed: HashMap<(u8, u64), [u8; 32]>,
    pending_value: Option<u64>,
    future: Vec<P2PPayload>,
    gossip: Vec<P2PPayload>,
    gossip_keys: HashSet<[u8; 32]>,
    last_gossip: std::time::Instant,
    /// Buffered messages may belong to the height we just entered: replay on next tick.
    replay_future: bool,
    timing: HeightTiming,
    /// Compact proposal waiting for the txs we asked its sender for.
    pending_compact: Option<(TmCompactProposal, std::net::SocketAddr)>,
    /// VIP-004: conflicting messages signed by one key at the current height.
    equivocations: crate::open_staking::EquivocationTracker,
    /// When the current height was entered (= the previous one decided or applied).
    entered_at: std::time::Instant,
    /// Last time a valid vote of each active validator arrived.
    last_heard: HashMap<NodeId, std::time::Instant>,
    /// Block (hash) of the current height already executed successfully, with its
    /// receipts: another copy of it (the compact and the full form, or a later round
    /// proposing it again) is not executed again. Same height = same base state.
    executed: Option<([u8; 32], Vec<crate::account::ExecutionReceipt>)>,
    /// Number of proposal executions (observability and tests).
    pub proposal_executions: u64,
    /// Proposal requests answered at the current height for rounds still askable, by (peer IP, round, full form).
    /// Keyed by IP, not socket address: reconnecting does not renew a peer's budget.
    answered: HashMap<(std::net::IpAddr, u64, bool), u8>,
}

/// Answers to proposal requests: per peer IP, round and form (twice: an answer may be lost
/// with a broken link), and per peer IP over the rounds still askable (the budget renews as
/// rounds advance, so a long height never stops being answered). Each answer can be a few
/// MiB and asking costs a few bytes. A peer cannot use up anyone else's budget.
const MAX_ANSWERS_PER_REQUEST: u8 = 2;
const MAX_ANSWERS_PER_PEER: usize = 8;
/// Rounds around the current one that a proposal is answered for.
const ANSWER_ROUND_WINDOW: u64 = 2;

impl TmDriver {
    pub fn new(
        chain_id: &str,
        key: Option<SigningKey>,
        data_dir: &str,
        timer_tx: mpsc::Sender<TmTimeout>,
        local_height: Arc<AtomicU64>,
    ) -> Result<Self, String> {
        let wal_dir = std::path::Path::new(data_dir).join("tm_wal");
        std::fs::create_dir_all(&wal_dir).map_err(|e| format!("{}: {}", wal_dir.display(), e))?;
        Ok(Self {
            chain_id: chain_id.to_string(),
            key,
            wal_dir,
            timer_tx,
            local_height,
            height: 0,
            sm: None,
            wal: None,
            replaying: false,
            signed: HashMap::new(),
            pending_value: None,
            future: Vec::new(),
            gossip: Vec::new(),
            gossip_keys: HashSet::new(),
            last_gossip: std::time::Instant::now(),
            replay_future: false,
            timing: HeightTiming::default(),
            pending_compact: None,
            equivocations: Default::default(),
            entered_at: std::time::Instant::now(),
            last_heard: HashMap::new(),
            executed: None,
            proposal_executions: 0,
            answered: HashMap::new(),
        })
    }

    fn wal_path(&self, height: u64) -> PathBuf {
        self.wal_dir.join(format!("{}.wal", height))
    }

    /// Called on every tick and after any block is applied (consensus, BlockCommit or
    /// sync): moves to the next height, starts it when there is work, retries a pending
    /// GetValue, and re-gossips.
    pub async fn tick(&mut self, node: &SharedNode, pm: &SharedPeerManager) {
        let (next, active, has_txs) = {
            let n = node.read().await;
            (n.height + 1, n.tendermint_active(n.height + 1), !n.mempool.is_empty())
        };
        if !active {
            return;
        }
        if next != self.height {
            // Moved by a block from the network / sync, or first tick after start-up.
            self.keep_precommits_of_applied_block(node).await;
            self.enter_height(next);
        }
        if self.sm.is_none() && self.wal_path(self.height).exists() {
            // A WAL for this height means we crashed in the middle of it: resume now.
            self.start(node, pm).await;
        }
        if self.replay_future {
            self.replay_future = false;
            let buffered: Vec<P2PPayload> = std::mem::take(&mut self.future);
            for msg in buffered {
                self.on_message(node, pm, msg, None).await;
            }
        }
        if self.sm.is_none() && has_txs {
            self.start(node, pm).await;
        }
        if let Some(round) = self.pending_value {
            self.try_build_value(node, pm, round).await;
        }
        if self.sm.is_some() && self.last_gossip.elapsed() >= GOSSIP_EVERY {
            self.last_gossip = std::time::Instant::now();
            let msgs = self.gossip.clone();
            let mut p = pm.lock().await;
            for m in msgs {
                p.broadcast(m, None).await;
            }
        }
    }

    fn enter_height(&mut self, height: u64) {
        // Older WALs belong to applied heights.
        if let Ok(entries) = std::fs::read_dir(&self.wal_dir) {
            for e in entries.flatten() {
                let p = e.path();
                let h = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok());
                if h.map_or(false, |h| h < height) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        self.height = height;
        self.sm = None;
        self.wal = None;
        self.signed.clear();
        self.pending_value = None;
        self.gossip.clear();
        self.gossip_keys.clear();
        self.future.retain(|m| message_height(m).map_or(false, |h| h >= height));
        self.replay_future = true;
        self.timing = HeightTiming::default();
        self.pending_compact = None;
        self.entered_at = std::time::Instant::now();
        self.executed = None;
        self.answered.clear();
    }

    /// The block of the height this engine was deciding arrived from the network: the
    /// precommits the engine holds for it (ours included) still count for its certificate.
    async fn keep_precommits_of_applied_block(&mut self, node: &SharedNode) {
        let Some(sm) = &self.sm else { return };
        let mut n = node.write().await;
        if sm.height() != n.height || n.height == 0 {
            return;
        }
        let (round, id) = (n.last_commit_round, n.latest_block_hash);
        for (pk, sig) in sm.precommits_for(round, id) {
            let vote = Vote {
                chain_id: self.chain_id.clone(), height: n.height, round, block_hash: id,
                vote_type: VoteType::PreCommit, validator_pubkey: pk, signature: sig,
            };
            n.add_late_precommit(&vote);
        }
    }

    /// Whether to hold the next block back a moment for precommits still on their way:
    /// only right after the decision, and only for validators heard from recently (an
    /// offline validator never delays anything).
    fn waiting_for_late_precommits(&self, missing: &[[u8; 32]]) -> bool {
        self.entered_at.elapsed() < LATE_PRECOMMIT_WAIT
            && missing.iter().any(|pk| self.last_heard.get(pk).map_or(false, |t| t.elapsed() < LIVE_VALIDATOR_WINDOW))
    }

    /// Starts the engine for `self.height` (replaying the WAL if one exists).
    async fn start(&mut self, node: &SharedNode, pm: &SharedPeerManager) {
        if self.height == 0 || self.sm.is_some() {
            return;
        }
        let (vals, quorum, proposer_set, me_active) = {
            let n = node.read().await;
            if n.height + 1 != self.height {
                return; // our block store moved on; tick will enter the right height
            }
            let active = n.validator_set.active_validators();
            let vals: Vec<(NodeId, u128)> = active.iter().map(|v| (v.public_key, v.stake)).collect();
            let me_active = self.key.as_ref()
                .map(|k| k.verifying_key().to_bytes())
                .map_or(false, |pk| vals.iter().any(|(p, _)| *p == pk));
            (vals, n.validator_set.supermajority_threshold(), n.validator_set.clone(), me_active)
        };
        if vals.is_empty() {
            return;
        }
        let proposer: crate::tendermint::ProposerFn = Arc::new(move |h, r| {
            proposer_set.get_proposer(h, r).map(|v| v.public_key).unwrap_or([0u8; 32])
        });
        let me = if me_active { self.key.as_ref().map(|k| k.verifying_key().to_bytes()) } else { None };
        let mut sm = Tendermint::new(me, proposer);
        let first = sm.start_height(self.height, vals, quorum);
        self.timing.started = Some(std::time::Instant::now());
        self.sm = Some(sm);

        // Replay a WAL left by a crash, then keep appending to it.
        let path = self.wal_path(self.height);
        let mut replay: Vec<Input> = Vec::new();
        if let Ok(bytes) = std::fs::read(&path) {
            if let Err(e) = end_last_wal_line(&path, &bytes) {
                eprintln!("💥 [TM] Cannot repair WAL {}: {}. Not participating in this height.", path.display(), e);
                self.sm = None;
                return;
            }
            // An unreadable line is skipped, not the end: every record of a signature after
            // it still stops this validator from signing something else.
            for line in String::from_utf8_lossy(&bytes).lines() {
                match serde_json::from_str::<WalEntry>(line) {
                    Ok(WalEntry::Input(i)) => replay.push(i),
                    Ok(WalEntry::Signed { step, round, id }) => {
                        self.signed.insert((step, round), id);
                    }
                    Err(_) => {} // torn line from a crash or a full disk
                }
            }
            println!("♻️ [TM] Resuming height #{} from WAL ({} inputs, {} signed messages)",
                self.height, replay.len(), self.signed.len());
        }
        match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            Ok(f) => self.wal = Some(f),
            Err(e) => {
                eprintln!("💥 [TM] Cannot open WAL {}: {}. Not participating in this height.", path.display(), e);
                self.sm = None;
                return;
            }
        }
        println!("🟢 [TM] Height #{} started (validator: {})", self.height, me_active);

        self.replaying = true;
        self.process_outputs(node, pm, first).await;
        for input in replay {
            self.feed(node, pm, input, false).await;
        }
        self.replaying = false;
        if let Some(round) = self.pending_value {
            self.try_build_value(node, pm, round).await;
        }
    }

    /// Network message (already deduplicated by the P2P layer). `from` is the peer it
    /// came from, so it is not echoed back.
    pub async fn on_message(&mut self, node: &SharedNode, pm: &SharedPeerManager, mut msg: P2PPayload, from: Option<std::net::SocketAddr>) {
        if let P2PPayload::TmProposal(p) = &mut msg {
            // Not signed and not read: whoever relays a proposal could add it.
            p.block.transactions.iter_mut().for_each(|t| t.witness = None);
        }
        let h = match message_height(&msg) {
            Some(h) => h,
            None => return,
        };
        let ok = match &msg {
            P2PPayload::TmProposal(p) => p.verify(&self.chain_id).is_ok(),
            P2PPayload::TmVote(v) => v.chain_id == self.chain_id && v.verify().is_ok(),
            _ => false,
        };
        if !ok || h == 0 {
            return;
        }
        if h < self.height {
            // A precommit for the block just decided that missed its certificate: kept for
            // the next block's last_commit, and relayed once so the next proposer has it.
            if let P2PPayload::TmVote(v) = &msg {
                if h + 1 == self.height && v.vote_type == VoteType::PreCommit && v.block_hash != NIL {
                    // Copies of precommits already credited (the usual case) need no write lock.
                    let wanted = {
                        let n = node.read().await;
                        // Everything add_late_precommit checks except the signature (already
                        // verified): a precommit that cannot be added never takes the write lock.
                        n.height == h && n.latest_block_hash == v.block_hash && v.round == n.last_commit_round
                            && !n.last_committed_signatures.iter().any(|c| c.validator_pubkey == v.validator_pubkey)
                            && n.validator_set.active_validators().iter().any(|a| a.public_key == v.validator_pubkey)
                    };
                    let added = wanted && node.write().await.add_late_precommit(v);
                    if added {
                        self.last_heard.insert(v.validator_pubkey, std::time::Instant::now());
                        pm.lock().await.broadcast(msg.clone(), from).await;
                    }
                }
            }
            return;
        }
        // Only messages signed by active validators are kept or relayed (anyone can
        // generate keys; this stops strangers from flooding consensus traffic).
        let signer = match &msg {
            P2PPayload::TmProposal(p) => p.proposer_pubkey,
            P2PPayload::TmVote(v) => v.validator_pubkey,
            _ => return,
        };
        let is_validator = node.read().await.validator_set.active_validators()
            .iter().any(|v| v.public_key == signer);
        if !is_validator {
            return;
        }
        if let P2PPayload::TmVote(v) = &msg {
            if v.vote_type == VoteType::PreCommit {
                // bounded: only active validators get here
                self.last_heard.insert(v.validator_pubkey, std::time::Instant::now());
            }
        }
        if h > self.height || self.height == 0 {
            if self.future.len() < MAX_FUTURE_MESSAGES {
                self.future.push(msg);
            }
            return;
        }
        if let Some(sm) = &self.sm {
            let r = message_round(&msg);
            if r > sm.round() + MAX_ROUND_AHEAD {
                return;
            }
        }
        if let P2PPayload::TmProposal(p) = &msg {
            // Before it is relayed, remembered or shown to the engine: see
            // FullNode::tm_proposal_body_check. Signatures are checked with no lock held.
            let txs = p.block.transactions.clone();
            let _ = off_runtime(async move {
                crate::state_transition::preverify_signatures(&txs);
                Ok(())
            }).await;
            let unsigned_parts = match p.block.transactions.iter().try_for_each(crate::state_transition::verify_signature_cached) {
                Ok(()) => node.read().await.tm_proposal_body_check(&p.block, Block::compute_tx_root(&p.block.transactions)),
                Err(e) => Err(e),
            };
            if let Err(e) = unsigned_parts {
                eprintln!("🚫 [TM] Proposal #{} round {} ignored: its body is not what was signed ({}), from {:?}", p.height, p.round, e, from);
                return;
            }
        }
        // VIP-004: a key that signed two different messages for one round and step is
        // reported on-chain (refused by the node before activation).
        let evidence = match &msg {
            P2PPayload::TmVote(v) => self.equivocations.on_vote(v),
            P2PPayload::TmProposal(p) => self.equivocations.on_proposal(crate::open_staking::SignedProposal::from_tm(p)),
            _ => None,
        };
        if let Some(ev) = evidence {
            let who = hex::encode(&ev.offender()[..4]);
            match node.write().await.submit_evidence(&ev) {
                Ok(tx) => eprintln!("⚖️ [TM] Equivocation by 0x{}… at #{}: evidence submitted (tx 0x{}…)", who, ev.height(), hex::encode(&tx[..4])),
                Err(e) => {
                    // Not lost: the next conflicting message from this key returns it again.
                    self.equivocations.forget(&ev.offender());
                    eprintln!("⚠️ [TM] Equivocation by 0x{}… at #{}: evidence not submitted: {}", who, ev.height(), e);
                }
            }
        }
        // Relay what we accept (reliable gossip), then feed the engine. A proposal rebuilt
        // from a compact one has no receipts yet: it is relayed once they are computed.
        let rebuilt = matches!(&msg, P2PPayload::TmProposal(p) if p.block.receipts.is_empty() && !p.block.transactions.is_empty());
        if !rebuilt {
            let mut p = pm.lock().await;
            p.broadcast(msg.clone(), from).await;
            drop(p);
            self.remember_for_gossip(&msg);
        }
        if self.sm.is_none() {
            self.start(node, pm).await;
            if self.sm.is_none() {
                return;
            }
        }
        let input = match msg {
            P2PPayload::TmProposal(mut proposal) => {
                if self.timing.proposal_at_ms.is_none() {
                    self.timing.proposal_at_ms = Some(self.timing.since());
                }
                let t_validate = std::time::Instant::now();
                // Cheap checks under the lock; the re-execution runs with no lock held, so
                // RPC admissions are not stalled behind it.
                // A block built for this round names its signer (it receives the fees); one
                // proposed again from an earlier round keeps the original proposer.
                let again = proposal.valid_round.map_or(false, |vr| vr < proposal.round);
                let signer = crate::chain_hash::hash256(&proposal.proposer_pubkey);
                let snap = if again || proposal.block.header.proposer == signer {
                    node.read().await.tm_proposal_precheck(&proposal.block, proposal.round)
                } else {
                    Err("a new block does not name its signer as proposer".to_string())
                };
                let block_hash = proposal.block.hash();
                let known = self.executed.as_ref().filter(|(h, _)| *h == block_hash).map(|(_, r)| r.clone());
                let result = match snap {
                    // The body check above passed, so this copy carries the same txs.
                    Ok(_) if known.is_some() => {
                        if rebuilt {
                            proposal.block.receipts = known.unwrap_or_default();
                            let msg = P2PPayload::TmProposal(proposal.clone());
                            pm.lock().await.broadcast(msg.clone(), from).await;
                            self.remember_for_gossip(&msg);
                        }
                        Ok(())
                    }
                    Ok(snap) => {
                        let block = proposal.block.clone();
                        self.proposal_executions += 1;
                        match off_runtime(async move { FullNode::execute_proposal(snap, &block).await }).await {
                            Ok((exec, receipts)) => {
                                node.read().await.store_execution(exec);
                                if proposal.height == self.height {
                                    self.executed = Some((block_hash, receipts.clone()));
                                }
                                if rebuilt {
                                    // Same receipts as the proposer's (receipts_root checked).
                                    proposal.block.receipts = receipts;
                                    let msg = P2PPayload::TmProposal(proposal.clone());
                                    pm.lock().await.broadcast(msg.clone(), from).await;
                                    self.remember_for_gossip(&msg);
                                }
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                };
                let valid = {
                    match result {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("🚫 [TM] Proposal #{} round {} is invalid: {} (signer 0x{}…, header.proposer 0x{}…, block 0x{}…, from {:?})",
                                proposal.height, proposal.round, e, hex::encode(&proposal.proposer_pubkey[..4]),
                                hex::encode(&proposal.block.header.proposer[..4]), hex::encode(&proposal.block.hash()[..4]), from);
                            false
                        }
                    }
                };
                self.timing.validate_ms.get_or_insert(t_validate.elapsed().as_secs_f64() * 1000.0);
                Input::Proposal { proposal, valid }
            }
            P2PPayload::TmVote(v) => Input::Vote(v),
            _ => return,
        };
        self.feed(node, pm, input, true).await;
    }

    /// Compact proposal (tx hashes only): rebuilt from the mempool and handled like a full
    /// one; if some txs are not here (yet), the full proposal is asked from the sender.
    pub async fn on_compact_proposal(&mut self, node: &SharedNode, pm: &SharedPeerManager, compact: TmCompactProposal, from: std::net::SocketAddr) {
        let p = &compact.proposal;
        if p.verify(&self.chain_id).is_err() || p.height < self.height {
            return;
        }
        let hashes = match compact.hashes() {
            Ok(h) => h,
            Err(_) => return,
        };
        // Before the mempool is searched or a pending compact proposal replaced: only a
        // faithful copy of what an active validator signed.
        let accepted = {
            let n = node.read().await;
            n.validator_set.active_validators().iter().any(|v| v.public_key == p.proposer_pubkey)
                && n.tm_proposal_body_check(&p.block, Block::tx_root_of_hashes(&hashes)).is_ok()
        };
        if !accepted {
            return;
        }
        let found = node.read().await.mempool_lookup(&hashes);
        let missing: Vec<[u8; 32]> = hashes.iter().zip(&found).filter(|(_, t)| t.is_none()).map(|(h, _)| *h).collect();
        if missing.is_empty() {
            let txs: Vec<Transaction> = found.into_iter().flatten().collect();
            if Block::compute_tx_root(&txs) == p.block.header.tx_root {
                let mut proposal = compact.proposal;
                proposal.block.transactions = txs;
                self.on_message(node, pm, P2PPayload::TmProposal(proposal), Some(from)).await;
                return;
            }
        }
        // Usually txs the proposer got just before building (they travel on the normal
        // queue, the proposal on the priority one): ask for only those.
        let (height, round) = (p.height, p.round);
        let request = if missing.is_empty() || missing.len() * 2 > hashes.len() {
            String::new() // most of the block (or a tx_root mismatch): ask for all of it
        } else {
            crate::p2p::encode_hashes(&missing)
        };
        println!("📦 [TM] Compact proposal #{} round {}: {} of {} txs not in the mempool; asking {} for {}",
            height, round, missing.len(), hashes.len(), from, if request.is_empty() { "the full proposal" } else { "them" });
        self.pending_compact = Some((compact, from));
        pm.lock().await.send_priority(&from, P2PPayload::TmProposalRequest { height, round, missing: request });
    }

    /// The txs we asked for a pending compact proposal: rebuild it with them and the
    /// mempool; if it still does not match, ask for the full proposal.
    pub async fn on_proposal_txs(&mut self, node: &SharedNode, pm: &SharedPeerManager, height: u64, round: u64, txs: Vec<Transaction>, from: std::net::SocketAddr) {
        let (compact, sender) = match self.pending_compact.take() {
            Some((c, s)) if c.proposal.height == height && c.proposal.round == round => (c, s),
            other => {
                self.pending_compact = other;
                return;
            }
        };
        let hashes = match compact.hashes() {
            Ok(h) => h,
            Err(_) => return,
        };
        let received: HashMap<[u8; 32], Transaction> = txs.into_iter().map(|t| (t.tx_hash(), t)).collect();
        let found = node.read().await.mempool_lookup(&hashes);
        let rebuilt: Option<Vec<Transaction>> = hashes.iter().zip(found)
            .map(|(h, t)| t.or_else(|| received.get(h).cloned()))
            .collect();
        match rebuilt {
            Some(txs) if Block::compute_tx_root(&txs) == compact.proposal.block.header.tx_root => {
                let mut proposal = compact.proposal;
                proposal.block.transactions = txs;
                self.on_message(node, pm, P2PPayload::TmProposal(proposal), Some(from)).await;
            }
            _ => {
                println!("📦 [TM] Proposal #{} round {} still incomplete; asking {} for the full proposal", height, round, sender);
                pm.lock().await.send_priority(&sender, P2PPayload::TmProposalRequest { height, round, missing: String::new() });
            }
        }
    }

    /// The txs of a proposal we hold for (height, round) with these hashes.
    pub fn proposal_txs_for(&self, height: u64, round: u64, missing: &str) -> Option<Vec<Transaction>> {
        let wanted: HashSet<[u8; 32]> = crate::p2p::decode_hashes(missing).ok()?.into_iter().collect();
        let p = self.held_proposal(height, round)?;
        Some(p.block.transactions.iter().filter(|t| wanted.contains(&t.tx_hash())).cloned().collect())
    }

    /// Takes one answer from the peer's budget (see MAX_ANSWERS_PER_*), if any is left.
    /// Only for an answer that exists and is about to be sent (`answer_request`).
    pub fn may_answer(&mut self, peer: std::net::SocketAddr, height: u64, round: u64, full: bool) -> bool {
        let current = self.sm.as_ref().map_or(0, |sm| sm.round());
        if height != self.height || round > current.saturating_add(ANSWER_ROUND_WINDOW) || round.saturating_add(ANSWER_ROUND_WINDOW) < current {
            return false;
        }
        let ip = peer.ip();
        self.answered.retain(|&(_, r, _), _| r.saturating_add(ANSWER_ROUND_WINDOW) >= current);
        let used: usize = self.answered.iter().filter(|((i, _, _), _)| *i == ip).map(|(_, &n)| n as usize).sum();
        if used >= MAX_ANSWERS_PER_PEER {
            return false;
        }
        let n = self.answered.entry((ip, round, full)).or_insert(0);
        if *n >= MAX_ANSWERS_PER_REQUEST {
            return false;
        }
        *n += 1;
        true
    }

    /// Gives back an answer that could not be queued for the peer.
    pub fn answer_not_sent(&mut self, peer: std::net::SocketAddr, round: u64, full: bool) {
        if let Some(n) = self.answered.get_mut(&(peer.ip(), round, full)) {
            *n = n.saturating_sub(1);
        }
    }

    /// The answer to a peer's request for the proposal of (height, round) (`missing` empty)
    /// or for some of its txs, if we hold it and the peer's budget allows it.
    pub fn answer_request(&mut self, peer: std::net::SocketAddr, height: u64, round: u64, missing: &str) -> Option<P2PPayload> {
        // Nothing is copied (a proposal can be megabytes) before the budget allows it.
        self.held_proposal(height, round)?;
        if !self.may_answer(peer, height, round, missing.is_empty()) {
            return None;
        }
        if missing.is_empty() {
            self.proposal_for(height, round).map(P2PPayload::TmProposalFull)
        } else {
            self.proposal_txs_for(height, round, missing).map(|txs| P2PPayload::TmProposalTxs { height, round, txs })
        }
    }

    /// A full proposal we hold for (height, round), to answer a TmProposalRequest.
    pub fn proposal_for(&self, height: u64, round: u64) -> Option<TmProposal> {
        self.held_proposal(height, round).cloned()
    }

    fn held_proposal(&self, height: u64, round: u64) -> Option<&TmProposal> {
        self.gossip.iter().find_map(|m| match m {
            P2PPayload::TmProposal(p) if p.height == height && p.round == round && p.block.receipts.len() == p.block.transactions.len() => Some(p),
            _ => None,
        })
    }

    pub async fn on_timeout(&mut self, node: &SharedNode, pm: &SharedPeerManager, t: TmTimeout) {
        if t.height != self.height || self.sm.is_none() {
            return;
        }
        self.feed(node, pm, Input::Timeout { kind: kind_code(t.kind), round: t.round }, true).await;
    }

    fn remember_for_gossip(&mut self, msg: &P2PPayload) {
        let sig = match msg {
            P2PPayload::TmProposal(p) => p.signature,
            P2PPayload::TmVote(v) => v.signature,
            _ => return,
        };
        let mut key = [0u8; 32];
        key.copy_from_slice(&sig[..32]);
        if self.gossip.len() < MAX_GOSSIP_MESSAGES && self.gossip_keys.insert(key) {
            self.gossip.push(msg.clone());
        }
    }

    fn wal_append(&mut self, entry: &WalEntry, sync: bool) -> Result<(), String> {
        let f = self.wal.as_mut().ok_or("WAL not open")?;
        let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        let before = f.metadata().map_err(|e| e.to_string())?.len();
        let mut written = f.write_all(format!("{}\n", line).as_bytes()).map_err(|e| e.to_string());
        if written.is_ok() && sync {
            written = f.sync_data().map_err(|e| e.to_string());
        }
        if written.is_err() {
            // A partial line (full disk) would swallow the next record appended to it.
            let _ = f.set_len(before);
        }
        written
    }

    /// Feeds one input (and everything it causes) through the engine. `record` = append
    /// it to the WAL (false for WAL replay and for our own messages, which the engine
    /// regenerates deterministically).
    async fn feed(&mut self, node: &SharedNode, pm: &SharedPeerManager, input: Input, record: bool) {
        let mut queue: VecDeque<(Input, bool)> = VecDeque::new();
        queue.push_back((input, record));
        while let Some((input, record)) = queue.pop_front() {
            if record && !self.replaying {
                let t_wal = std::time::Instant::now();
                let r = self.wal_append(&WalEntry::Input(input.clone()), false);
                self.timing.wal_ms += t_wal.elapsed().as_secs_f64() * 1000.0;
                if let Err(e) = r {
                    eprintln!("💥 [TM] WAL write failed: {}. Input dropped.", e);
                    continue;
                }
            }
            let sm = match self.sm.as_mut() {
                Some(sm) => sm,
                None => return,
            };
            let outs = match input {
                Input::Proposal { proposal, valid } => sm.on_proposal(
                    proposal.height, proposal.round, BlockValue(proposal.block),
                    proposal.valid_round, proposal.proposer_pubkey, valid,
                ),
                Input::Vote(v) => {
                    let kind = match v.vote_type {
                        VoteType::PreVote => VoteKind::Prevote,
                        VoteType::PreCommit => VoteKind::Precommit,
                    };
                    let id = if v.block_hash == NIL { None } else { Some(v.block_hash) };
                    sm.on_vote(kind, v.height, v.round, id, v.validator_pubkey, v.signature)
                }
                Input::Value { round, block } => {
                    if self.pending_value == Some(round) {
                        self.pending_value = None;
                    }
                    sm.on_value(self.height, round, BlockValue(block))
                }
                Input::Timeout { kind, round } => sm.on_timeout(kind_from(kind), self.height, round),
            };
            for own in self.process_outputs(node, pm, outs).await {
                queue.push_back((own, false));
            }
        }
    }

    /// Executes engine outputs. Returns our own signed messages, to be fed back.
    async fn process_outputs(&mut self, node: &SharedNode, pm: &SharedPeerManager, outs: Vec<Output<BlockValue, [u8; 64]>>) -> Vec<Input> {
        let mut own = Vec::new();
        for o in outs {
            match o {
                Output::GetValue { round, .. } => {
                    // During WAL replay the value we proposed is in the WAL; build only after.
                    self.pending_value = Some(round);
                    if !self.replaying {
                        if let Some(input) = self.build_value(node, round).await {
                            own.push(input);
                        }
                    }
                }
                Output::Proposal { height, round, value, valid_round } => {
                    let key = match self.key.clone() {
                        Some(k) => k,
                        None => continue,
                    };
                    let id = value.id();
                    if !self.record_signed(0, round, id) {
                        continue;
                    }
                    let proposal = TmProposal::new(&self.chain_id, round, valid_round, value.0, &key);
                    println!("📤 [TM] Proposing block #{} round {} ({} txs, valid_round {:?})",
                        height, round, proposal.block.transactions.len(), valid_round);
                    let msg = P2PPayload::TmProposal(proposal.clone());
                    self.remember_for_gossip(&msg);
                    pm.lock().await.broadcast(msg, None).await;
                    own.push(Input::Proposal { proposal, valid: true });
                }
                Output::Vote { kind, height, round, id } => {
                    let key = match self.key.clone() {
                        Some(k) => k,
                        None => continue,
                    };
                    let (step, vote_type) = match kind {
                        VoteKind::Prevote => (1u8, VoteType::PreVote),
                        VoteKind::Precommit => (2u8, VoteType::PreCommit),
                    };
                    let hash = id.unwrap_or(NIL);
                    if !self.record_signed(step, round, hash) {
                        continue;
                    }
                    if step == 2 && self.timing.precommit_at_ms.is_none() {
                        self.timing.precommit_at_ms = Some(self.timing.since());
                    }
                    let vote = Vote::new(&self.chain_id, height, round, hash, vote_type, &key);
                    let msg = P2PPayload::TmVote(vote.clone());
                    self.remember_for_gossip(&msg);
                    pm.lock().await.broadcast(msg, None).await;
                    own.push(Input::Vote(vote));
                }
                Output::ScheduleTimeout { kind, height, round } => {
                    let tx = self.timer_tx.clone();
                    let d = timeout_duration(kind, round);
                    tokio::spawn(async move {
                        tokio::time::sleep(d).await;
                        let _ = tx.send(TmTimeout { kind, height, round }).await;
                    });
                }
                Output::Decide { height, round, value, commits } => {
                    self.commit(node, pm, height, round, value.0, commits).await;
                    return Vec::new();
                }
                Output::Equivocation { height, round, from } => {
                    eprintln!("⚠️ [TM] Equivocation by validator 0x{}… at #{} round {}",
                        hex::encode(&from[..4]), height, round);
                }
            }
        }
        own
    }

    /// Never sign two different messages for one (height, round, step): checked against
    /// the WAL record and fsynced before the signature leaves the node.
    fn record_signed(&mut self, step: u8, round: u64, id: [u8; 32]) -> bool {
        if let Some(prev) = self.signed.get(&(step, round)) {
            if *prev != id {
                eprintln!("💥 [TM] Refusing to sign a second, different message for #{} round {} step {}", self.height, round, step);
                return false;
            }
            return true; // same message again (e.g. after a restart)
        }
        if let Err(e) = self.wal_append(&WalEntry::Signed { step, round, id }, true) {
            eprintln!("💥 [TM] WAL fsync failed: {}. Not signing.", e);
            return false;
        }
        self.signed.insert((step, round), id);
        true
    }

    async fn build_value(&mut self, node: &SharedNode, round: u64) -> Option<Input> {
        // A proposal we already signed for this round (crash after signing) must be reused.
        if self.signed.contains_key(&(0, round)) {
            return None;
        }
        let inputs = {
            let n = node.read().await;
            if n.height + 1 != self.height || n.mempool.is_empty() {
                return None;
            }
            if n.height > 0 && self.waiting_for_late_precommits(&n.missing_from_last_commit()) {
                return None; // retried on the next tick (pending_value stays set)
            }
            n.build_inputs().ok()?
        };
        // Built and executed with no lock held (see FullNode::build_block); stored after.
        let t_build = std::time::Instant::now();
        let built = off_runtime(FullNode::build_block(inputs)).await;
        let built = match built {
            Ok(b) => {
                let mut n = node.write().await;
                if n.height + 1 != self.height {
                    return None; // the chain moved on while building
                }
                self.timing.build_ms = Some(t_build.elapsed().as_secs_f64() * 1000.0);
                Ok(n.finish_build(b))
            }
            Err(e) => Err(e),
        };
        match built {
            Ok(block) if block.header.height != self.height => {
                eprintln!("💥 [TM] Built block #{} while deciding #{}: dropped", block.header.height, self.height);
                None
            }
            Ok(mut block) => {
                block.validator_signatures.clear(); // build_proposal adds a legacy vote
                block.commit_round = 0;
                Some(Input::Value { round, block })
            }
            Err(_) => None, // empty mempool: retried on the next tick
        }
    }

    async fn try_build_value(&mut self, node: &SharedNode, pm: &SharedPeerManager, round: u64) {
        let still_proposing = self.sm.as_ref().map_or(false, |sm| sm.round() == round && !sm.is_decided());
        if !still_proposing {
            self.pending_value = None;
            return;
        }
        if let Some(input) = self.build_value(node, round).await {
            self.feed(node, pm, input, true).await;
        }
    }

    async fn commit(&mut self, node: &SharedNode, pm: &SharedPeerManager, height: u64, round: u64, mut block: Block, commits: Vec<(NodeId, [u8; 64])>) {
        block.validator_signatures = commits.into_iter().map(|(pk, sig)| ValidatorCommit::new(pk, sig)).collect();
        Block::canonicalize_commits(&mut block.validator_signatures);
        block.commit_round = round;
        let decide_at = self.timing.since();
        let t_apply = std::time::Instant::now();
        let result = {
            let mut n = node.write().await;
            if n.height + 1 != height {
                Err("height already applied".to_string())
            } else {
                n.apply_block(block.clone()).await
            }
        };
        let apply_ms = t_apply.elapsed().as_secs_f64() * 1000.0;
        match result {
            Ok(hash) => {
                // Times in ms from the start of the height: proposal received or built,
                // own precommit signed (= prevote quorum seen), decided, then apply.
                println!("⏱️ [TM] #{} {} txs | build {} | proposal at {} (validate {}) | wal {:.0} | precommit at {} | decided at {:.0} | apply {:.0} | total {:.0}",
                    height, block.transactions.len(), opt_ms(self.timing.build_ms), opt_ms(self.timing.proposal_at_ms),
                    opt_ms(self.timing.validate_ms), self.timing.wal_ms, opt_ms(self.timing.precommit_at_ms),
                    decide_at, apply_ms, self.timing.since());
                println!("✅ [TM] Block #{} COMMITTED in round {} ({} txs, {} precommits). Hash: 0x{}",
                    height, round, block.transactions.len(), block.validator_signatures.len(), hex::encode(hash));
                self.local_height.store(height, Ordering::Relaxed);
                pm.lock().await.broadcast(P2PPayload::BlockCommit(block), None).await;
            }
            Err(e) => {
                let applied_elsewhere = node.write().await.height >= height;
                if !applied_elsewhere {
                    // Keep the decided engine and the WAL: never restart this height
                    // without its locks. The block will arrive by BlockCommit / sync and
                    // the next tick then moves on.
                    eprintln!("⚠️ [TM] Decided block #{} not applied: {}. Waiting for it from the network.", height, e);
                    return;
                }
            }
        }
        // Straight to the next height (idle until there is work). Its WAL and buffered
        // messages are handled by enter_height / the next tick.
        self.enter_height(height + 1);
    }
}

/// Runs a CPU-heavy future (block execution) on a blocking thread, off the async
/// workers: on a 1-vCPU node the RPC and P2P tasks keep getting CPU time meanwhile.
async fn off_runtime<T: Send + 'static>(f: impl std::future::Future<Output = Result<T, String>> + Send + 'static) -> Result<T, String> {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || handle.block_on(f))
        .await
        .unwrap_or_else(|e| Err(format!("execution task failed: {}", e)))
}

fn message_height(msg: &P2PPayload) -> Option<u64> {
    match msg {
        P2PPayload::TmProposal(p) => Some(p.height),
        P2PPayload::TmVote(v) => Some(v.height),
        _ => None,
    }
}

fn message_round(msg: &P2PPayload) -> u64 {
    match msg {
        P2PPayload::TmProposal(p) => p.round,
        P2PPayload::TmVote(v) => v.round,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::{GenesisConfig, GenesisValidator};
    use crate::p2p::PeerManager;
    use tokio::sync::{Mutex, RwLock};

    /// Only a precommit shows that a validator is sending precommits: one that only
    /// prevotes must not hold every block back.
    #[tokio::test]
    async fn only_precommits_make_the_proposer_wait_for_a_validator() {
        let (mut cfg, key) = GenesisConfig::default_testnet();
        let other = SigningKey::from_bytes(&[21u8; 32]);
        let pk = other.verifying_key().to_bytes();
        let address = crate::account::address_to_hex(&crate::chain_hash::hash256(&pk));
        cfg.validator_allowlist.push(address.clone());
        cfg.initial_validators.push(GenesisValidator { address, stake: "32000000000000000000".into(), public_key: hex::encode(pk) });
        cfg.validator_count = 2;
        cfg.tendermint_activation_height = Some(1);
        let dir = std::env::temp_dir().join(format!("vera_heard_{}", rand::random::<u64>()));
        let node = Arc::new(RwLock::new(FullNode::load_or_init(&dir, &cfg, Some(key.clone())).unwrap()));
        let (timer_tx, _timer_rx) = mpsc::channel(64);
        let mut d = TmDriver::new(&cfg.chain_id, Some(key), &dir.to_string_lossy(), timer_tx, Arc::new(AtomicU64::new(0))).unwrap();
        let pm = Arc::new(Mutex::new(PeerManager::new(&cfg.chain_id, Arc::new(SigningKey::from_bytes(&[9u8; 32])), vec![])));
        d.tick(&node, &pm).await;
        let prevote = Vote::new(&cfg.chain_id, 1, 0, [0u8; 32], VoteType::PreVote, &other);
        d.on_message(&node, &pm, P2PPayload::TmVote(prevote), None).await;
        assert!(!d.waiting_for_late_precommits(&[pk]), "a prevote alone");
        let precommit = Vote::new(&cfg.chain_id, 1, 0, [0u8; 32], VoteType::PreCommit, &other);
        d.on_message(&node, &pm, P2PPayload::TmVote(precommit), None).await;
        assert!(d.waiting_for_late_precommits(&[pk]));
        let _ = std::fs::remove_dir_all(dir);
    }
}
