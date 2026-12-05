pub mod messages;
pub mod wire;
pub mod link;
pub mod transport;
pub mod peer_manager;

pub use messages::*;
pub use wire::*;
pub use peer_manager::*;
use transport::{Connected, HandshakeError};

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use ed25519_dalek::SigningKey;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Events dispatched by P2P network to FullNode
#[derive(Debug, Clone)]
pub enum P2PEvent {
    NewTransaction(crate::transaction::Transaction),
    BlockProposal(crate::block::Block),
    BftVote(crate::consensus::Vote),
    MiniValidatorVote(MiniValidatorVote),
    BlockCommit(crate::block::Block),
    SyncRequest { peer_addr: SocketAddr, req: SyncRequest },
    SyncResponse { peer_addr: SocketAddr, res: SyncResponse },
    PeerConnected { addr: SocketAddr, height: u64 },
    /// Signature/freshness-checked by the receiver; validator-set membership is checked
    /// by the node event loop before the announce is stored, relayed or dialed.
    PeerAnnounce { peer_addr: SocketAddr, announce: PeerAnnounce },
    TmProposal { peer_addr: SocketAddr, proposal: TmProposal },
    TmVote { peer_addr: SocketAddr, vote: crate::consensus::Vote },
    TmCompactProposal { peer_addr: SocketAddr, compact: TmCompactProposal },
    TmProposalRequest { peer_addr: SocketAddr, height: u64, round: u64, missing: String },
    TmProposalTxs { peer_addr: SocketAddr, height: u64, round: u64, txs: Vec<crate::transaction::Transaction> },
    PeerDisconnected { addr: SocketAddr },
}

/// Stable categories of seed connection failures used to prevent log flooding
/// while preserving timing details in emitted messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedFailureType {
    TcpTimeout,
    TcpRefused,
    HsSend,
    AckTimeout,
    AckEof,
    AckReadErr,
    AckUnexpected,
    AckRejected,
    Admission,
}

impl SeedFailureType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TcpTimeout => "TcpTimeout",
            Self::TcpRefused => "TcpRefused",
            Self::HsSend => "HsSend",
            Self::AckTimeout => "AckTimeout",
            Self::AckEof => "AckEof",
            Self::AckReadErr => "AckReadErr",
            Self::AckUnexpected => "AckUnexpected",
            Self::AckRejected => "AckRejected",
            Self::Admission => "Admission",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedFailure {
    pub kind: SeedFailureType,
    pub message: String,
}

impl SeedFailure {
    pub fn new(kind: SeedFailureType, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn contains(&self, pat: &str) -> bool {
        self.message.contains(pat)
    }
}

impl std::fmt::Display for SeedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SeedFailure {}

impl std::ops::Deref for SeedFailure {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

pub struct SeedConnTracker {
    pub attempts: u32,
    pub first_failed_at: std::time::Instant,
    pub last_failure_type: Option<SeedFailureType>,
    pub last_reason: String,
}

/// Pure decision function determining whether a seed failure line should be emitted.
/// - Attempt 1: always emits (first failure).
/// - Subsequent attempts: emits only if the stable failure type changes, or every 10 attempts.
pub fn should_log(attempts: u32, last_type: Option<SeedFailureType>, current_type: SeedFailureType) -> bool {
    if attempts == 1 {
        true
    } else {
        last_type != Some(current_type) || attempts % 10 == 0
    }
}

/// Per-connection queue for consensus messages (ahead of transaction gossip).
const PRIORITY_QUEUE_LEN: usize = 1024;

pub struct P2PService {
    pub chain_id: String,
    pub peer_manager: SharedPeerManager,
    pub signing_key: Arc<SigningKey>,
    pub event_tx: mpsc::Sender<P2PEvent>,
    /// When set, gossiped transactions go here instead of `event_tx` (try_send: a flood
    /// of transactions never blocks the connection reader, so the consensus messages
    /// behind them on the same socket are not delayed).
    pub tx_event_tx: Option<mpsc::Sender<crate::transaction::Transaction>>,
    /// Bytes of the transactions in that queue; the receiver subtracts `queued_size`.
    pub tx_queue_bytes: Arc<std::sync::atomic::AtomicUsize>,
    pub local_height: Arc<AtomicU64>,
    pub seed_trackers: Arc<Mutex<std::collections::HashMap<SocketAddr, SeedConnTracker>>>,
    /// Hash of block 0: a link belongs to one chain and one genesis. Set before `start`.
    pub genesis: [u8; 32],
    /// Node key last seen at an address we dialed: a connected key is not dialed again.
    dialed_keys: Arc<Mutex<std::collections::HashMap<SocketAddr, [u8; 32]>>>,
    /// Handshake starts allowed per address and network group.
    hello_rate: Arc<std::sync::Mutex<HelloRate>>,
    /// When a peer still speaking the previous protocol was last reported, by address.
    old_protocol_seen: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, std::time::Instant>>>,
    /// Inbound connections that have not identified themselves yet, by address.
    pending: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
}

/// Most memory the transactions waiting for admission may take.
pub const MAX_QUEUED_TX_BYTES: usize = 16 * 1024 * 1024;

pub fn queued_size(tx: &crate::transaction::Transaction) -> usize {
    256 + tx.program.len() + tx.raw_evm.as_ref().map_or(0, Vec::len)
}

/// The receiver of that queue calls this for each transaction it takes out.
pub fn dequeued(queued_bytes: &std::sync::atomic::AtomicUsize, tx: &crate::transaction::Transaction) {
    queued_bytes.fetch_sub(queued_size(tx), Ordering::Relaxed);
}

/// Unidentified inbound connections accepted in total and per address. Seeds and known
/// validators do not count against the total, so strangers cannot keep them out.
pub const MAX_PENDING_HANDSHAKES: usize = 32;
pub const MAX_PENDING_HANDSHAKES_PER_IP: usize = 4;
/// Unidentified inbound connections from one network group (see `netgroup`).
pub const MAX_PENDING_HANDSHAKES_PER_NETGROUP: usize = 8;
/// Misbehaviour points for a handshake no honest node sends (see `PeerManager::penalize`).
pub const HANDSHAKE_VIOLATION_POINTS: u32 = 25;

/// Handshakes an unknown address may start: a burst, then a steady rate. The cap on
/// pending handshakes bounds how many run at once; this bounds how much work they cost.
pub const HELLO_BURST_PER_IP: f64 = 10.0;
pub const HELLO_PER_SEC_PER_IP: f64 = 0.5;
pub const HELLO_BURST_PER_NETGROUP: f64 = 30.0;
pub const HELLO_PER_SEC_PER_NETGROUP: f64 = 2.0;
const HELLO_TABLE_MAX: usize = 4096;
/// A peer still on the previous protocol is reported at most this often.
const OLD_PROTOCOL_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

#[derive(Default)]
pub struct HelloRate {
    ips: std::collections::HashMap<std::net::IpAddr, (f64, std::time::Instant)>,
    groups: std::collections::HashMap<Vec<u8>, (f64, std::time::Instant)>,
}

fn refill<K: std::hash::Hash + Eq + Clone>(table: &mut std::collections::HashMap<K, (f64, std::time::Instant)>, key: &K, burst: f64, rate: f64, now: std::time::Instant) -> f64 {
    if table.len() >= HELLO_TABLE_MAX && !table.contains_key(key) {
        table.retain(|_, (tokens, at)| *tokens + now.saturating_duration_since(*at).as_secs_f64() * rate < burst);
        if table.len() >= HELLO_TABLE_MAX {
            return 0.0; // full of busy entries: no new ones
        }
    }
    let entry = table.entry(key.clone()).or_insert((burst, now));
    entry.0 = (entry.0 + now.saturating_duration_since(entry.1).as_secs_f64() * rate).min(burst);
    entry.1 = now;
    entry.0
}

impl HelloRate {
    /// Takes one handshake from both allowances, if both have one.
    pub fn allow(&mut self, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let group = netgroup(&ip);
        let by_ip = refill(&mut self.ips, &ip, HELLO_BURST_PER_IP, HELLO_PER_SEC_PER_IP, now);
        let by_group = refill(&mut self.groups, &group, HELLO_BURST_PER_NETGROUP, HELLO_PER_SEC_PER_NETGROUP, now);
        if by_ip < 1.0 || by_group < 1.0 {
            return false;
        }
        if let Some(e) = self.ips.get_mut(&ip) {
            e.0 -= 1.0;
        }
        if let Some(e) = self.groups.get_mut(&group) {
            e.0 -= 1.0;
        }
        true
    }
}

/// One place in `P2PService::pending`, freed when dropped.
struct PendingPlace {
    pending: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    ip: std::net::IpAddr,
}

impl Drop for PendingPlace {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pending.lock() {
            if let Some(n) = map.get_mut(&self.ip) {
                *n -= 1;
                if *n == 0 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

impl P2PService {
    pub fn new(
        chain_id: &str,
        signing_key: SigningKey,
        seeds: Vec<SocketAddr>,
        event_tx: mpsc::Sender<P2PEvent>,
        local_height: Arc<AtomicU64>,
    ) -> (Self, SharedPeerManager) {
        let key_arc = Arc::new(signing_key);
        let peer_manager = Arc::new(Mutex::new(PeerManager::new(
            chain_id,
            Arc::clone(&key_arc),
            seeds,
        )));

        let service = Self {
            chain_id: chain_id.to_string(),
            peer_manager: Arc::clone(&peer_manager),
            signing_key: key_arc,
            event_tx,
            tx_event_tx: None,
            tx_queue_bytes: Default::default(),
            local_height,
            seed_trackers: Arc::new(Mutex::new(std::collections::HashMap::new())),
            genesis: [0u8; 32],
            dialed_keys: Default::default(),
            hello_rate: Default::default(),
            old_protocol_seen: Default::default(),
            pending: Default::default(),
        };

        (service, peer_manager)
    }

    /// Starts TCP listener on specified port and active connection loop
    pub async fn start(self: Arc<Self>, bind_addr: SocketAddr) -> Result<SocketAddr, String> {
        let listener = TcpListener::bind(bind_addr).await
            .map_err(|e| format!("Failed to bind P2P listener on {}: {}", bind_addr, e))?;
        let local_addr = listener.local_addr()
            .map_err(|e| format!("Failed to get local address of P2P listener: {}", e))?;

        println!("🌐 [P2P Wire] Listener listening for peer-to-peer connections on {}", local_addr);
        println!("🔐 [P2P Wire] VERA Link v1: chain {}, genesis 0x{}", self.chain_id, hex::encode(self.genesis));
        self.peer_manager.lock().await.listen_port = local_addr.port();

        // 1. Inbound connection loop
        let svc_inbound = Arc::clone(&self);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, remote_addr)) => {
                        let svc = Arc::clone(&svc_inbound);
                        tokio::spawn(async move {
                            if let Err(e) = svc.handle_inbound_connection(socket, remote_addr).await {
                                eprintln!("⚠️ [P2P Wire] Connection with {} closed: {}", remote_addr, e);
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("Error in P2P listener accept: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                }
            }
        });

        // 2. Outbound seed connection loop
        let svc_outbound = Arc::clone(&self);
        tokio::spawn(async move {
            // Seeds every 30 s (unchanged); discovered validators every 10 s so a new
            // validator joins the mesh quickly.
            let mut tick: u64 = 0;
            loop {
                if tick % 3 == 0 {
                    svc_outbound.maintain_seed_connections().await;
                }
                svc_outbound.maintain_discovered_connections().await;
                tick = tick.wrapping_add(1);
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });

        Ok(local_addr)
    }

    /// Handles an incoming TCP connection
    async fn handle_inbound_connection(
        &self,
        socket: TcpStream,
        remote_addr: SocketAddr,
    ) -> Result<(), String> {
        let t_conn = std::time::Instant::now();
        // 1. Check admission (banlist and IP limit)
        let ip = remote_addr.ip();
        let known = {
            let mut pm = self.peer_manager.lock().await;
            if let Err(e) = pm.check_admission(&remote_addr) {
                return Err(format!("Inbound admission rejected for {}: {}", remote_addr, e));
            }
            pm.is_known(&ip)
        };
        let place = {
            let mut map = self.pending.lock().map_err(|_| "pending connection table unavailable".to_string())?;
            let here = map.get(&ip).copied().unwrap_or(0);
            let group = netgroup(&ip);
            let in_group: usize = if known { 0 } else { map.iter().filter(|(a, _)| netgroup(a) == group).map(|(_, n)| *n).sum() };
            if here >= MAX_PENDING_HANDSHAKES_PER_IP
                || (!known && (map.values().sum::<usize>() >= MAX_PENDING_HANDSHAKES || in_group >= MAX_PENDING_HANDSHAKES_PER_NETGROUP))
            {
                return Ok(()); // dropping the socket closes it; not logged, a flood would fill the disk
            }
            *map.entry(ip).or_insert(0) += 1;
            PendingPlace { pending: Arc::clone(&self.pending), ip }
        };

        if !known && !self.hello_rate.lock().map_or(false, |mut r| r.allow(ip, std::time::Instant::now())) {
            return Ok(()); // closed without a line, as above
        }

        // 2. The handshake: the session exists once the peer's STATUS arrives
        let connected = match transport::answer(socket, &self.network(), &self.signing_key, self.status()).await {
            Ok(c) => c,
            Err(HandshakeError::Link(link::LinkError::BadMagic)) => {
                let now = std::time::Instant::now();
                if let Ok(mut seen) = self.old_protocol_seen.lock() {
                    seen.retain(|_, at| now.duration_since(*at) < OLD_PROTOCOL_LOG_EVERY);
                    if seen.len() < HELLO_TABLE_MAX && !seen.contains_key(&ip) {
                        seen.insert(ip, now);
                        println!("⚠️ [P2P Wire] {} speaks the previous protocol: it must upgrade to connect (logged at most every 10 minutes)", remote_addr);
                    }
                }
                return Ok(());
            }
            Err(e) => {
                // Another network or version is a misconfiguration, not counted.
                if let HandshakeError::Link(link::LinkError::BadSignature | link::LinkError::BadConfirmation | link::LinkError::BadKey | link::LinkError::WeakSecret) = e {
                    self.peer_manager.lock().await.penalize(&remote_addr, None, HANDSHAKE_VIOLATION_POINTS, "invalid handshake");
                }
                return Err(format!("Handshake with {} failed after {} ms: {}", remote_addr, t_conn.elapsed().as_millis(), e));
            }
        };

        drop(place); // identified

        // 3. Connection established: create channels and register in PeerManager
        self.spawn_peer_worker(connected, remote_addr, false).await
    }

    fn network(&self) -> link::Network {
        link::Network { chain_id: self.chain_id.clone(), genesis: self.genesis }
    }

    fn status(&self) -> transport::Status {
        transport::Status { height: self.local_height.load(Ordering::Relaxed), features: OWN_FEATURES }
    }

    /// Establishes outbound connection to a seed node
    /// Returns Ok(true) if newly connected, Ok(false) if already connected
    pub async fn connect_to_seed(&self, seed_addr: SocketAddr) -> Result<bool, SeedFailure> {
        // 1. Check admission
        {
            let mut pm = self.peer_manager.lock().await;
            if pm.peers.values().any(|p| p.info.addr == seed_addr && !*p.cancel_tx.borrow()) {
                return Ok(false); // Already connected and active
            }
            if pm.self_addrs.contains(&seed_addr) {
                return Ok(false); // this address is ourselves
            }
            if let Err(e) = pm.check_admission(&seed_addr) {
                return Err(SeedFailure::new(SeedFailureType::Admission, format!("Local admission rejected: {}", e)));
            }
        }
        let expected = {
            let known = self.dialed_keys.lock().await.get(&seed_addr).copied();
            let pm = self.peer_manager.lock().await;
            if known.map_or(false, |k| pm.is_connected_to(&k)) {
                return Ok(false); // that node is connected, whichever side dialed
            }
            pm.announced_key_at(&seed_addr)
        };

        // Print connecting only on first attempt (when no failure tracker exists for this seed)
        let is_first_attempt = {
            let trackers = self.seed_trackers.lock().await;
            !trackers.contains_key(&seed_addr)
        };
        if is_first_attempt {
            println!("🔗 [P2P Wire] Connecting to seed node {}", seed_addr);
        }
        let t_tcp = std::time::Instant::now();
        let socket = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect(seed_addr)
        ).await {
            Err(_) => {
                let ms = t_tcp.elapsed().as_millis();
                return Err(SeedFailure::new(
                    SeedFailureType::TcpTimeout,
                    format!("TCP connection timeout after {} ms", ms),
                ));
            }
            Ok(Err(e)) => {
                let ms = t_tcp.elapsed().as_millis();
                return Err(SeedFailure::new(
                    SeedFailureType::TcpRefused,
                    format!("TCP connection refused or failed after {} ms: {}", ms, e),
                ));
            }
            Ok(Ok(s)) => s,
        };

        // 2. The handshake, up to the peer's STATUS
        let t_hs = std::time::Instant::now();
        let connected = match transport::dial(socket, &self.network(), &self.signing_key, expected, self.status()).await {
            Ok(c) => c,
            Err(HandshakeError::Link(link::LinkError::OwnKey)) => {
                // Our own IP is in the seed list: remember it and stop dialing it.
                println!("ℹ️ [P2P Wire] Seed {} is this node itself; it will not be dialed again", seed_addr);
                self.peer_manager.lock().await.self_addrs.insert(seed_addr);
                return Ok(false);
            }
            Err(e) => {
                let ms = t_hs.elapsed().as_millis();
                return Err(match e {
                    HandshakeError::Timeout => SeedFailure::new(SeedFailureType::AckTimeout, format!("HandshakeAck timeout after {} ms", ms)),
                    HandshakeError::Io(e) if e.contains("eof") || e.contains("closed") || e.contains("EOF") || e.contains("reset") => SeedFailure::new(
                        SeedFailureType::AckEof, format!("HandshakeAck read EOF after {} ms (peer closed connection; it may run another version, chain or genesis, or be refusing us)", ms)),
                    HandshakeError::Io(e) => SeedFailure::new(SeedFailureType::AckReadErr, format!("HandshakeAck read error after {} ms: {}", ms, e)),
                    HandshakeError::Link(e) => SeedFailure::new(SeedFailureType::AckRejected, format!("HandshakeAck verification rejected: {:?}", e)),
                });
            }
        };
        self.dialed_keys.lock().await.insert(seed_addr, connected.peer);

        self.spawn_peer_worker(connected, seed_addr, true).await
            .map_err(|e| SeedFailure::new(SeedFailureType::Admission, format!("Local admission rejected: {}", e)))?;
        println!("✅ [P2P Wire] Authenticated connection established with seed {}", seed_addr);
        Ok(true)
    }

    /// Spawns async read/write worker for connected peer with synchronized cancellation and socket cleanup
    async fn spawn_peer_worker(
        &self,
        connected: Connected,
        remote_addr: SocketAddr,
        is_outbound: bool,
    ) -> Result<(), String> {
        let Connected { peer: node_pubkey, status, mut reader, mut writer } = connected;
        let (height, features) = (status.height, status.features);
        let (outgoing_tx, mut outgoing_rx) = mpsc::channel::<P2PPayload>(128);
        let (prio_tx, mut prio_rx) = mpsc::channel::<P2PPayload>(PRIORITY_QUEUE_LEN);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);

        let connected_at = std::time::Instant::now();
        let last_sent = Arc::new(std::sync::Mutex::new(Some("Status")));
        let last_received = Arc::new(std::sync::Mutex::new(Some("Status")));
        let disconnect_logged = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Decide the slot and register under one lock: an eviction happens only for a peer
        // that is registered at once, and concurrent handshakes cannot all pass the limits.
        {
            let mut pm = self.peer_manager.lock().await;
            pm.admit_identified(&remote_addr, &node_pubkey, is_outbound)
                .map_err(|e| format!("Admission rejected for {}: {}", remote_addr, e))?;
            pm.add_peer(remote_addr, node_pubkey, height, is_outbound, outgoing_tx.clone(), cancel_tx.clone(), conn_id);
            pm.set_features(&remote_addr, features);
            pm.set_priority_channel(&remote_addr, prio_tx);
            if features & FEATURE_PEER_DISCOVERY != 0 {
                // Tell the peer which IP we see it on, and hand it every validator we know.
                let _ = outgoing_tx.try_send(P2PPayload::AddrHint { ip: remote_addr.ip().to_string() });
                for d in pm.fresh_discovered() {
                    let _ = outgoing_tx.try_send(P2PPayload::PeerAnnounce(d.announce.clone()));
                }
            }
        }

        let _ = self.event_tx.send(P2PEvent::PeerConnected { addr: remote_addr, height }).await;

        let cancel_tx_keepalive = cancel_tx.clone();
        let keepalive_tx = outgoing_tx.clone();
        let mut cancel_rx_keepalive = cancel_rx.clone();

        // Task 0: Keepalive — send Ping every 5s with cancellation support
        tokio::spawn(async move {
            let mut nonce: u64 = 0;
            loop {
                tokio::select! {
                    _ = cancel_rx_keepalive.changed() => {
                        break;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                        nonce = nonce.wrapping_add(1);
                        if keepalive_tx.send(P2PPayload::Ping { nonce }).await.is_err() {
                            let _ = cancel_tx_keepalive.send(true);
                            break;
                        }
                    }
                }
            }
        });

        let cancel_tx_write = cancel_tx.clone();
        let mut cancel_rx_write = cancel_rx.clone();
        let pm_ref_write = Arc::clone(&self.peer_manager);
        let last_sent_write = Arc::clone(&last_sent);
        let last_received_write = Arc::clone(&last_received);
        let connected_at_write = connected_at;
        let disconnect_logged_write = Arc::clone(&disconnect_logged);

        // Task 1: Write messages from queue to TCP socket with timeout and cancellation
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_rx_write.changed() => {
                        break;
                    }
                    // Consensus first; the channel never closes while this task runs
                    // (the PeerManager holds its sender), so None is not reachable here.
                    Some(msg) = prio_rx.recv() => {
                        let msg = match msg.adapt_for(features) {
                            Some(m) => m,
                            None => continue,
                        };
                        if let Ok(mut guard) = last_sent_write.lock() {
                            *guard = Some(msg.type_name());
                        }
                        if let Err(e) = writer.send(&msg).await {
                            if !disconnect_logged_write.swap(true, Ordering::Relaxed) {
                                eprintln!("🔌 [P2P Wire] Peer {} write error after {:.2}s: {}",
                                    remote_addr, connected_at_write.elapsed().as_secs_f64(), e);
                            }
                            let _ = cancel_tx_write.send(true);
                            break;
                        }
                    }
                    msg = outgoing_rx.recv() => {
                        match msg.map(|m| m.adapt_for(features)) {
                            Some(None) => continue,
                            Some(Some(msg)) => {
                                if let Ok(mut guard) = last_sent_write.lock() {
                                    *guard = Some(msg.type_name());
                                }
                                if let Err(e) = writer.send(&msg).await {
                                    if !disconnect_logged_write.swap(true, Ordering::Relaxed) {
                                        let dur = connected_at_write.elapsed();
                                        let ls = last_sent_write.lock().ok().and_then(|g| *g).unwrap_or("None");
                                        let lr = last_received_write.lock().ok().and_then(|g| *g).unwrap_or("None");
                                        eprintln!("🔌 [P2P Wire] Peer {} write error after {:.2}s: {} (last sent: {}, last received: {})",
                                            remote_addr, dur.as_secs_f64(), e, ls, lr);
                                    }
                                    let _ = cancel_tx_write.send(true);
                                    break;
                                }
                            }
                            None => {
                                let _ = cancel_tx_write.send(true);
                                break;
                            }
                        }
                    }
                }
            }

            // Explicit TCP socket shutdown & close
            let _ = writer.shutdown().await;
            drop(writer);

            let mut pm = pm_ref_write.lock().await;
            pm.remove_peer_conn(&remote_addr, conn_id);
        });

        let cancel_tx_read = cancel_tx.clone();
        let mut cancel_rx_read = cancel_rx.clone();
        let pm_ref_read = Arc::clone(&self.peer_manager);
        let event_tx_clone = self.event_tx.clone();
        let tx_event_tx = self.tx_event_tx.clone();
        let tx_queue_bytes = Arc::clone(&self.tx_queue_bytes);
        let local_height_clone = Arc::clone(&self.local_height);
        let pong_tx = outgoing_tx.clone();
        let last_sent_read = Arc::clone(&last_sent);
        let last_received_read = Arc::clone(&last_received);
        let connected_at_read = connected_at;
        let disconnect_logged_read = Arc::clone(&disconnect_logged);
        let chain_id_read = self.chain_id.clone();

        // Task 2: Read messages from TCP socket with timeout, cancellation, and zero lock-holding during await
        tokio::spawn(async move {
            // One AddrHint per connection: a single peer must not be able to outvote others.
            let mut addr_hint_taken = false;
            loop {
                tokio::select! {
                    _ = cancel_rx_read.changed() => {
                        if !disconnect_logged_read.swap(true, Ordering::Relaxed) {
                            let dur = connected_at_read.elapsed();
                            let ls = last_sent_read.lock().ok().and_then(|g| *g).unwrap_or("None");
                            let lr = last_received_read.lock().ok().and_then(|g| *g).unwrap_or("None");
                            println!("🔌 [P2P Wire] Peer {} connection closed after {:.2}s (last sent: {}, last received: {})",
                                remote_addr, dur.as_secs_f64(), ls, lr);
                        }
                        break;
                    }
                    res = reader.recv() => {
                        match res {
                            Ok(mut payload) => {
                                // Unsigned data nothing reads: dropped before the message
                                // gets its identity, so such copies are the same message.
                                if let P2PPayload::NewTransaction(tx) = &mut payload {
                                    tx.witness = None;
                                }
                                if let Ok(mut guard) = last_received_read.lock() {
                                    *guard = Some(payload.type_name());
                                }
                                let gossip_id = payload.gossip_id(); // before taking the lock
                                let (maybe_event, maybe_pong) = {
                                    let mut pm = pm_ref_read.lock().await;
                                    pm.touch_peer(&remote_addr, None);

                                    match payload {
                                        P2PPayload::Ping { nonce } => {
                                            let current_h = local_height_clone.load(Ordering::Relaxed);
                                            let pong = P2PPayload::Pong { nonce, height: current_h };
                                            (None, Some(pong))
                                        }
                                        P2PPayload::Pong { height, .. } => {
                                            pm.touch_peer(&remote_addr, Some(height));
                                            (None, None)
                                        }
                                        P2PPayload::NewTransaction(tx) => {
                                            let hash = gossip_id.unwrap_or_else(|| tx.tx_hash());
                                            if pm.seen_hashes.contains(&hash) {
                                                (None, None)
                                            } else if let Some(ch) = &tx_event_tx {
                                                // Full = the node is behind on admissions: drop
                                                // this copy instead of stalling the socket. It is
                                                // not marked seen, so a later re-gossip gets in.
                                                let size = queued_size(&tx);
                                                if tx_queue_bytes.fetch_add(size, Ordering::Relaxed) + size <= MAX_QUEUED_TX_BYTES
                                                    && ch.try_send(tx).is_ok()
                                                {
                                                    pm.mark_seen(hash);
                                                } else {
                                                    tx_queue_bytes.fetch_sub(size, Ordering::Relaxed);
                                                }
                                                (None, None)
                                            } else if !pm.mark_seen(hash) {
                                                (None, None)
                                            } else {
                                                (Some(P2PEvent::NewTransaction(tx)), None)
                                            }
                                        }
                                        P2PPayload::BlockProposal(block) => {
                                            if gossip_id.map_or(true, |id| pm.mark_seen(id)) {
                                                (Some(P2PEvent::BlockProposal(block)), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                        P2PPayload::BftVote(vote) => {
                                            (Some(P2PEvent::BftVote(vote)), None)
                                        }
                                        P2PPayload::MiniVote(mvote) => {
                                            (Some(P2PEvent::MiniValidatorVote(mvote)), None)
                                        }
                                        P2PPayload::BlockCommit(block) => {
                                            if gossip_id.map_or(true, |id| pm.mark_seen(id)) {
                                                (Some(P2PEvent::BlockCommit(block)), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                        P2PPayload::SyncRequest(req) => {
                                            (Some(P2PEvent::SyncRequest { peer_addr: remote_addr, req }), None)
                                        }
                                        P2PPayload::SyncResponse(res) => {
                                            (Some(P2PEvent::SyncResponse { peer_addr: remote_addr, res }), None)
                                        }
                                        // Tendermint messages: exact repeats are dropped here; the
                                        // node verifies the others and relays the ones it accepts.
                                        P2PPayload::TmProposal(proposal) => {
                                            if gossip_id.map_or(true, |id| pm.mark_seen(id)) {
                                                (Some(P2PEvent::TmProposal { peer_addr: remote_addr, proposal }), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                        P2PPayload::TmVote(vote) => {
                                            if gossip_id.map_or(true, |id| pm.mark_seen(id)) {
                                                (Some(P2PEvent::TmVote { peer_addr: remote_addr, vote }), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                        P2PPayload::TmCompactProposal(compact) => {
                                            if gossip_id.map_or(true, |id| pm.mark_seen(id)) {
                                                (Some(P2PEvent::TmCompactProposal { peer_addr: remote_addr, compact }), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                        P2PPayload::TmProposalRequest { height, round, missing } => {
                                            (Some(P2PEvent::TmProposalRequest { peer_addr: remote_addr, height, round, missing }), None)
                                        }
                                        P2PPayload::TmProposalTxs { height, round, txs } => {
                                            (Some(P2PEvent::TmProposalTxs { peer_addr: remote_addr, height, round, txs }), None)
                                        }
                                        // Requested by us: delivered even though the compact form
                                        // of the same proposal was already seen.
                                        P2PPayload::TmProposalFull(proposal) => {
                                            (Some(P2PEvent::TmProposal { peer_addr: remote_addr, proposal }), None)
                                        }
                                        P2PPayload::AddrHint { ip } => {
                                            if !addr_hint_taken {
                                                addr_hint_taken = true;
                                                if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                                                    let trusted = is_outbound || pm.is_known(&remote_addr.ip());
                                                    pm.record_observed_ip(ip, trusted);
                                                }
                                            }
                                            (None, None)
                                        }
                                        P2PPayload::PeerAnnounce(announce) => {
                                            // Cheap checks here; the node checks validator-set membership.
                                            let now = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_secs())
                                                .unwrap_or(0);
                                            let mut sig_id = [0u8; 32];
                                            sig_id.copy_from_slice(&announce.signature[..32]);
                                            if announce.verify(&chain_id_read, now).is_ok() && pm.mark_seen(sig_id) {
                                                (Some(P2PEvent::PeerAnnounce { peer_addr: remote_addr, announce }), None)
                                            } else {
                                                (None, None)
                                            }
                                        }
                                    }
                                }; // pm lock dropped immediately here!

                                if let Some(pong) = maybe_pong {
                                    let _ = pong_tx.try_send(pong);
                                }

                                if let Some(evt) = maybe_event {
                                    let _ = event_tx_clone.send(evt).await;
                                }
                            }
                            Err(e) => {
                                if !disconnect_logged_read.swap(true, Ordering::Relaxed) {
                                    let dur = connected_at_read.elapsed();
                                    let ls = last_sent_read.lock().ok().and_then(|g| *g).unwrap_or("None");
                                    let lr = last_received_read.lock().ok().and_then(|g| *g).unwrap_or("None");
                                    eprintln!("🔌 [P2P Wire] Peer {} disconnected after {:.2}s: {} (last sent: {}, last received: {})",
                                        remote_addr, dur.as_secs_f64(), e, ls, lr);
                                }
                                let _ = cancel_tx_read.send(true);
                                break;
                            }
                        }
                    }
                }
            }

            // Signal writer and keepalive to terminate
            let _ = cancel_tx_read.send(true);
            drop(reader);

            let was_removed = {
                let mut pm = pm_ref_read.lock().await;
                pm.remove_peer_conn(&remote_addr, conn_id)
            };
            if was_removed {
                let _ = event_tx_clone.send(P2PEvent::PeerDisconnected { addr: remote_addr }).await;
            }
        });

        Ok(())
    }

    /// Dials validators learned through PeerAnnounce that we are not connected to yet.
    pub async fn maintain_discovered_connections(&self) {
        let my_pubkey = self.signing_key.verifying_key().to_bytes();
        let targets = self.peer_manager.lock().await.discovery_dial_targets(&my_pubkey);
        for addr in targets {
            match self.connect_to_seed(addr).await {
                Ok(true) => println!("🧭 [P2P Discovery] Connected to discovered validator at {}", addr),
                Ok(false) => {}
                Err(e) => {
                    let mut trackers = self.seed_trackers.lock().await;
                    let tracker = trackers.entry(addr).or_insert_with(|| SeedConnTracker {
                        attempts: 0,
                        first_failed_at: std::time::Instant::now(),
                        last_failure_type: None,
                        last_reason: String::new(),
                    });
                    tracker.attempts += 1;
                    if should_log(tracker.attempts, tracker.last_failure_type, e.kind) {
                        eprintln!("⚠️ [P2P Discovery] Dial to discovered validator {} failed: {} (attempt {})", addr, e.message, tracker.attempts);
                        tracker.last_failure_type = Some(e.kind);
                    }
                }
            }
        }
    }

    /// Attempts to maintain active connections with known seed nodes
    pub async fn maintain_seed_connections(&self) {
        let seeds = {
            let pm = self.peer_manager.lock().await;
            pm.seed_nodes.clone()
        };

        for seed in seeds {
            match self.connect_to_seed(seed).await {
                Ok(true) => {
                    let mut trackers = self.seed_trackers.lock().await;
                    if let Some(tracker) = trackers.remove(&seed) {
                        let elapsed = tracker.first_failed_at.elapsed().as_secs();
                        println!("✅ [P2P Wire] Seed {} reconnected after {} attempts ({} s)", seed, tracker.attempts, elapsed);
                    }
                }
                Ok(false) => {
                    let mut trackers = self.seed_trackers.lock().await;
                    if let Some(tracker) = trackers.remove(&seed) {
                        let elapsed = tracker.first_failed_at.elapsed().as_secs();
                        println!("✅ [P2P Wire] Seed {} reconnected after {} attempts ({} s)", seed, tracker.attempts, elapsed);
                    }
                }
                Err(failure) => {
                    let mut trackers = self.seed_trackers.lock().await;
                    let tracker = trackers.entry(seed).or_insert_with(|| SeedConnTracker {
                        attempts: 0,
                        first_failed_at: std::time::Instant::now(),
                        last_failure_type: None,
                        last_reason: String::new(),
                    });
                    tracker.attempts += 1;
                    let elapsed = tracker.first_failed_at.elapsed().as_secs();

                    if should_log(tracker.attempts, tracker.last_failure_type, failure.kind) {
                        if tracker.attempts == 1 {
                            eprintln!("⚠️ [P2P Wire] Seed {} connection failed: {}", seed, failure.message);
                        } else {
                            eprintln!("⚠️ [P2P Wire] Seed {} connection failed: {} (attempt {}, failing for {} s)", seed, failure.message, tracker.attempts, elapsed);
                        }
                        tracker.last_failure_type = Some(failure.kind);
                        tracker.last_reason = failure.message.clone();
                    }
                }
            }
        }
    }
}
