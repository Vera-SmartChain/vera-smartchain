use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use ed25519_dalek::SigningKey;

use super::messages::*;

pub const MAX_TOTAL_PEERS: usize = 64;
pub const MAX_PEERS_PER_IP: usize = 4;
/// Slots of MAX_TOTAL_PEERS only protected peers (see `is_protected`) may take.
pub const RESERVED_PEER_SLOTS: usize = 16;
/// A protected peer that finds every slot taken by other protected peers still gets in,
/// up to this many beyond MAX_TOTAL_PEERS.
pub const PROTECTED_OVERFLOW: usize = 16;
/// Inbound connections from one network group (an IPv4 /16, an IPv6 /32) among unprotected
/// peers: one provider's address range cannot take every slot.
pub const MAX_PEERS_PER_NETGROUP: usize = 8;
/// Misbehaviour score at which a peer is disconnected (banned unless protected).
pub const BAN_SCORE: u32 = 100;
/// Score points forgiven per minute.
pub const SCORE_DECAY_PER_MIN: u32 = 10;

/// Group of addresses one operator plausibly controls. Loopback counts per address
/// (local tests and tooling).
pub fn netgroup(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => v4.octets().to_vec(),
        IpAddr::V4(v4) => v4.octets()[..2].to_vec(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => netgroup(&IpAddr::V4(v4)),
            None if v6.is_loopback() => v6.octets().to_vec(),
            None => v6.octets()[..4].to_vec(),
        },
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
/// Messages waiting for room in a slow peer's queue (each holds a copy of its message).
static DELAYED_SENDS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

/// Counts a message not sent because a peer's queue was full; says so at most once a minute.
pub fn note_dropped_message(kind: &str, addr: &SocketAddr) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static DROPPED: AtomicU64 = AtomicU64::new(0);
    static LAST_LOG: AtomicU64 = AtomicU64::new(0);
    let total = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let last = LAST_LOG.load(Ordering::Relaxed);
    if now >= last + 60 && LAST_LOG.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        eprintln!("⚠️ [P2P Wire] queue full: {} to {} not sent ({} messages not sent since start)", kind, addr, total);
    }
}
pub const BAN_DURATION_SECS: u64 = 3600; // 1 hour ban in case of attack
/// A discovered validator is dialed first only by the side with the lower pubkey, so two
/// validators that find each other do not open crossed connections that evict each
/// other (pubkey dedup). The higher side dials too once this grace period has passed
/// without a connection (e.g. the lower side cannot reach it through NAT).
pub const DISCOVERY_DIAL_GRACE_SECS: u64 = 60;

/// A validator learned through a signed `PeerAnnounce`.
#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub addr: SocketAddr,
    pub announce: PeerAnnounce,
    pub first_seen: std::time::Instant,
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub node_pubkey: [u8; 32],
    pub height: u64,
    pub last_seen: u64,
    pub connected_at: u64,
    pub is_outbound: bool,
    /// Capability bits from the peer's handshake (0 for nodes older than v0.2.5).
    pub features: u32,
}

pub struct PeerHandle {
    pub info: PeerInfo,
    pub tx: mpsc::Sender<P2PPayload>,
    /// Consensus messages go here when set: the writer drains it before `tx`, so a
    /// vote never waits behind thousands of gossiped transactions.
    pub prio_tx: Option<mpsc::Sender<P2PPayload>>,
    pub cancel_tx: tokio::sync::watch::Sender<bool>,
    pub conn_id: u64,
}

pub struct PeerManager {
    pub chain_id: String,
    pub signing_key: Arc<SigningKey>,
    pub peers: HashMap<SocketAddr, PeerHandle>,
    pub banned_ips: HashMap<IpAddr, u64>,
    pub seed_nodes: Vec<SocketAddr>,
    pub seen_hashes: HashSet<[u8; 32]>,
    pub seen_hashes_order: VecDeque<[u8; 32]>,
    /// Validators learned via PeerAnnounce, keyed by validator pubkey (latest announce wins).
    pub discovered: HashMap<[u8; 32], DiscoveredPeer>,
    /// Our own IP as reported by peers (AddrHint), with the number of reports.
    pub observed_ips: HashMap<IpAddr, u32>,
    /// The same from unknown peers that connected to us: used only while nothing better exists.
    pub unverified_ips: HashMap<IpAddr, u32>,
    /// Our P2P listen port, set when the listener starts.
    pub listen_port: u16,
    /// `--private-peering`: the node never announces its own address and never dials the
    /// validators it learns about, so it talks only to its seed peers (its sentry nodes).
    pub private_peering: bool,
    /// Addresses that turned out to be ourselves (e.g. our own IP listed as a seed):
    /// never dialed again.
    pub self_addrs: HashSet<SocketAddr>,
    /// Keys of the active validator set (kept up to date by the node). Their connections
    /// are protected wherever they come from.
    pub validator_keys: HashSet<[u8; 32]>,
    /// Misbehaviour score by IP: (points, time of the last update), decaying over time.
    pub scores: HashMap<IpAddr, (u32, u64)>,
    /// Last time an eviction was logged (rate limit).
    last_eviction_log: u64,
}

impl PeerManager {
    pub fn new(chain_id: &str, signing_key: Arc<SigningKey>, seeds: Vec<SocketAddr>) -> Self {
        Self {
            chain_id: chain_id.to_string(),
            signing_key,
            peers: HashMap::new(),
            banned_ips: HashMap::new(),
            seed_nodes: seeds,
            seen_hashes: HashSet::new(),
            seen_hashes_order: VecDeque::new(),
            discovered: HashMap::new(),
            observed_ips: HashMap::new(),
            unverified_ips: HashMap::new(),
            listen_port: 0,
            private_peering: false,
            self_addrs: HashSet::new(),
            validator_keys: HashSet::new(),
            scores: HashMap::new(),
            last_eviction_log: 0,
        }
    }

    /// A fresh announce of a key that is still an active validator (when the node has told
    /// us the active set; before that, any fresh announce, all of which were checked
    /// against the set when stored).
    fn live_announce(&self, node_pubkey: &[u8; 32]) -> Option<&DiscoveredPeer> {
        let now = now_secs();
        self.discovered.get(node_pubkey)
            .filter(|d| now.saturating_sub(d.announce.timestamp) <= PEER_ANNOUNCE_MAX_AGE_SECS)
            .filter(|_| self.validator_keys.is_empty() || self.validator_keys.contains(node_pubkey))
    }

    /// A key of the active validator set, or of a validator with a live announce.
    pub fn is_validator_key(&self, node_pubkey: &[u8; 32]) -> bool {
        self.validator_keys.contains(node_pubkey) || self.live_announce(node_pubkey).is_some()
    }

    /// Connections that strangers can never displace: ones we dialed, ones from a
    /// configured seed or a live announced address, and validators from any address (the
    /// channel proves the key on the connection itself).
    pub fn is_protected(&self, addr: &SocketAddr, node_pubkey: &[u8; 32], is_outbound: bool) -> bool {
        is_outbound || self.is_known(&addr.ip()) || self.is_validator_key(node_pubkey)
    }

    /// The key announced for exactly this address, if any: a dial there expects it.
    pub fn announced_key_at(&self, addr: &SocketAddr) -> Option<[u8; 32]> {
        let mut keys = self.discovered.keys().filter(|k| self.live_announce(k).map_or(false, |d| d.addr == *addr));
        match (keys.next(), keys.next()) {
            (Some(k), None) => Some(*k),
            _ => None,
        }
    }

    /// Drops announces that are no longer fresh or whose key left the active set.
    pub fn prune_discovered(&mut self) {
        let now = now_secs();
        let keys = &self.validator_keys;
        self.discovered.retain(|k, d| now.saturating_sub(d.announce.timestamp) <= PEER_ANNOUNCE_MAX_AGE_SECS
            && (keys.is_empty() || keys.contains(k)));
    }

    fn peer_is_protected(&self, h: &PeerHandle) -> bool {
        self.is_protected(&h.info.addr, &h.info.node_pubkey, h.info.is_outbound)
    }

    /// Current (decayed) misbehaviour score of an IP.
    pub fn score(&self, ip: &IpAddr) -> u32 {
        self.scores.get(ip).map_or(0, |&(points, at)| {
            points.saturating_sub((now_secs().saturating_sub(at) / 60) as u32 * SCORE_DECAY_PER_MIN)
        })
    }

    /// Adds misbehaviour points to a peer's IP. At BAN_SCORE a connected peer is
    /// disconnected, and banned unless protected (seeds, announced addresses and peers we
    /// dialed are only disconnected: they reconnect). Points for a connection that never
    /// identified itself (a bad handshake) are kept for eviction order but never ban: the
    /// address may be shared (NAT) with a validator connecting from an address it did not
    /// announce. Returns true when the peer was cut off.
    pub fn penalize(&mut self, addr: &SocketAddr, _node_pubkey: Option<&[u8; 32]>, points: u32, reason: &str) -> bool {
        let ip = addr.ip();
        let score = self.score(&ip).saturating_add(points);
        if self.scores.len() >= 4096 && !self.scores.contains_key(&ip) {
            let now = now_secs();
            self.scores.retain(|_, (p, at)| p.saturating_sub((now.saturating_sub(*at) / 60) as u32 * SCORE_DECAY_PER_MIN) > 0);
            if self.scores.len() >= 4096 {
                // Full of live scores: forget the lowest rather than stop scoring.
                if let Some(low) = self.scores.iter().min_by_key(|(_, (p, _))| *p).map(|(k, _)| *k) {
                    self.scores.remove(&low);
                }
            }
        }
        self.scores.insert(ip, (score, now_secs()));
        if score < BAN_SCORE || !self.peers.contains_key(addr) {
            return false;
        }
        self.scores.remove(&ip);
        let protected = self.is_known(&ip) || self.peers.get(addr).map_or(false, |h| self.peer_is_protected(h));
        if protected {
            println!("⚠️ [P2P DEFENSE] Disconnecting {} (misbehaviour score {}): {}", addr, score, reason);
            self.remove_peer(addr);
        } else {
            self.ban_peer(addr, reason);
        }
        true
    }

    /// Decides, once a connection is identified (handshake verified), whether it may join,
    /// making room if needed: a protected peer displaces the least valuable unprotected
    /// inbound peer; a stranger gets a free slot outside the reserved ones, or displaces a
    /// misbehaving stranger.
    pub fn admit_identified(&mut self, addr: &SocketAddr, node_pubkey: &[u8; 32], is_outbound: bool) -> Result<(), String> {
        self.peers.retain(|_, handle| !*handle.cancel_tx.borrow());
        if self.peers.contains_key(addr) {
            return Ok(()); // the new connection takes the old one's place (add_peer)
        }
        // One session per key, chosen by what both ends see alike: a new dial by the same
        // side replaces the old connection; of two crossed dials, the one started by the
        // lower key stays. Called only once the new connection is confirmed.
        if let Some(old) = self.peers.values().find(|p| p.info.node_pubkey == *node_pubkey) {
            if old.info.is_outbound != is_outbound {
                let own = self.signing_key.verifying_key().to_bytes();
                let initiator = |outbound: bool| if outbound { own } else { *node_pubkey };
                if initiator(is_outbound) > initiator(old.info.is_outbound) {
                    return Err("crossed dials: keeping the connection started by the lower key".to_string());
                }
            }
            return Ok(());
        }
        let total = self.peers.len();
        if self.is_protected(addr, node_pubkey, is_outbound) {
            if total < MAX_TOTAL_PEERS {
                return Ok(());
            }
            if let Some(victim) = self.eviction_candidate(None) {
                self.evict(victim, "room for a validator, seed or dialed peer");
                return Ok(());
            }
            if total < MAX_TOTAL_PEERS + PROTECTED_OVERFLOW {
                return Ok(());
            }
            return Err(format!("Peer limit reached ({} protected peers)", total));
        }
        // One network group cannot take every slot open to unknown peers. Checked only
        // here: a validator may connect from a group strangers crowd.
        let group = netgroup(&addr.ip());
        let same = self.peers.values()
            .filter(|h| !self.peer_is_protected(h) && netgroup(&h.info.addr.ip()) == group)
            .count();
        if same >= MAX_PEERS_PER_NETGROUP {
            return Err(format!("Peer limit for the network group of {} reached ({})", addr.ip(), MAX_PEERS_PER_NETGROUP));
        }
        let strangers = self.peers.values().filter(|h| !self.peer_is_protected(h)).count();
        if total < MAX_TOTAL_PEERS && strangers < MAX_TOTAL_PEERS - RESERVED_PEER_SLOTS {
            return Ok(());
        }
        if let Some(victim) = self.eviction_candidate(Some(addr)) {
            self.evict(victim, "room for a better-behaved peer");
            return Ok(());
        }
        Err(format!("Peer limit for unknown addresses reached ({})", MAX_TOTAL_PEERS - RESERVED_PEER_SLOTS))
    }

    /// The unprotected inbound peer to drop first: highest misbehaviour score, then the
    /// most crowded network group, then the most recent. For a stranger (`newcomer`) only a
    /// peer with a score, or one from a group much more crowded than the newcomer's, qualifies.
    fn eviction_candidate(&self, newcomer: Option<&SocketAddr>) -> Option<SocketAddr> {
        let mut groups: HashMap<Vec<u8>, usize> = HashMap::new();
        for a in self.peers.keys() {
            *groups.entry(netgroup(&a.ip())).or_default() += 1;
        }
        let best = self.peers.values()
            .filter(|h| !self.peer_is_protected(h))
            .map(|h| (self.score(&h.info.addr.ip()), groups[&netgroup(&h.info.addr.ip())], h.info.connected_at, h.info.addr))
            .max_by_key(|&(score, group, connected_at, _)| (score, group, connected_at))?;
        if let Some(n) = newcomer {
            let own_group = groups.get(&netgroup(&n.ip())).copied().unwrap_or(0);
            if best.0 == 0 && best.1 <= own_group + 1 {
                return None;
            }
        }
        Some(best.3)
    }

    fn evict(&mut self, addr: SocketAddr, why: &str) {
        let now = now_secs();
        if now >= self.last_eviction_log + 60 {
            self.last_eviction_log = now;
            println!("♻️ [P2P Wire] Disconnecting inbound peer {} to make {} (logged at most once a minute)", addr, why);
        }
        self.remove_peer(&addr);
    }

    pub fn set_features(&mut self, addr: &SocketAddr, features: u32) {
        if let Some(peer) = self.peers.get_mut(addr) {
            peer.info.features = features;
        }
    }

    pub fn is_connected_to(&self, node_pubkey: &[u8; 32]) -> bool {
        self.peers.values().any(|p| &p.info.node_pubkey == node_pubkey && !*p.cancel_tx.borrow())
    }

    /// Stores a verified announce if it is newer than the one we have for that validator.
    /// Returns true when stored (the caller then relays it).
    pub fn store_announce(&mut self, announce: PeerAnnounce, addr: SocketAddr) -> bool {
        match self.discovered.get_mut(&announce.node_pubkey) {
            Some(existing) if existing.announce.timestamp >= announce.timestamp => false,
            Some(existing) => {
                existing.addr = addr;
                existing.announce = announce;
                true
            }
            None => {
                self.discovered.insert(announce.node_pubkey, DiscoveredPeer {
                    addr,
                    announce,
                    first_seen: std::time::Instant::now(),
                });
                true
            }
        }
    }

    /// Announces still within PEER_ANNOUNCE_MAX_AGE_SECS. A validator that stops
    /// re-announcing (offline, left the set) stops being dialed and relayed.
    pub fn fresh_discovered(&self) -> impl Iterator<Item = &DiscoveredPeer> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.discovered.values()
            .filter(move |d| now.saturating_sub(d.announce.timestamp) <= PEER_ANNOUNCE_MAX_AGE_SECS)
    }

    /// Our public IP as most peers see it (None until a peer has told us).
    /// Reports from peers we dialed or know outrank any number from strangers.
    pub fn best_observed_ip(&self) -> Option<IpAddr> {
        let reports = if self.observed_ips.is_empty() { &self.unverified_ips } else { &self.observed_ips };
        reports.iter().max_by_key(|(_, n)| **n).map(|(ip, _)| *ip)
    }

    pub fn record_observed_ip(&mut self, ip: IpAddr, trusted: bool) {
        let reports = if trusted { &mut self.observed_ips } else { &mut self.unverified_ips };
        if reports.len() < 16 || reports.contains_key(&ip) {
            *reports.entry(ip).or_insert(0) += 1;
        }
    }

    /// Discovered validators we should dial now (see DISCOVERY_DIAL_GRACE_SECS).
    pub fn discovery_dial_targets(&self, my_pubkey: &[u8; 32]) -> Vec<SocketAddr> {
        if self.private_peering {
            return Vec::new();
        }
        self.fresh_discovered()
            .filter(|d| &d.announce.node_pubkey != my_pubkey)
            // A key already connected is not dialed.
            .filter(|d| !self.peers.values().any(|p| p.info.node_pubkey == d.announce.node_pubkey
                && !*p.cancel_tx.borrow()))
            .filter(|d| my_pubkey < &d.announce.node_pubkey
                || d.first_seen.elapsed().as_secs() >= DISCOVERY_DIAL_GRACE_SECS)
            .map(|d| d.addr)
            .collect()
    }

    /// Sends a discovery payload only to peers that advertised FEATURE_PEER_DISCOVERY:
    /// older nodes would fail to decode it and drop the connection.
    pub async fn broadcast_discovery(&mut self, message: P2PPayload, exclude: Option<SocketAddr>) {
        for (addr, handle) in self.peers.iter() {
            if Some(*addr) == exclude || handle.info.features & FEATURE_PEER_DISCOVERY == 0 {
                continue;
            }
            if handle.tx.try_send(message.clone()).is_err() {
                note_dropped_message(message.type_name(), addr);
            }
        }
    }

    /// A configured seed or the announced address of a validator.
    pub fn is_known(&self, ip: &IpAddr) -> bool {
        self.seed_nodes.iter().any(|a| a.ip() == *ip)
            || self.discovered.keys().any(|k| self.live_announce(k).map_or(false, |d| d.addr.ip() == *ip))
    }

    /// Checks if an IP is allowed to connect (not banned and below IP connection limit)
    pub fn check_admission(&mut self, addr: &SocketAddr) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // 1. Clear expired bans
        self.banned_ips.retain(|_, &mut expire_ts| expire_ts > now);

        // 2. Check if IP is banned
        if let Some(&expire_ts) = self.banned_ips.get(&addr.ip()) {
            let remaining = expire_ts.saturating_sub(now);
            return Err(format!(
                "IP {} is banned for malicious behavior. {}s remaining",
                addr.ip(), remaining
            ));
        }

        // 3. Purge dead/cancelled peers before evaluating limits
        self.peers.retain(|_, handle| !*handle.cancel_tx.borrow());

        // 4. Hard bound. Who may take a slot is decided once the peer is identified
        // (`admit_identified`): a validator can connect from an address nobody announced,
        // so refusing unknown addresses here would keep it out. Unidentified connections
        // are bounded by the pending-handshake limits.
        if self.peers.len() >= MAX_TOTAL_PEERS + PROTECTED_OVERFLOW {
            return Err(format!(
                "Global peer limit reached ({})",
                MAX_TOTAL_PEERS + PROTECTED_OVERFLOW
            ));
        }


        // 5. Check peer limit per IP
        let ip_count = self.peers.keys().filter(|a| a.ip() == addr.ip()).count();
        if ip_count >= MAX_PEERS_PER_IP {
            return Err(format!(
                "Concurrent connection limit for IP {} reached ({})",
                addr.ip(), MAX_PEERS_PER_IP
            ));
        }

        Ok(())
    }

    /// Adds an authenticated peer, deduplicating by node_pubkey and by addr.
    /// If an existing connection for the same node_pubkey exists, it cancels and evicts the old connection.
    pub fn add_peer(
        &mut self,
        addr: SocketAddr,
        node_pubkey: [u8; 32],
        height: u64,
        is_outbound: bool,
        tx: mpsc::Sender<P2PPayload>,
        cancel_tx: tokio::sync::watch::Sender<bool>,
        conn_id: u64,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // 1. If an old connection with the exact same addr exists, cancel and remove it
        if let Some(old) = self.peers.remove(&addr) {
            println!("🔄 [P2P Wire] Replacing existing connection for addr {} (cancelling old conn #{})", addr, old.conn_id);
            let _ = old.cancel_tx.send(true);
        }

        // 2. Deduplicate by node_pubkey: find and cancel any connection for this pubkey from other addresses
        let old_addrs: Vec<(SocketAddr, u64)> = self.peers.iter()
            .filter(|(existing_addr, peer)| peer.info.node_pubkey == node_pubkey && **existing_addr != addr)
            .map(|(existing_addr, peer)| (*existing_addr, peer.conn_id))
            .collect();

        for (old_addr, old_cid) in old_addrs {
            println!(
                "🔄 [P2P Wire] Deduplicating connection for peer pubkey 0x{}... (closing old {} conn #{})",
                hex::encode(&node_pubkey[..4]),
                old_addr,
                old_cid
            );
            if let Some(old) = self.peers.remove(&old_addr) {
                let _ = old.cancel_tx.send(true);
            }
        }

        let info = PeerInfo {
            addr,
            node_pubkey,
            height,
            last_seen: now,
            connected_at: now,
            is_outbound,
            features: 0,
        };

        self.peers.insert(addr, PeerHandle { info, tx, prio_tx: None, cancel_tx, conn_id });
    }

    /// Removes a disconnected peer only if its connection ID matches (preventing stale workers from removing newer connections)
    pub fn remove_peer_conn(&mut self, addr: &SocketAddr, conn_id: u64) -> bool {
        if let Some(peer) = self.peers.get(addr) {
            if peer.conn_id == conn_id {
                let peer = self.peers.remove(addr).unwrap();
                let _ = peer.cancel_tx.send(true);
                return true;
            }
        }
        false
    }

    /// Removes a disconnected peer and signals its cancellation
    pub fn remove_peer(&mut self, addr: &SocketAddr) {
        if let Some(peer) = self.peers.remove(addr) {
            let _ = peer.cancel_tx.send(true);
        }
    }

    /// Bans an IP for consensus violation or malicious attack and terminates connection
    pub fn ban_peer(&mut self, addr: &SocketAddr, reason: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        println!(
            "🚨 [P2P DEFENSE] Banning IP {} for 1h. Reason: {}",
            addr.ip(), reason
        );

        self.banned_ips.insert(addr.ip(), now + BAN_DURATION_SECS);
        if let Some(peer) = self.peers.remove(addr) {
            let _ = peer.cancel_tx.send(true);
        }
    }

    /// Records a seen message hash to prevent circular gossip storms (Gossip Loop)
    pub fn mark_seen(&mut self, hash: [u8; 32]) -> bool {
        if self.seen_hashes.contains(&hash) {
            return false; // Already seen
        }

        self.seen_hashes.insert(hash);
        self.seen_hashes_order.push_back(hash);

        // Keeps cache at 10,000 max items with O(1) removal
        if self.seen_hashes_order.len() > 10_000 {
            if let Some(old) = self.seen_hashes_order.pop_front() {
                self.seen_hashes.remove(&old);
            }
        }

        true // New
    }

    /// Broadcasts a message to all connected peers (optionally excluding sender) without locking during transmission
    /// Sends one consensus message to one peer (priority queue; dropped if it is full).
    /// Returns whether the message was queued for the peer.
    pub fn send_priority(&self, addr: &SocketAddr, message: P2PPayload) -> bool {
        if let Some(h) = self.peers.get(addr) {
            let ch = h.prio_tx.as_ref().unwrap_or(&h.tx);
            let kind = message.type_name();
            if ch.try_send(message).is_err() {
                note_dropped_message(kind, addr);
                return false;
            }
            return true;
        }
        false
    }

    /// Sets the priority (consensus) queue of a connected peer.
    pub fn set_priority_channel(&mut self, addr: &SocketAddr, prio_tx: mpsc::Sender<P2PPayload>) {
        if let Some(h) = self.peers.get_mut(addr) {
            h.prio_tx = Some(prio_tx);
        }
    }

    pub async fn broadcast(&mut self, message: P2PPayload, exclude: Option<SocketAddr>) {
        let needed = message.required_feature();
        let priority = message.is_consensus();
        let peer_channels: Vec<(SocketAddr, mpsc::Sender<P2PPayload>, tokio::sync::watch::Sender<bool>)> = self.peers.iter()
            .filter(|(&addr, _)| Some(addr) != exclude)
            .filter(|(_, handle)| handle.info.features & needed == needed)
            .map(|(&addr, handle)| {
                let ch = if priority { handle.prio_tx.as_ref().unwrap_or(&handle.tx) } else { &handle.tx };
                (addr, ch.clone(), handle.cancel_tx.clone())
            })
            .collect();

        let mut dead_peers = Vec::new();
        for (addr, tx, cancel_tx) in peer_channels {
            match tx.try_send(message.clone()) {
                Ok(_) => {},
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let Ok(place) = DELAYED_SENDS.try_acquire() else {
                        note_dropped_message(message.type_name(), &addr);
                        continue;
                    };
                    let msg = message.clone();
                    tokio::spawn(async move {
                        let _place = place;
                        let kind = msg.type_name();
                        if !matches!(tokio::time::timeout(std::time::Duration::from_millis(500), tx.send(msg)).await, Ok(Ok(()))) {
                            note_dropped_message(kind, &addr);
                        }
                    });
                },
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let _ = cancel_tx.send(true);
                    dead_peers.push(addr);
                }
            }
        }

        for dead in dead_peers {
            self.peers.remove(&dead);
        }
    }

    /// Returns highest known peer height
    pub fn highest_peer_height(&self) -> u64 {
        self.peers.values().map(|p| p.info.height).max().unwrap_or(0)
    }

    /// Updates last_seen and height of a peer
    pub fn touch_peer(&mut self, addr: &SocketAddr, height: Option<u64>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if let Some(peer) = self.peers.get_mut(addr) {
            peer.info.last_seen = now;
            if let Some(h) = height {
                if h > peer.info.height {
                    peer.info.height = h;
                }
            }
        }
    }
}

pub type SharedPeerManager = Arc<Mutex<PeerManager>>;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_peer_manager_admission_and_ip_limits() {
        let key = Arc::new(SigningKey::generate(&mut OsRng));
        let mut pm = PeerManager::new("vera-testnet-1", key, vec![]);

        let addr1: SocketAddr = "192.168.1.10:26656".parse().unwrap();
        assert!(pm.check_admission(&addr1).is_ok());

        // Add 4 peers from same IP with distinct node_pubkeys (maximum allowed limit)
        for port in 1000..1004 {
            let addr: SocketAddr = format!("192.168.1.10:{}", port).parse().unwrap();
            let (tx, _) = mpsc::channel(1);
            let (cancel_tx, _) = tokio::sync::watch::channel(false);
            let mut pk = [0u8; 32];
            pk[0] = (port - 1000) as u8 + 1;
            pm.add_peer(addr, pk, 10, false, tx, cancel_tx, port as u64);
        }

        // 5th connection from same IP must be rejected
        let addr5: SocketAddr = "192.168.1.10:1005".parse().unwrap();
        let res = pm.check_admission(&addr5);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Concurrent connection limit"));

        // But another IP must be accepted normally
        let addr_other: SocketAddr = "10.0.0.1:26656".parse().unwrap();
        assert!(pm.check_admission(&addr_other).is_ok());
    }

    #[test]
    fn test_peer_manager_pubkey_deduplication() {
        let key = Arc::new(SigningKey::generate(&mut OsRng));
        let mut pm = PeerManager::new("vera-testnet-1", key, vec![]);

        let pubkey_a = [42u8; 32];
        let addr1: SocketAddr = "192.168.1.10:26656".parse().unwrap();
        let addr2: SocketAddr = "192.168.1.10:26657".parse().unwrap();

        let (tx1, _) = mpsc::channel(1);
        let (cancel_tx1, cancel_rx1) = tokio::sync::watch::channel(false);
        pm.add_peer(addr1, pubkey_a, 10, false, tx1, cancel_tx1, 1);

        assert_eq!(pm.peers.len(), 1);
        assert!(!*cancel_rx1.borrow(), "Initial connection must not be cancelled");

        // Reconnect from new address with SAME node_pubkey
        let (tx2, _) = mpsc::channel(1);
        let (cancel_tx2, cancel_rx2) = tokio::sync::watch::channel(false);
        pm.add_peer(addr2, pubkey_a, 11, false, tx2, cancel_tx2, 2);

        assert_eq!(pm.peers.len(), 1, "Must have exactly 1 peer after deduplication");
        assert!(pm.peers.contains_key(&addr2), "New address must be registered");
        assert!(!pm.peers.contains_key(&addr1), "Old address must be evicted");
        assert!(*cancel_rx1.borrow(), "Old peer connection must be cancelled immediately");
        assert!(!*cancel_rx2.borrow(), "New peer connection must remain active");
    }

    #[test]
    fn test_peer_manager_remove_peer_conn_prevents_stale_eviction() {
        let key = Arc::new(SigningKey::generate(&mut OsRng));
        let mut pm = PeerManager::new("vera-testnet-1", key, vec![]);

        let pubkey_a = [99u8; 32];
        let addr: SocketAddr = "192.168.1.50:26656".parse().unwrap();

        // 1. Initial connection (conn_id = 1)
        let (tx1, _) = mpsc::channel(1);
        let (cancel_tx1, cancel_rx1) = tokio::sync::watch::channel(false);
        pm.add_peer(addr, pubkey_a, 10, false, tx1, cancel_tx1, 1);

        // 2. Peer quickly reconnects with new connection (conn_id = 2) on same addr
        let (tx2, _) = mpsc::channel(1);
        let (cancel_tx2, cancel_rx2) = tokio::sync::watch::channel(false);
        pm.add_peer(addr, pubkey_a, 11, false, tx2, cancel_tx2, 2);

        assert!(*cancel_rx1.borrow(), "Old connection was cancelled");
        assert!(!*cancel_rx2.borrow(), "New connection is active");

        // 3. Stale worker from conn_id = 1 attempts to clean up its address
        let removed_stale = pm.remove_peer_conn(&addr, 1);
        assert!(!removed_stale, "Stale worker must NOT remove newer connection");
        assert_eq!(pm.peers.len(), 1, "Peer map must retain connection #2");
        assert!(!*cancel_rx2.borrow(), "New connection must not be cancelled by stale worker");

        // 4. Proper worker from conn_id = 2 cleans up
        let removed_proper = pm.remove_peer_conn(&addr, 2);
        assert!(removed_proper, "Current worker cleans up connection #2");
        assert_eq!(pm.peers.len(), 0, "Peer map now empty");
    }

    #[test]
    fn test_peer_manager_banlist_enforcement() {
        let key = Arc::new(SigningKey::generate(&mut OsRng));
        let mut pm = PeerManager::new("vera-testnet-1", key, vec![]);

        let bad_peer: SocketAddr = "45.33.22.11:26656".parse().unwrap();
        assert!(pm.check_admission(&bad_peer).is_ok());

        // Apply ban
        pm.ban_peer(&bad_peer, "Attempted forged block injection");

        // New connection must be blocked
        let res = pm.check_admission(&bad_peer);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("is banned for malicious behavior"));
    }

    #[test]
    fn test_peer_manager_gossip_dedup_cache_o1() {
        let key = Arc::new(SigningKey::generate(&mut OsRng));
        let mut pm = PeerManager::new("vera-testnet-1", key, vec![]);

        let hash = [77u8; 32];
        assert!(pm.mark_seen(hash), "First time must be new");
        assert!(!pm.mark_seen(hash), "Second time must be detected as duplicate");
    }

    #[test]
    fn test_mini_validator_vote_crypto_roundtrip() {
        let key = SigningKey::generate(&mut OsRng);
        let block_hash = [42u8; 32];
        let vote = MiniValidatorVote::new("vera-testnet-1", 150, block_hash, &key);

        assert!(vote.verify("vera-testnet-1").is_ok());
        assert!(vote.verify("vera-mainnet").is_err(), "Incorrect Chain ID must be rejected");

        let mut tampered_vote = vote.clone();
        tampered_vote.block_hash[0] ^= 0xFF;
        assert!(tampered_vote.verify("vera-testnet-1").is_err(), "Tampered hash must fail signature verification");
    }
}
