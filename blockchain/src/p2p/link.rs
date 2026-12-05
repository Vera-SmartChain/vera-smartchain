//! VERA Link: the authenticated channel between two nodes. Pure code, no sockets.
//!
//! Three fixed-size handshake messages (an ephemeral X25519 exchange, each side signing the
//! transcript with its node key and confirming the shared secret), then frames
//! `length (4) | type (1) | payload | tag (32)` with an implicit per-direction counter.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const MAGIC: &[u8; 8] = b"VERALINK";
pub const VERSION: u8 = 1;
pub const HELLO_LEN: usize = 8 + 1 + 4 + 32;
pub const REPLY_LEN: usize = 32 + 32 + 64 + 32;
pub const FINISH_LEN: usize = 32 + 64 + 32;
pub const TAG_LEN: usize = 32;
pub const SIGNED_LEN: usize = 23 + 32 + 32;
/// Frame type of the first frame of each direction.
pub const FRAME_STATUS: u8 = 0;
pub const MAX_STATUS: usize = 1024;
/// A whole frame (type, payload, tag) stays within the wire's frame limit.
pub const MAX_PAYLOAD: usize = super::wire::MAX_P2P_FRAME_SIZE - 1 - TAG_LEN;

/// The chain a link belongs to.
#[derive(Clone)]
pub struct Network {
    pub chain_id: String,
    pub genesis: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkError {
    BadMagic,
    Version,
    WrongNetwork,
    WeakSecret,
    BadKey,
    OwnKey,
    UnexpectedKey,
    BadSignature,
    BadConfirmation,
    BadLength,
    TooLarge,
    BadTag,
    NotStatus,
    /// An earlier failure closed this direction.
    Closed,
    Randomness,
}

/// An established link: the peer's proven node key and the two directions.
pub struct Session {
    pub peer: [u8; 32],
    pub sealer: Sealer,
    pub opener: Opener,
}

type Secret = Zeroizing<[u8; 32]>;

/// A finished handshake that has not yet heard from the peer: it names nobody.
pub struct Unconfirmed {
    peer: [u8; 32],
    sealer: Sealer,
    opener: Opener,
}

pub struct Initiator {
    net: Network,
    expected: Option<[u8; 32]>,
    secret: Secret,
}

pub struct Responder {
    own: [u8; 32],
    secret: Secret,
    t: [u8; 32],
    t2: [u8; 32],
}

/// The sending direction of a link.
pub struct Sealer {
    key: Secret,
    counter: u64,
}

/// The receiving direction of a link.
pub struct Opener {
    key: Secret,
    counter: u64,
    max_payload: usize,
    closed: bool,
}

// Every secret field is `Zeroizing`.
impl ZeroizeOnDrop for Initiator {}
impl ZeroizeOnDrop for Responder {}
impl ZeroizeOnDrop for Sealer {}
impl ZeroizeOnDrop for Opener {}

fn ephemeral() -> Result<Secret, LinkError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.try_fill_bytes(&mut secret[..]).map_err(|_| LinkError::Randomness)?;
    Ok(secret)
}

fn network_tag(net: &Network) -> [u8; 4] {
    let h = transcript("vera-link v1 network", &[net.chain_id.as_bytes(), &net.genesis]);
    [h[0], h[1], h[2], h[3]]
}

fn hello_transcript(net: &Network, e_i: &[u8], e_r: &[u8]) -> [u8; 32] {
    transcript("vera-link v1 hello", &[&[VERSION], net.chain_id.as_bytes(), &net.genesis, e_i, e_r])
}

fn shared_secret(secret: &Secret, point: &[u8]) -> Result<Secret, LinkError> {
    let point: [u8; 32] = point.try_into().map_err(|_| LinkError::BadLength)?;
    let shared = Zeroizing::new(MontgomeryPoint(point).mul_clamped(**secret).to_bytes());
    if is_zero(&shared) {
        return Err(LinkError::WeakSecret);
    }
    Ok(shared)
}

/// In constant time.
fn is_zero(value: &[u8; 32]) -> bool {
    blake3::Hash::from(*value) == blake3::Hash::from([0u8; 32])
}

fn derive(context: &str, secret: &Secret, transcript: &[u8; 32]) -> Secret {
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(&secret[..]);
    material[32..].copy_from_slice(transcript);
    Zeroizing::new(blake3::derive_key(context, &material[..]))
}

/// The proof that the owner of `node_key` also holds the shared secret. Returned as
/// `blake3::Hash`, whose comparison takes constant time.
fn confirmation(context: &str, secret: &Secret, t: &[u8; 32], over: &[u8; 32], node_key: &[u8; 32]) -> blake3::Hash {
    let key = derive(context, secret, t);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(over);
    h.update(node_key);
    h.finalize()
}

/// `node key (32) | signature (64) | confirmation (32)`, the tail of messages 2 and 3.
fn prove(key: &SigningKey, role: Role, secret: &Secret, t: &[u8; 32], over: &[u8; 32], out: &mut [u8]) {
    let node_key = key.verifying_key().to_bytes();
    let context = confirm_context(role);
    out[..32].copy_from_slice(&node_key);
    out[32..96].copy_from_slice(&key.sign(&signed_bytes(role, over, &node_key)).to_bytes());
    out[96..128].copy_from_slice(confirmation(context, secret, t, over, &node_key).as_bytes());
}

fn confirm_context(role: Role) -> &'static str {
    match role {
        Role::Initiator => "vera-link v1 confirm initiator",
        Role::Responder => "vera-link v1 confirm responder",
    }
}

/// Checks the peer's `prove`; returns its node key.
fn check(proof: &[u8], role: Role, own: &[u8; 32], expected: Option<[u8; 32]>, secret: &Secret, t: &[u8; 32], over: &[u8; 32]) -> Result<[u8; 32], LinkError> {
    let node_key: [u8; 32] = proof[..32].try_into().map_err(|_| LinkError::BadLength)?;
    let verifying = VerifyingKey::from_bytes(&node_key).map_err(|_| LinkError::BadKey)?;
    if verifying.is_weak() {
        return Err(LinkError::BadKey);
    }
    if node_key == *own {
        return Err(LinkError::OwnKey);
    }
    if expected.map_or(false, |k| k != node_key) {
        return Err(LinkError::UnexpectedKey);
    }
    let signature = Signature::from_slice(&proof[32..96]).map_err(|_| LinkError::BadSignature)?;
    verifying.verify_strict(&signed_bytes(role, over, &node_key), &signature).map_err(|_| LinkError::BadSignature)?;
    let claimed: [u8; 32] = proof[96..128].try_into().map_err(|_| LinkError::BadLength)?;
    if confirmation(confirm_context(role), secret, t, over, &node_key) != blake3::Hash::from(claimed) {
        return Err(LinkError::BadConfirmation);
    }
    Ok(node_key)
}

/// Both directions' keys, bound to every byte of the handshake, with this side's STATUS
/// frame already sealed.
fn open_link(peer: [u8; 32], secret: &Secret, t3: &[u8; 32], own_role: Role, status: &[u8]) -> Result<(Vec<u8>, Unconfirmed), LinkError> {
    let to_responder = derive("vera-link v1 traffic i>r", secret, t3);
    let to_initiator = derive("vera-link v1 traffic r>i", secret, t3);
    let (send, receive) = match own_role {
        Role::Initiator => (to_responder, to_initiator),
        Role::Responder => (to_initiator, to_responder),
    };
    let mut sealer = Sealer { key: send, counter: 0 };
    let opener = Opener { key: receive, counter: 0, max_payload: MAX_STATUS, closed: false };
    let frame = sealer.seal(FRAME_STATUS, status)?;
    Ok((frame, Unconfirmed { peer, sealer, opener }))
}

impl Initiator {
    /// Message 1. `expected` is the node key announced for the address being dialed.
    pub fn start(net: &Network, expected: Option<[u8; 32]>) -> Result<(Initiator, [u8; HELLO_LEN]), LinkError> {
        Self::begin(net, expected, ephemeral()?)
    }

    #[doc(hidden)]
    pub fn start_with_ephemeral(net: &Network, expected: Option<[u8; 32]>, secret: [u8; 32]) -> Result<(Initiator, [u8; HELLO_LEN]), LinkError> {
        Self::begin(net, expected, Zeroizing::new(secret))
    }

    fn begin(net: &Network, expected: Option<[u8; 32]>, secret: Secret) -> Result<(Initiator, [u8; HELLO_LEN]), LinkError> {
        let mut hello = [0u8; HELLO_LEN];
        hello[..8].copy_from_slice(MAGIC);
        hello[8] = VERSION;
        hello[9..13].copy_from_slice(&network_tag(net));
        hello[13..].copy_from_slice(&x25519_public(*secret));
        Ok((Initiator { net: net.clone(), expected, secret }, hello))
    }

    /// Checks message 2; returns message 3 and this side's STATUS frame.
    pub fn finish(self, key: &SigningKey, reply: &[u8], status: &[u8]) -> Result<([u8; FINISH_LEN], Vec<u8>, Unconfirmed), LinkError> {
        if reply.len() != REPLY_LEN {
            return Err(LinkError::BadLength);
        }
        if status.len() > MAX_STATUS {
            return Err(LinkError::TooLarge);
        }
        let shared = shared_secret(&self.secret, &reply[..32])?;
        let t = hello_transcript(&self.net, &x25519_public(*self.secret), &reply[..32]);
        let own = key.verifying_key().to_bytes();
        let peer = check(&reply[32..], Role::Responder, &own, self.expected, &shared, &t, &t)?;
        let t2 = transcript("vera-link v1 reply", &[&t, reply]);
        let mut finish = [0u8; FINISH_LEN];
        prove(key, Role::Initiator, &shared, &t, &t2, &mut finish);
        let t3 = transcript("vera-link v1 finish", &[&t2, &finish]);
        let (frame, link) = open_link(peer, &shared, &t3, Role::Initiator, status)?;
        Ok((finish, frame, link))
    }
}

impl Responder {
    /// Checks message 1, produces message 2.
    pub fn accept(net: &Network, key: &SigningKey, hello: &[u8]) -> Result<(Responder, [u8; REPLY_LEN]), LinkError> {
        Self::answer(net, key, hello, ephemeral)
    }

    #[doc(hidden)]
    pub fn accept_with_ephemeral(net: &Network, key: &SigningKey, hello: &[u8], secret: [u8; 32]) -> Result<(Responder, [u8; REPLY_LEN]), LinkError> {
        Self::answer(net, key, hello, || Ok(Zeroizing::new(secret)))
    }

    fn answer(net: &Network, key: &SigningKey, hello: &[u8], secret: impl FnOnce() -> Result<Secret, LinkError>) -> Result<(Responder, [u8; REPLY_LEN]), LinkError> {
        // Cheapest checks first: nothing is computed for another protocol or network.
        if hello.len() != HELLO_LEN {
            return Err(LinkError::BadLength);
        }
        if hello[..8] != MAGIC[..] {
            return Err(LinkError::BadMagic);
        }
        if hello[8] != VERSION {
            return Err(LinkError::Version);
        }
        if hello[9..13] != network_tag(net) {
            return Err(LinkError::WrongNetwork);
        }
        let secret = secret()?;
        let shared = shared_secret(&secret, &hello[13..])?;
        let mut reply = [0u8; REPLY_LEN];
        reply[..32].copy_from_slice(&x25519_public(*secret));
        let t = hello_transcript(net, &hello[13..], &reply[..32]);
        prove(key, Role::Responder, &shared, &t, &t, &mut reply[32..]);
        let t2 = transcript("vera-link v1 reply", &[&t, &reply]);
        Ok((Responder { own: key.verifying_key().to_bytes(), secret: shared, t, t2 }, reply))
    }

    /// Checks message 3; returns this side's STATUS frame.
    pub fn finish(self, finish: &[u8], status: &[u8]) -> Result<(Vec<u8>, Unconfirmed), LinkError> {
        if finish.len() != FINISH_LEN {
            return Err(LinkError::BadLength);
        }
        if status.len() > MAX_STATUS {
            return Err(LinkError::TooLarge);
        }
        let peer = check(finish, Role::Initiator, &self.own, None, &self.secret, &self.t, &self.t2)?;
        let t3 = transcript("vera-link v1 finish", &[&self.t2, finish]);
        open_link(peer, &self.secret, &t3, Role::Responder, status)
    }
}

impl Unconfirmed {
    /// Bytes that follow a length prefix, for reading the first frame: at most a STATUS.
    pub fn body_len(&mut self, prefix: [u8; 4]) -> Result<usize, LinkError> {
        self.opener.body_len(prefix)
    }

    /// The peer's first frame: the session and its STATUS.
    pub fn confirm(mut self, first_frame: &[u8]) -> Result<(Session, Vec<u8>), LinkError> {
        let (kind, status) = self.opener.open(first_frame)?;
        if kind != FRAME_STATUS {
            return Err(LinkError::NotStatus);
        }
        self.opener.set_max_payload(MAX_PAYLOAD);
        Ok((Session { peer: self.peer, sealer: self.sealer, opener: self.opener }, status))
    }
}

fn frame_tag(key: &Secret, counter: u64, prefix: &[u8], kind: u8, payload: &[u8]) -> blake3::Hash {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&counter.to_le_bytes());
    h.update(prefix);
    h.update(&[kind]);
    h.update(payload);
    h.finalize()
}

impl Sealer {
    /// One whole frame, length prefix included. Call only in the order frames are written.
    /// A payload over `MAX_PAYLOAD` is refused without using up a counter value.
    pub fn seal(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>, LinkError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(LinkError::TooLarge);
        }
        let next = self.counter.checked_add(1).ok_or(LinkError::Closed)?;
        let prefix = ((1 + payload.len() + TAG_LEN) as u32).to_be_bytes();
        let tag = frame_tag(&self.key, self.counter, &prefix, kind, payload);
        self.counter = next;
        let mut frame = Vec::with_capacity(4 + 1 + payload.len() + TAG_LEN);
        frame.extend_from_slice(&prefix);
        frame.push(kind);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(tag.as_bytes());
        Ok(frame)
    }
}

#[doc(hidden)]
impl Sealer {
    /// Tests only: the counter cannot be driven to its end otherwise.
    pub fn set_counter_for_test(&mut self, counter: u64) {
        self.counter = counter;
    }
}

#[doc(hidden)]
impl Opener {
    pub fn set_counter_for_test(&mut self, counter: u64) {
        self.counter = counter;
    }
}

impl Opener {
    /// Largest payload accepted from now on (checked before anything is allocated).
    pub fn set_max_payload(&mut self, max: usize) {
        self.max_payload = max.min(MAX_PAYLOAD);
    }

    fn close<T>(&mut self, why: LinkError) -> Result<T, LinkError> {
        self.closed = true;
        Err(why)
    }

    /// Bytes that follow a length prefix. An unacceptable length closes this direction.
    pub fn body_len(&mut self, prefix: [u8; 4]) -> Result<usize, LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let len = u32::from_be_bytes(prefix) as usize;
        if len < 1 + TAG_LEN {
            return self.close(LinkError::BadLength);
        }
        if len > 1 + self.max_payload + TAG_LEN {
            return self.close(LinkError::TooLarge);
        }
        Ok(len)
    }

    /// Opens one whole frame (length prefix included). Any error closes this direction.
    pub fn open(&mut self, frame: &[u8]) -> Result<(u8, Vec<u8>), LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let Some(prefix) = frame.get(..4).and_then(|p| <[u8; 4]>::try_from(p).ok()) else {
            return self.close(LinkError::BadLength);
        };
        let len = self.body_len(prefix)?;
        if frame.len() != 4 + len {
            return self.close(LinkError::BadLength);
        }
        let (body, tag) = frame[4..].split_at(len - TAG_LEN);
        let (kind, payload) = (body[0], &body[1..]);
        let Ok(tag) = <[u8; TAG_LEN]>::try_from(tag) else {
            return self.close(LinkError::BadLength);
        };
        // Checked before the payload is looked at; `blake3::Hash` compares in constant time.
        if frame_tag(&self.key, self.counter, &prefix, kind, payload) != blake3::Hash::from(tag) {
            return self.close(LinkError::BadTag);
        }
        let Some(next) = self.counter.checked_add(1) else {
            return self.close(LinkError::Closed);
        };
        self.counter = next;
        Ok((kind, payload.to_vec()))
    }
}

/// X25519 (RFC 7748). `None` when the result is all zero.
#[doc(hidden)]
pub fn x25519(secret: [u8; 32], point: [u8; 32]) -> Option<[u8; 32]> {
    let shared = MontgomeryPoint(point).mul_clamped(secret).to_bytes();
    (!is_zero(&shared)).then_some(shared)
}

#[doc(hidden)]
pub fn x25519_public(secret: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(secret).to_bytes()
}

/// The transcript hash `H(label, fields...)`: each part preceded by its length.
#[doc(hidden)]
pub fn transcript(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for part in std::iter::once(&label.as_bytes()).chain(fields) {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    *h.finalize().as_bytes()
}

/// What a node key signs in a handshake.
#[doc(hidden)]
pub fn signed_bytes(role: Role, transcript: &[u8; 32], node_key: &[u8; 32]) -> [u8; SIGNED_LEN] {
    let label: &[u8; 23] = match role {
        Role::Initiator => b"VERA-LINK-V1 initiator\0",
        Role::Responder => b"VERA-LINK-V1 responder\0",
    };
    let mut out = [0u8; SIGNED_LEN];
    out[..23].copy_from_slice(label);
    out[23..55].copy_from_slice(transcript);
    out[55..].copy_from_slice(node_key);
    out
}

// A sealer must never exist twice: two copies would reuse counter values.
const _: fn() = || {
    trait AmbiguousIfClone<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}
    let _ = <Sealer as AmbiguousIfClone<_>>::check;
};
