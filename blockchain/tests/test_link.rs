//! VERA Link: one test per attack of the design. Pure, no sockets.

use ed25519_dalek::{Signer, SigningKey};
use vera_blockchain::p2p::link::*;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}
fn net() -> Network {
    Network { chain_id: "vera-testnet-1".into(), genesis: [7; 32] }
}
fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// A complete handshake up to the STATUS frames, returning every message too.
fn connect(a: &SigningKey, b: &SigningKey) -> (Session, Session, [u8; HELLO_LEN], [u8; REPLY_LEN], [u8; FINISH_LEN]) {
    let (i, hello) = Initiator::start(&net(), None).unwrap();
    let (r, reply) = Responder::accept(&net(), b, &hello).unwrap();
    let (finish, status_i, ui) = i.finish(a, &reply, b"i").unwrap();
    let (status_r, ur) = r.finish(&finish, b"r").unwrap();
    let (si, got) = ui.confirm(&status_r).unwrap();
    assert_eq!(got, b"r");
    let (sr, got) = ur.confirm(&status_i).unwrap();
    assert_eq!(got, b"i");
    (si, sr, hello, reply, finish)
}

/// A dial up to the responder's answer.
fn dial(b: &SigningKey) -> (Initiator, [u8; HELLO_LEN], Responder, [u8; REPLY_LEN]) {
    let (i, hello) = Initiator::start(&net(), None).unwrap();
    let (r, reply) = Responder::accept(&net(), b, &hello).unwrap();
    (i, hello, r, reply)
}

#[test]
fn both_sides_prove_their_keys_and_exchange_frames() {
    let (a, b) = (key(1), key(2));
    let (mut si, mut sr, ..) = connect(&a, &b);
    assert_eq!(si.peer, pk(&b));
    assert_eq!(sr.peer, pk(&a));
    for n in 0..100u32 {
        let msg = n.to_le_bytes().repeat(n as usize);
        let f = si.sealer.seal(3, &msg).unwrap();
        assert_eq!(f.len(), 4 + 1 + msg.len() + TAG_LEN);
        assert_eq!(sr.opener.body_len(f[..4].try_into().unwrap()).unwrap(), f.len() - 4);
        assert_eq!(sr.opener.open(&f).unwrap(), (3, msg.clone()));
        let back = sr.sealer.seal(4, &msg).unwrap();
        assert_eq!(si.opener.open(&back).unwrap(), (4, msg));
    }
}

#[test]
fn every_connection_has_its_own_keys() {
    let (a, b) = (key(1), key(2));
    let (mut one, ..) = connect(&a, &b);
    let (mut two, mut two_r, ..) = connect(&a, &b);
    let f1 = one.sealer.seal(1, b"same").unwrap();
    assert_ne!(f1, two.sealer.seal(1, b"same").unwrap());
    assert_eq!(two_r.opener.open(&f1), Err(LinkError::BadTag), "a frame of another connection");
}

#[test]
fn a_recorded_handshake_message_is_refused_on_another_connection() {
    let (a, b) = (key(1), key(2));
    let (_, _, hello, reply, finish) = connect(&a, &b);
    // Message 2 replayed to a new dial.
    let (i, _) = Initiator::start(&net(), None).unwrap();
    assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::BadSignature));
    // Messages 1 and 3 replayed to the responder.
    let (r, _) = Responder::accept(&net(), &b, &hello).unwrap();
    assert_eq!(r.finish(&finish, b"").err(), Some(LinkError::BadSignature));
}

#[test]
fn any_changed_bit_of_the_handshake_is_refused() {
    let (a, b) = (key(1), key(2));
    for bit in 0..HELLO_LEN * 8 {
        let (i, mut hello) = Initiator::start(&net(), None).unwrap();
        hello[bit / 8] ^= 1 << (bit % 8);
        // Either the responder refuses it, or the initiator refuses the answer.
        if let Ok((_, reply)) = Responder::accept(&net(), &b, &hello) {
            assert!(i.finish(&a, &reply, b"").is_err(), "hello bit {bit}");
        }
    }
    for bit in 0..REPLY_LEN * 8 {
        let (i, _, _, mut reply) = dial(&b);
        reply[bit / 8] ^= 1 << (bit % 8);
        assert!(i.finish(&a, &reply, b"").is_err(), "reply bit {bit}");
    }
    for bit in 0..FINISH_LEN * 8 {
        let (i, _, r, reply) = dial(&b);
        let (mut finish, ..) = i.finish(&a, &reply, b"").unwrap();
        finish[bit / 8] ^= 1 << (bit % 8);
        assert!(r.finish(&finish, b"").is_err(), "finish bit {bit}");
    }
}

#[test]
fn truncated_or_extended_messages_are_refused() {
    let (a, b) = (key(1), key(2));
    let (_, _, hello, ..) = connect(&a, &b);
    for len in [0, 1, HELLO_LEN - 1, HELLO_LEN + 1] {
        let mut m = hello.to_vec();
        m.resize(len, 0);
        assert_eq!(Responder::accept(&net(), &b, &m).err(), Some(LinkError::BadLength));
    }
    let (i, _, _, reply) = dial(&b);
    assert_eq!(i.finish(&a, &reply[..REPLY_LEN - 1], b"").err(), Some(LinkError::BadLength));
    let (i, _, r, reply) = dial(&b);
    let (finish, ..) = i.finish(&a, &reply, b"").unwrap();
    assert_eq!(r.finish(&[&finish[..], &[0]].concat(), b"").err(), Some(LinkError::BadLength));
}

#[test]
fn a_man_in_the_middle_cannot_pass_as_either_side() {
    let (a, b, m) = (key(1), key(2), key(3));
    // M dials B on its own and forwards B's answer to A.
    let (ia, hello_a) = Initiator::start(&net(), None).unwrap();
    let (_, _, rb, reply_b) = dial(&b);
    assert_eq!(ia.finish(&a, &reply_b, b"").err(), Some(LinkError::BadSignature));
    // M answers A under its own key: A sees M, never B, and A's message 3 is useless to B.
    let (ia, hello_a2) = Initiator::start(&net(), None).unwrap();
    assert_ne!(hello_a, hello_a2);
    let (rm, reply_m) = Responder::accept(&net(), &m, &hello_a2).unwrap();
    let (finish_a, status_a, ua) = ia.finish(&a, &reply_m, b"a").unwrap();
    assert_eq!(rb.finish(&finish_a, b"").err(), Some(LinkError::BadSignature));
    let (status_m, um) = rm.finish(&finish_a, b"m").unwrap();
    assert_eq!(ua.confirm(&status_m).unwrap().0.peer, pk(&m));
    assert_eq!(um.confirm(&status_a).unwrap().0.peer, pk(&a));
}

/// A valid signature by a third key over the right transcript, without the shared secret:
/// the confirmation refuses it, in both directions.
#[test]
fn swapping_in_another_signed_identity_fails_the_confirmation() {
    let (a, b, m) = (key(1), key(2), key(3));
    let e_i = [0x11; 32];
    let e_r = [0x22; 32];
    let (i, hello) = Initiator::start_with_ephemeral(&net(), None, e_i).unwrap();
    let (r, reply) = Responder::accept_with_ephemeral(&net(), &b, &hello, e_r).unwrap();
    let t = transcript("vera-link v1 hello", &[&[VERSION], b"vera-testnet-1", &[7; 32], &x25519_public(e_i), &x25519_public(e_r)]);
    let swap = |message: &mut [u8], at: usize, role: Role, over: &[u8; 32]| {
        message[at..at + 32].copy_from_slice(&pk(&m));
        message[at + 32..at + 96].copy_from_slice(&m.sign(&signed_bytes(role, over, &pk(&m))).to_bytes());
    };
    let mut bad_reply = reply;
    swap(&mut bad_reply, 32, Role::Responder, &t);
    let (i2, _) = Initiator::start_with_ephemeral(&net(), None, e_i).unwrap();
    assert_eq!(i2.finish(&a, &bad_reply, b"").err(), Some(LinkError::BadConfirmation));
    let t2 = transcript("vera-link v1 reply", &[&t, &reply]);
    let (mut finish, ..) = i.finish(&a, &reply, b"").unwrap();
    swap(&mut finish, 0, Role::Initiator, &t2);
    assert_eq!(r.finish(&finish, b"").err(), Some(LinkError::BadConfirmation));
}

#[test]
fn a_node_does_not_accept_its_own_key() {
    let (a, b) = (key(1), key(2));
    let (i, _, _, reply) = dial(&a);
    assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::OwnKey));
    // The responder's own key reflected in message 3.
    let (i, _, r, reply) = dial(&b);
    let (mut finish, ..) = i.finish(&a, &reply, b"").unwrap();
    finish[..32].copy_from_slice(&pk(&b));
    assert_eq!(r.finish(&finish, b"").err(), Some(LinkError::OwnKey));
}

#[test]
fn the_dialer_refuses_another_key_than_the_announced_one() {
    let (a, b) = (key(1), key(2));
    let (i, hello) = Initiator::start(&net(), Some(pk(&key(9)))).unwrap();
    let (_, reply) = Responder::accept(&net(), &b, &hello).unwrap();
    assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::UnexpectedKey));
    let (i, hello) = Initiator::start(&net(), Some(pk(&b))).unwrap();
    let (_, reply) = Responder::accept(&net(), &b, &hello).unwrap();
    assert!(i.finish(&a, &reply, b"").is_ok());
}

/// Every encoding of a point of small order (canonical or not, either sign bit).
const WEAK_KEYS: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn a_weak_node_key_is_refused_by_both_sides() {
    let (a, b) = (key(1), key(2));
    for weak in WEAK_KEYS {
        for high in [0u8, 0x80] {
            let mut weak = hex32(weak);
            weak[31] ^= high;
            let (i, _, _, mut reply) = dial(&b);
            reply[32..64].copy_from_slice(&weak);
            assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::BadKey), "{weak:02x?}");
            let (i, _, r, reply) = dial(&b);
            let (mut finish, ..) = i.finish(&a, &reply, b"").unwrap();
            finish[..32].copy_from_slice(&weak);
            assert_eq!(r.finish(&finish, b"").err(), Some(LinkError::BadKey), "{weak:02x?}");
        }
    }
}

#[test]
fn another_chain_or_genesis_is_refused_at_the_first_message() {
    let b = key(2);
    for other in [Network { chain_id: "vera-mainnet".into(), ..net() }, Network { genesis: [8; 32], ..net() }] {
        let (_, hello) = Initiator::start(&other, None).unwrap();
        assert_eq!(Responder::accept(&net(), &b, &hello).err(), Some(LinkError::WrongNetwork));
    }
}

#[test]
fn unknown_magic_or_version_is_refused() {
    let b = key(2);
    let (_, hello) = Initiator::start(&net(), None).unwrap();
    let mut m = hello;
    m[0] = 0;
    assert_eq!(Responder::accept(&net(), &b, &m).err(), Some(LinkError::BadMagic));
    for version in [0, VERSION + 1, 255] {
        let mut v = hello;
        v[8] = version;
        assert_eq!(Responder::accept(&net(), &b, &v).err(), Some(LinkError::Version));
    }
}

/// The first bytes a node of the previous protocol sends: a four-byte frame length, the
/// message type 1, and JSON.
#[test]
fn an_old_handshake_is_recognised() {
    let body = br#"{"Handshake":{"chain_id":"vera-testnet-1","node_pubkey":[1,2,3,4,5,6,7,8]}}"#;
    let mut wire = (body.len() as u32 + 1).to_be_bytes().to_vec();
    wire.push(1);
    wire.extend_from_slice(body);
    assert_eq!(Responder::accept(&net(), &key(2), &wire[..HELLO_LEN]).err(), Some(LinkError::BadMagic));
}

const LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn low_order_ephemeral_keys_are_refused() {
    let (a, b) = (key(1), key(2));
    for point in LOW_ORDER {
        for high in [0u8, 0x80] {
            let mut point = hex32(point);
            point[31] ^= high;
            assert_eq!(x25519([0x42; 32], point), None);
            let (_, mut hello) = Initiator::start(&net(), None).unwrap();
            hello[13..45].copy_from_slice(&point);
            assert_eq!(Responder::accept(&net(), &b, &hello).err(), Some(LinkError::WeakSecret));
            let (i, _, _, mut reply) = dial(&b);
            reply[..32].copy_from_slice(&point);
            assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::WeakSecret));
        }
    }
}

#[test]
fn x25519_matches_rfc_7748() {
    assert_eq!(
        x25519(
            hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        ),
        Some(hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
    );
    assert_eq!(
        x25519(
            hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        ),
        Some(hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"))
    );
    let mut k = hex32("0900000000000000000000000000000000000000000000000000000000000000");
    let mut u = k;
    for n in 1..=1000 {
        let out = x25519(k, u).unwrap();
        u = k;
        k = out;
        if n == 1 {
            assert_eq!(k, hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
        }
    }
    assert_eq!(k, hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    let alice = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_pub = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_pub = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    assert_eq!(x25519_public(alice), alice_pub);
    assert_eq!(x25519_public(bob), bob_pub);
    let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(x25519(alice, bob_pub), Some(shared));
    assert_eq!(x25519(bob, alice_pub), Some(shared));
}

#[test]
fn own_frames_returned_to_the_sender_are_refused() {
    let (mut si, mut sr, ..) = connect(&key(1), &key(2));
    let f = si.sealer.seal(1, b"to the responder").unwrap();
    assert_eq!(si.opener.open(&f), Err(LinkError::BadTag));
    let g = sr.sealer.seal(1, b"to the initiator").unwrap();
    assert_eq!(sr.opener.open(&g), Err(LinkError::BadTag));
}

#[test]
fn altered_repeated_reordered_or_missing_frames_close_the_direction() {
    let frames = |s: &mut Session| -> Vec<Vec<u8>> { (0..3u8).map(|n| s.sealer.seal(n, &[n; 40]).unwrap()).collect() };
    // Altered: every byte (length, type, payload, tag).
    let len = 4 + 1 + 40 + TAG_LEN;
    for at in 0..len {
        let (mut si, mut sr, ..) = connect(&key(1), &key(2));
        let mut f = frames(&mut si);
        let good = f[0].clone();
        f[0][at] ^= 1;
        assert!(sr.opener.open(&f[0]).is_err(), "byte {at}");
        assert_eq!(sr.opener.open(&good), Err(LinkError::Closed), "byte {at}: no second chance");
    }
    for order in [[0usize, 0, 1], [1, 0, 2], [0, 2, 1]] {
        let (mut si, mut sr, ..) = connect(&key(1), &key(2));
        let f = frames(&mut si);
        let results: Vec<bool> = order.iter().map(|&i| sr.opener.open(&f[i]).is_ok()).collect();
        let expected: Vec<bool> = order.iter().enumerate().scan(true, |alive, (n, &i)| {
            *alive &= n == i;
            Some(*alive)
        }).collect();
        assert_eq!(results, expected, "order {order:?}");
    }
    // Inserted by someone without the key.
    let (_, mut sr, ..) = connect(&key(1), &key(2));
    let mut forged = vec![0, 0, 0, (1 + TAG_LEN) as u8, 1];
    forged.extend_from_slice(&[0; TAG_LEN]);
    assert_eq!(sr.opener.open(&forged), Err(LinkError::BadTag));
}

#[test]
fn oversized_and_undersized_lengths_are_refused_before_reading() {
    let limit = |sr: &mut Session, n: u32| sr.opener.body_len(n.to_be_bytes());
    let (_, mut sr, ..) = connect(&key(1), &key(2));
    sr.opener.set_max_payload(1000);
    assert_eq!(limit(&mut sr, (1 + 1000 + TAG_LEN) as u32), Ok(1 + 1000 + TAG_LEN));
    assert_eq!(limit(&mut sr, (1 + TAG_LEN) as u32), Ok(1 + TAG_LEN), "empty payload");
    assert_eq!(limit(&mut sr, (2 + 1000 + TAG_LEN) as u32), Err(LinkError::TooLarge));
    assert_eq!(limit(&mut sr, (1 + TAG_LEN) as u32), Err(LinkError::Closed));
    for (bad, why) in [(0, LinkError::BadLength), (TAG_LEN as u32, LinkError::BadLength), (u32::MAX, LinkError::TooLarge), ((MAX_PAYLOAD + 2 + TAG_LEN) as u32, LinkError::TooLarge)] {
        let (_, mut sr, ..) = connect(&key(1), &key(2));
        assert_eq!(limit(&mut sr, bad), Err(why), "{bad}");
    }
    // A prefix that does not match the bytes given closes the direction.
    for cut in [true, false] {
        let (mut si, mut sr, ..) = connect(&key(1), &key(2));
        let good = si.sealer.seal(1, b"abc").unwrap();
        let mut bad = good.clone();
        if cut { bad.pop(); } else { bad.push(0); }
        assert_eq!(sr.opener.open(&bad), Err(LinkError::BadLength));
        assert_eq!(sr.opener.open(&good), Err(LinkError::Closed));
    }
}

#[test]
fn an_oversized_payload_is_refused_without_using_a_counter() {
    let (mut si, mut sr, ..) = connect(&key(1), &key(2));
    assert_eq!(si.sealer.seal(1, &vec![0; MAX_PAYLOAD + 1]), Err(LinkError::TooLarge));
    let biggest = vec![9; MAX_PAYLOAD];
    let f = si.sealer.seal(1, &biggest).unwrap();
    assert_eq!(sr.opener.open(&f).unwrap(), (1, biggest));
    assert_eq!(sr.opener.open(&si.sealer.seal(2, b"").unwrap()).unwrap(), (2, Vec::new()));
}

#[test]
fn nothing_is_known_about_the_peer_before_its_status_frame() {
    let (a, b) = (key(1), key(2));
    // A frame of another connection.
    let (i, _, r, reply) = dial(&b);
    let (finish, status_i, ui) = i.finish(&a, &reply, b"i").unwrap();
    let (_, _ur) = r.finish(&finish, b"r").unwrap();
    let (i2, _, r2, reply2) = dial(&b);
    let (finish2, ..) = i2.finish(&a, &reply2, b"i").unwrap();
    let (other_status, _) = r2.finish(&finish2, b"r").unwrap();
    assert_eq!(ui.confirm(&other_status).err(), Some(LinkError::BadTag));
    // The sender's own status reflected.
    let (i, _, _, reply) = dial(&b);
    let (_, own, ui) = i.finish(&a, &reply, b"i").unwrap();
    assert_eq!(ui.confirm(&own).err(), Some(LinkError::BadTag));
    let _ = status_i;
    // Status too large.
    let (i, _, _, reply) = dial(&b);
    assert_eq!(i.finish(&a, &reply, &vec![0; MAX_STATUS + 1]).err(), Some(LinkError::TooLarge));
}

/// The test's own implementation of the encoding written in the design.
mod spec {
    use curve25519_dalek::montgomery::MontgomeryPoint;

    pub fn h(label: &str, fields: &[&[u8]]) -> [u8; 32] {
        let mut data = Vec::new();
        for f in std::iter::once(&label.as_bytes()).chain(fields) {
            data.extend_from_slice(&(f.len() as u64).to_le_bytes());
            data.extend_from_slice(f);
        }
        *blake3::hash(&data).as_bytes()
    }
    pub fn public(e: [u8; 32]) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(e).to_bytes()
    }
    pub fn shared(e: [u8; 32], point: [u8; 32]) -> [u8; 32] {
        MontgomeryPoint(point).mul_clamped(e).to_bytes()
    }
    pub fn derive(context: &str, secret: &[u8; 32], t: &[u8; 32]) -> [u8; 32] {
        blake3::derive_key(context, &[&secret[..], t].concat())
    }
    pub fn frame(key: &[u8; 32], counter: u64, kind: u8, payload: &[u8]) -> Vec<u8> {
        let prefix = ((1 + payload.len() + 32) as u32).to_be_bytes();
        let tag = blake3::keyed_hash(key, &[&counter.to_le_bytes()[..], &prefix, &[kind], payload].concat());
        [&prefix[..], &[kind], payload, tag.as_bytes()].concat()
    }
}

/// Fixed ephemeral secrets: every byte on the wire is what the design says, computed here
/// independently. A key derivation that skipped the shared secret would not match.
#[test]
fn every_byte_matches_the_written_encoding() {
    let (a, b) = (key(1), key(2));
    let (e_i, e_r) = ([0x11; 32], [0x22; 32]);
    let n = net();
    let tag = spec::h("vera-link v1 network", &[n.chain_id.as_bytes(), &n.genesis]);
    let hello = [&b"VERALINK"[..], &[1], &tag[..4], &spec::public(e_i)].concat();
    let t = spec::h("vera-link v1 hello", &[&[1], n.chain_id.as_bytes(), &n.genesis, &spec::public(e_i), &spec::public(e_r)]);
    let secret = spec::shared(e_i, spec::public(e_r));
    let sign = |k: &SigningKey, role: &str, over: &[u8; 32]| {
        let m = [format!("VERA-LINK-V1 {role} ").as_bytes(), over, &pk(k)].concat();
        k.sign(&m).to_bytes()
    };
    let confirm = |role: &str, over: &[u8; 32], p: [u8; 32]| {
        let key = spec::derive(&format!("vera-link v1 confirm {role}"), &secret, &t);
        *blake3::keyed_hash(&key, &[&over[..], &p].concat()).as_bytes()
    };
    let reply = [&spec::public(e_r)[..], &pk(&b), &sign(&b, "responder", &t), &confirm("responder", &t, pk(&b))].concat();
    let t2 = spec::h("vera-link v1 reply", &[&t, &reply]);
    let finish = [&pk(&a)[..], &sign(&a, "initiator", &t2), &confirm("initiator", &t2, pk(&a))].concat();
    let t3 = spec::h("vera-link v1 finish", &[&t2, &finish]);
    let to_r = spec::derive("vera-link v1 traffic i>r", &secret, &t3);
    let to_i = spec::derive("vera-link v1 traffic r>i", &secret, &t3);

    let (i, got_hello) = Initiator::start_with_ephemeral(&n, None, e_i).unwrap();
    assert_eq!(got_hello.to_vec(), hello);
    let (r, got_reply) = Responder::accept_with_ephemeral(&n, &b, &got_hello, e_r).unwrap();
    assert_eq!(got_reply.to_vec(), reply);
    let (got_finish, status_i, ui) = i.finish(&a, &got_reply, b"height-i").unwrap();
    assert_eq!(got_finish.to_vec(), finish);
    assert_eq!(status_i, spec::frame(&to_r, 0, 0, b"height-i"));
    let (status_r, ur) = r.finish(&got_finish, b"height-r").unwrap();
    assert_eq!(status_r, spec::frame(&to_i, 0, 0, b"height-r"));
    // The same bytes, frozen (appendix of the design): spec and code cannot drift together.
    for (bytes, frozen) in [
        (&hello[..], "564552414c494e4b01350f4b1b7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"),
        (&reply[..], "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f208139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394dfdd737ccb254293f88cdf5d58d856b8b67e2dae07641aae3a6f0d9b976e70cda91fb0ad7aefac832c851b7edae2acd475495096fa47cf852d2067af0154740827fb249354e6163aa7437f303167e56d04cf02b532179a2f034f21bbb2816f16"),
        (&finish[..], "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5cbacc1236f13fc50547be15fe035a6c016d399fad65203816629ddecc3d18eb6f864994144e736c969061e14174da79582bc8457b6675447d576ba2810c01510d1d7a0f9ad7b228f2c7e59a43c5d5706fe719619b3ad897c68d311c39ab0d0bbd"),
        (&status_i[..], "00000029006865696768742d69727efe7c8e1618f60902a622a761f3f85a07bc9ceab6e3148fa60ab6cd003b6c"),
        (&status_r[..], "00000029006865696768742d72e7307e6d98a1d49091422e5e75ea87c78c31f0b8b0f0b646cf4c79ae6d6bafdb"),
    ] {
        assert_eq!(hex::encode(bytes), frozen);
    }
    // The first frame must be a STATUS even when its tag is right.
    let (mut si, _) = ui.confirm(&status_r).unwrap();
    assert_eq!(si.sealer.seal(5, b"next").unwrap(), spec::frame(&to_r, 1, 5, b"next"));
    assert_eq!(si.opener.open(&spec::frame(&to_i, 1, 6, b"back")).unwrap(), (6, b"back".to_vec()));
    assert_eq!(ur.confirm(&spec::frame(&to_r, 0, 5, b"not status")).err(), Some(LinkError::NotStatus));
}

/// Someone who saw the three messages, and has everything but the shared secret, cannot
/// make a frame either side accepts.
#[test]
fn a_passive_observer_cannot_forge_a_frame() {
    let (a, b) = (key(1), key(2));
    let (e_i, e_r) = ([0x11; 32], [0x22; 32]);
    let n = net();
    let (i, hello) = Initiator::start_with_ephemeral(&n, None, e_i).unwrap();
    let (_, reply) = Responder::accept_with_ephemeral(&n, &b, &hello, e_r).unwrap();
    let (pub_i, pub_r) = (spec::public(e_i), spec::public(e_r));
    let (finish, ..) = i.finish(&a, &reply, b"").unwrap();
    let t = spec::h("vera-link v1 hello", &[&[1], n.chain_id.as_bytes(), &n.genesis, &pub_i, &pub_r]);
    let t2 = spec::h("vera-link v1 reply", &[&t, &reply]);
    let t3 = spec::h("vera-link v1 finish", &[&t2, &finish]);
    let public_values = [[0u8; 32], pub_i, pub_r, t, t2, t3];
    for guess in public_values {
        for context in ["vera-link v1 traffic r>i", "vera-link v1 traffic i>r"] {
            for k in [spec::derive(context, &guess, &t3), blake3::derive_key(context, &guess), guess] {
                let (i, _) = Initiator::start_with_ephemeral(&n, None, e_i).unwrap();
                let (.., ui) = i.finish(&a, &reply, b"").unwrap();
                assert_eq!(ui.confirm(&spec::frame(&k, 0, 0, b"forged")).err(), Some(LinkError::BadTag));
            }
        }
    }
}

#[test]
fn the_handshake_signature_has_its_own_domain() {
    let t = [5u8; 32];
    let k = pk(&key(1));
    let i = signed_bytes(Role::Initiator, &t, &k);
    let r = signed_bytes(Role::Responder, &t, &k);
    assert_eq!(i.len(), 87);
    assert!(i.starts_with(b"VERA-LINK-V1 initiator\0"));
    assert!(r.starts_with(b"VERA-LINK-V1 responder\0"));
    assert_eq!(&i[23..55], &t);
    assert_eq!(&i[55..], &k);
    let app = vera_blockchain::validator_application::ValidatorApplication::canonical_message("VERA-LINK-V1 initiator\0", "a", "o", 1);
    assert!(app.starts_with("VERA-VALIDATOR-APPLICATION|"), "starts with its own prefix whatever the fields say");
    // A real signature of the responder's key over the right transcript, but of the other
    // role or of the bare digest, is refused.
    let (a, b) = (key(1), key(2));
    let (e_i, e_r) = ([0x11; 32], [0x22; 32]);
    let t = transcript("vera-link v1 hello", &[&[VERSION], b"vera-testnet-1", &[7; 32], &x25519_public(e_i), &x25519_public(e_r)]);
    for wrong in [b.sign(&signed_bytes(Role::Initiator, &t, &pk(&b))), b.sign(&t)] {
        let (ini, hello) = Initiator::start_with_ephemeral(&net(), None, e_i).unwrap();
        let (_, mut reply) = Responder::accept_with_ephemeral(&net(), &b, &hello, e_r).unwrap();
        reply[64..128].copy_from_slice(&wrong.to_bytes());
        assert_eq!(ini.finish(&a, &reply, b"").err(), Some(LinkError::BadSignature));
    }
}

/// Every place that signs with a key is listed here: a new one must be checked against
/// the handshake domain and added.
#[test]
fn every_signer_is_accounted_for() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    let mut stack = vec![root.join("blockchain/src"), root.join("vera-engine-v2/src")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().map_or(false, |x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                let n = text.lines().filter(|l| [".sign(", "try_sign", "sign_prehashed", "raw_sign", "Signer::sign", "sign_digest", "sign_recoverable", "sign_prehash"].iter().any(|w| l.contains(w))).count();
                if n > 0 {
                    found.push((p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), n));
                }
            }
        }
    }
    found.sort();
    assert!(found.iter().any(|(f, _)| f == "blockchain/src/p2p/link.rs"));
    found.retain(|(f, _)| f != "blockchain/src/p2p/link.rs");
    let expected: Vec<(String, usize)> = [
        ("blockchain/src/consensus.rs", 1), ("blockchain/src/p2p/messages.rs", 3),
        ("blockchain/src/transaction.rs", 1), ("blockchain/src/validator_application.rs", 1),
    ].iter().map(|(f, n)| (f.to_string(), *n)).collect();
    assert_eq!(found, expected);
}

#[test]
fn damaged_input_never_panics_or_gets_through() {
    let (a, b) = (key(1), key(2));
    let mut state = 0x1234_5678u64;
    let mut random = move || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // Valid messages with a few random changes: spliced bytes, cuts, extensions.
    let mut damage = move |m: &[u8]| -> Vec<u8> {
        let mut out = m.to_vec();
        match random() % 4 {
            0 => out.truncate(random() as usize % (m.len() + 1)),
            1 => out.extend((0..random() % 40).map(|_| random() as u8)),
            _ => {
                let at = random() as usize % m.len();
                let n = 1 + random() as usize % (m.len() - at);
                for x in &mut out[at..at + n] {
                    *x = random() as u8;
                }
            }
        }
        if out == m {
            out.push(0);
        }
        out
    };
    for _ in 0..600 {
        let (i, hello, ..) = dial(&b);
        // Refused, or answered in a way the initiator refuses (only the ephemeral changed).
        if let Ok((_, reply)) = Responder::accept(&net(), &b, &damage(&hello)) {
            assert!(i.finish(&a, &reply, b"").is_err());
        }
        let (i, _, _, reply) = dial(&b);
        assert!(i.finish(&a, &damage(&reply), b"").is_err());
        let (i, _, r, reply) = dial(&b);
        let (finish, ..) = i.finish(&a, &reply, b"").unwrap();
        assert!(r.finish(&damage(&finish), b"").is_err());
        let (mut si, mut sr, ..) = connect(&a, &b);
        let f = si.sealer.seal(1, b"payload of a frame").unwrap();
        assert!(sr.opener.open(&damage(&f)).is_err());
    }
}

/// A whole frame, as large as the link makes them, fits the wire's frame limit.
#[test]
fn the_largest_frame_fits_the_wire_limit() {
    let (mut si, mut sr, ..) = connect(&key(1), &key(2));
    let f = si.sealer.seal(1, &vec![0; MAX_PAYLOAD]).unwrap();
    assert_eq!(f.len() - 4, vera_blockchain::p2p::MAX_P2P_FRAME_SIZE);
    assert!(sr.opener.open(&f).is_ok());
}

#[test]
fn neither_side_sends_an_oversized_status() {
    let (a, b) = (key(1), key(2));
    let (i, _, r, reply) = dial(&b);
    let (finish, ..) = i.finish(&a, &reply, &vec![7; MAX_STATUS]).unwrap();
    assert_eq!(r.finish(&finish, &vec![7; MAX_STATUS + 1]).err(), Some(LinkError::TooLarge));
    let (i, _, r, reply) = dial(&b);
    let (finish, _, ui) = i.finish(&a, &reply, b"").unwrap();
    let (status, _) = r.finish(&finish, &vec![7; MAX_STATUS]).unwrap();
    assert_eq!(ui.confirm(&status).unwrap().1.len(), MAX_STATUS);
}

/// A handshake with fixed secrets, with the traffic keys computed as the design says.
fn known_link() -> (Unconfirmed, [u8; 32]) {
    let (a, b) = (key(1), key(2));
    let (e_i, e_r) = ([0x11; 32], [0x22; 32]);
    let (i, hello) = Initiator::start_with_ephemeral(&net(), None, e_i).unwrap();
    let (_, reply) = Responder::accept_with_ephemeral(&net(), &b, &hello, e_r).unwrap();
    let (finish, _, ui) = i.finish(&a, &reply, b"").unwrap();
    let t = spec::h("vera-link v1 hello", &[&[1], b"vera-testnet-1", &[7; 32], &spec::public(e_i), &spec::public(e_r)]);
    let t3 = spec::h("vera-link v1 finish", &[&spec::h("vera-link v1 reply", &[&t, &reply]), &finish]);
    let to_i = spec::derive("vera-link v1 traffic r>i", &spec::shared(e_i, spec::public(e_r)), &t3);
    (ui, to_i)
}

/// Before the peer is confirmed, nothing larger than a STATUS is read or accepted.
#[test]
fn only_a_status_sized_frame_is_read_before_confirmation() {
    let limit = (1 + MAX_STATUS + TAG_LEN) as u32;
    let (mut ui, _) = known_link();
    assert_eq!(ui.body_len(limit.to_be_bytes()), Ok(limit as usize));
    assert_eq!(ui.body_len((limit + 1).to_be_bytes()), Err(LinkError::TooLarge));
    let (ui, k) = known_link();
    assert_eq!(ui.confirm(&spec::frame(&k, 0, 0, &vec![0; MAX_STATUS + 1])).err(), Some(LinkError::TooLarge));
}

#[test]
fn a_frame_shorter_than_its_prefix_closes_the_direction() {
    let (mut si, mut sr, ..) = connect(&key(1), &key(2));
    assert_eq!(sr.opener.open(&[0; 3]), Err(LinkError::BadLength));
    assert_eq!(sr.opener.open(&si.sealer.seal(1, b"x").unwrap()), Err(LinkError::Closed));
}

#[test]
fn the_counters_never_wrap() {
    let (ui, k) = known_link();
    let mut s = ui.confirm(&spec::frame(&k, 0, 0, b"")).unwrap().0;
    s.sealer.set_counter_for_test(u64::MAX);
    assert_eq!(s.sealer.seal(1, b"x"), Err(LinkError::Closed));
    s.opener.set_counter_for_test(u64::MAX);
    assert_eq!(s.opener.open(&spec::frame(&k, u64::MAX, 1, b"x")), Err(LinkError::Closed));
    assert_eq!(s.opener.body_len(((1 + TAG_LEN) as u32).to_be_bytes()), Err(LinkError::Closed));
}

/// A signature that the lenient check accepts and the strict one does not (R of small
/// order) is refused.
#[test]
fn the_signature_is_checked_strictly() {
    use curve25519_dalek::scalar::Scalar;
    use ed25519_dalek::{Signature, Verifier};
    use sha2::{Digest, Sha512};
    let (a, b) = (key(1), key(2));
    let (e_i, e_r) = ([0x11; 32], [0x22; 32]);
    let (i, hello) = Initiator::start_with_ephemeral(&net(), None, e_i).unwrap();
    let (_, mut reply) = Responder::accept_with_ephemeral(&net(), &b, &hello, e_r).unwrap();
    let t = transcript("vera-link v1 hello", &[&[VERSION], b"vera-testnet-1", &[7; 32], &x25519_public(e_i), &x25519_public(e_r)]);
    let message = signed_bytes(Role::Responder, &t, &pk(&b));
    let mut r = [0u8; 32];
    r[0] = 1; // the neutral point
    let k = Scalar::from_bytes_mod_order_wide(&Sha512::new().chain_update(r).chain_update(pk(&b)).chain_update(message).finalize().into());
    let s = k * b.to_scalar();
    let crafted = Signature::from_bytes(&[r, s.to_bytes()].concat().try_into().unwrap());
    assert!(b.verifying_key().verify(&message, &crafted).is_ok(), "the lenient check accepts it");
    reply[64..128].copy_from_slice(&crafted.to_bytes());
    assert_eq!(i.finish(&a, &reply, b"").err(), Some(LinkError::BadSignature));
}

mod fuzz {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]
        #[test]
        fn arbitrary_bytes_are_refused(bytes in proptest::collection::vec(any::<u8>(), 0..400), at in 0usize..400) {
            let (a, b) = (key(1), key(2));
            let _ = Responder::accept(&net(), &b, &bytes);
            // A good prefix followed by arbitrary bytes.
            let (i, hello, r, reply) = dial(&b);
            let splice = |good: &[u8]| -> Vec<u8> {
                let at = at.min(good.len() - 1);
                let mut m = good[..at].to_vec();
                m.extend_from_slice(&bytes);
                m.truncate(good.len());
                m
            };
            let _ = Responder::accept(&net(), &b, &splice(&hello));
            let m = splice(&reply);
            if m != reply {
                prop_assert!(i.finish(&a, &m, b"").is_err());
            }
            let (i, _, r2, reply2) = dial(&b);
            let (finish, ..) = i.finish(&a, &reply2, b"").unwrap();
            let m = splice(&finish);
            if m != finish {
                prop_assert!(r2.finish(&m, b"").is_err());
            }
            drop(r);
            let (_, mut s, ..) = connect(&a, &b);
            prop_assert!(s.opener.open(&bytes).is_err());
        }
    }
}
