//! `Noise_IKpsk0` cross-checked against the independent `snow` implementation:
//! once the ephemeral mask and message 1's MAC are removed, the messages are
//! byte-identical to snow's.

use super::AeadKey;
use super::dh::{self, PUBLIC_LEN, PrivateKey, PublicKey};
use super::noise::{
    HandshakeState, MAC_LEN, NoiseError, PROTOCOL_NAME, PskKeys, SplitKeys, StaticKeys,
};

struct Keys {
    i_s: PrivateKey,
    r_s: PrivateKey,
    i_e: PrivateKey,
    r_e: PrivateKey,
}

fn keys() -> Keys {
    let g = || dh::generate_private().unwrap();
    Keys {
        i_s: g(),
        r_s: g(),
        i_e: g(),
        r_e: g(),
    }
}

fn public(private: &PrivateKey) -> PublicKey {
    dh::public_key(private)
}

/// Our initiator (towards the responder `r_s`) or responder.
fn ours(private: &PrivateKey, r_s: Option<&PrivateKey>, psk: &[u8; 32]) -> HandshakeState {
    let (k, s) = (PskKeys::new(psk), StaticKeys::new(private.clone()));
    match r_s {
        Some(r) => HandshakeState::initiator(&k, &s, &public(r)),
        None => HandshakeState::responder(&k, &s),
    }
}

/// Our message 1 as snow sees it: unmasked, without the MAC.
fn m1_to_snow(psk: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mut m = msg[..msg.len() - MAC_LEN].to_vec();
    PskKeys::new(psk).mask().apply(false, &mut m);
    m
}

/// Snow's message 1 for our responder `r_s`: masked, with the MAC.
fn m1_from_snow(psk: &[u8; 32], r_s: &PrivateKey, msg: &[u8]) -> Vec<u8> {
    let k = PskKeys::new(psk);
    let mut m = msg.to_vec();
    k.mask().apply(false, &mut m);
    let mac = k.mac1(&public(r_s), &m);
    m.extend_from_slice(&mac);
    m
}

/// Removes or applies message 2's ephemeral mask.
fn toggle2(psk: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mut m = msg.to_vec();
    PskKeys::new(psk).mask().apply(true, &mut m);
    m
}

fn snow_hs(
    private: &PrivateKey,
    r_s: Option<&PrivateKey>,
    ephemeral: Option<&PrivateKey>,
    psk: &[u8; 32],
) -> snow::HandshakeState {
    let params: snow::params::NoiseParams = PROTOCOL_NAME.parse().unwrap();
    let rs = r_s.map(public);
    // The network key under the protocol's version is Noise's psk.
    let keys = PskKeys::new(psk);
    let mut b = snow::Builder::new(params)
        .local_private_key(&private[..])
        .unwrap()
        .psk(0, keys.token())
        .unwrap();
    if let Some(rs) = &rs {
        b = b.remote_public_key(rs).unwrap();
    }
    if let Some(e) = ephemeral {
        b = b.fixed_ephemeral_key_for_testing_only(&e[..]);
    }
    if rs.is_some() {
        b.build_initiator().unwrap()
    } else {
        b.build_responder().unwrap()
    }
}

/// `a` and `b` encrypt identically.
fn same_key(a: &AeadKey, b: &AeadKey) {
    let mut x = *b"probe plaintext.";
    let mut y = x;
    let ta = a.seal(5, b"ad", &mut x).unwrap();
    let tb = b.seal(5, b"ad", &mut y).unwrap();
    assert_eq!((x, ta), (y, tb));
}

fn check_split(ours: &SplitKeys, raw: ([u8; 32], [u8; 32])) {
    same_key(&ours.i2r, &AeadKey::new(&raw.0));
    same_key(&ours.r2i, &AeadKey::new(&raw.1));
}

#[test]
fn transcript_matches_snow() {
    let psk = [0x42; 32];
    let k = keys();
    let (p1, p2) = (b"payload one".as_slice(), b"and two".as_slice());

    let mut si = snow_hs(&k.i_s, Some(&k.r_s), Some(&k.i_e), &psk);
    let mut sr = snow_hs(&k.r_s, None, Some(&k.r_e), &psk);
    let mut oi = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut or = ours(&k.r_s, None, &psk);
    oi.inject_ephemeral(k.i_e.clone());
    or.inject_ephemeral(k.r_e.clone());

    let mut buf = vec![0u8; 1024];
    let n = si.write_message(p1, &mut buf).unwrap();
    let snow_m1 = buf[..n].to_vec();
    let mut m1 = Vec::new();
    assert!(oi.write_message(&mut m1, p1).unwrap().is_none());
    assert_eq!(m1.len(), snow_m1.len() + MAC_LEN);
    assert_ne!(m1[..32], snow_m1[..32], "e is masked");
    let m1 = m1_to_snow(&psk, &m1);
    assert_eq!(hex::encode(&m1), hex::encode(&snow_m1), "msg1");

    let mut got = Vec::new();
    assert!(
        or.read_message(&mut got, &m1_from_snow(&psk, &k.r_s, &snow_m1))
            .unwrap()
            .is_none()
    );
    assert_eq!(got, p1);
    assert_eq!(or.peer_static(), Some(&public(&k.i_s)));
    let n = sr.read_message(&m1, &mut buf).unwrap();
    assert_eq!(&buf[..n], p1);

    let n = sr.write_message(p2, &mut buf).unwrap();
    let snow_m2 = buf[..n].to_vec();
    let mut m2 = Vec::new();
    let r_keys = or.write_message(&mut m2, p2).unwrap().unwrap();
    let m2 = toggle2(&psk, &m2);
    assert_eq!(hex::encode(&m2), hex::encode(&snow_m2), "msg2");

    got.clear();
    let i_keys = oi
        .read_message(&mut got, &toggle2(&psk, &snow_m2))
        .unwrap()
        .unwrap();
    assert_eq!(got, p2);
    let n = si.read_message(&m2, &mut buf).unwrap();
    assert_eq!(&buf[..n], p2);

    assert_eq!(oi.channel_binding(), si.get_handshake_hash());
    assert_eq!(or.channel_binding(), sr.get_handshake_hash());
    let raw = si.dangerously_get_raw_split();
    assert_eq!(raw, sr.dangerously_get_raw_split());
    check_split(&i_keys, raw);
    check_split(&r_keys, raw);
}

#[test]
fn interop_with_snow_both_roles() {
    let psk = [7u8; 32];
    for round in 0..8 {
        let ours_initiates = round % 2 == 0;
        let k = keys();
        let mut buf = vec![0u8; 1024];
        let mut got = Vec::new();
        let (split, mut snow) = if ours_initiates {
            let mut oi = ours(&k.i_s, Some(&k.r_s), &psk);
            let mut sr = snow_hs(&k.r_s, None, None, &psk);
            let mut m1 = Vec::new();
            oi.write_message(&mut m1, b"hi").unwrap();
            let n = sr.read_message(&m1_to_snow(&psk, &m1), &mut buf).unwrap();
            assert_eq!(&buf[..n], b"hi");
            assert_eq!(sr.get_remote_static().unwrap(), public(&k.i_s));
            let n = sr.write_message(b"yo", &mut buf).unwrap();
            let split = oi
                .read_message(&mut got, &toggle2(&psk, &buf[..n]))
                .unwrap()
                .unwrap();
            assert_eq!(got, b"yo");
            assert_eq!(oi.channel_binding(), sr.get_handshake_hash());
            (split, sr.into_transport_mode().unwrap())
        } else {
            let mut si = snow_hs(&k.i_s, Some(&k.r_s), None, &psk);
            let mut or = ours(&k.r_s, None, &psk);
            let n = si.write_message(b"hi", &mut buf).unwrap();
            or.read_message(&mut got, &m1_from_snow(&psk, &k.r_s, &buf[..n]))
                .unwrap();
            assert_eq!(got, b"hi");
            assert_eq!(or.peer_static(), Some(&public(&k.i_s)));
            let mut m2 = Vec::new();
            let split = or.write_message(&mut m2, b"yo").unwrap().unwrap();
            let n = si.read_message(&toggle2(&psk, &m2), &mut buf).unwrap();
            assert_eq!(&buf[..n], b"yo");
            assert_eq!(or.channel_binding(), si.get_handshake_hash());
            (split, si.into_transport_mode().unwrap())
        };
        let (send, recv) = if ours_initiates {
            (&split.i2r, &split.r2i)
        } else {
            (&split.r2i, &split.i2r)
        };
        let mut ct = b"from ours".to_vec();
        let tag = send.seal(0, b"", &mut ct).unwrap();
        ct.extend_from_slice(&tag);
        let n = snow.read_message(&ct, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"from ours");
        let n = snow.write_message(b"from snow", &mut buf).unwrap();
        assert_eq!(recv.open(0, b"", &mut buf[..n]).unwrap(), b"from snow");
    }
}

#[test]
fn psk_changes_the_session() {
    let k = keys();
    let run = |psk: &[u8; 32]| {
        let mut si = snow_hs(&k.i_s, Some(&k.r_s), Some(&k.i_e), psk);
        let mut sr = snow_hs(&k.r_s, None, Some(&k.r_e), psk);
        let mut a = [0u8; 512];
        let mut b = [0u8; 512];
        let n = si.write_message(b"", &mut a).unwrap();
        sr.read_message(&a[..n], &mut b).unwrap();
        let n = sr.write_message(b"", &mut a).unwrap();
        si.read_message(&a[..n], &mut b).unwrap();
        si.dangerously_get_raw_split()
    };
    assert_ne!(run(&[1; 32]), run(&[2; 32]));
}

#[test]
fn message_sizes() {
    let dh = PUBLIC_LEN;
    let k = keys();
    let psk = [9u8; 32];
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut r = ours(&k.r_s, None, &psk);
    let mut m1 = Vec::new();
    i.write_message(&mut m1, &[0xaa; 100]).unwrap();
    // e, s + tag, payload + tag, MAC.
    assert_eq!(m1.len(), dh + dh + 16 + 100 + 16 + MAC_LEN);
    // The static keys and the payload are not in the clear.
    for key in [public(&k.i_s), public(&k.r_s)] {
        assert!(!m1.windows(key.len()).any(|w| w == key));
    }
    assert!(!m1.windows(8).any(|w| w == [0xaa; 8]));
    r.read_message(&mut Vec::new(), &m1).unwrap();
    let mut m2 = Vec::new();
    r.write_message(&mut m2, &[0xbb; 100]).unwrap();
    // e, payload + tag.
    assert_eq!(m2.len(), dh + 100 + 16);
}

#[test]
fn wrong_psk_or_key_fails_at_message_1_and_the_responder_recovers() {
    let k = keys();
    let good = [1u8; 32];
    let bad = [2u8; 32];
    let mut r = ours(&k.r_s, None, &good);

    let old_key = dh::generate_private().unwrap();
    for (psk, rs) in [(&bad, &k.r_s), (&good, &old_key)] {
        let mut wrong = ours(&k.i_s, Some(rs), psk);
        let mut m_wrong = Vec::new();
        wrong.write_message(&mut m_wrong, b"payload").unwrap();
        let mut out = vec![1, 2, 3];
        assert_eq!(
            r.read_message(&mut out, &m_wrong).unwrap_err(),
            NoiseError::Mac
        );
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(r.message_index(), 0);
        assert!(r.peer_static().is_none());
    }

    // The right key still completes on the same responder state.
    let mut i = ours(&k.i_s, Some(&k.r_s), &good);
    let mut m1 = Vec::new();
    i.write_message(&mut m1, b"payload").unwrap();
    let mut out = Vec::new();
    r.read_message(&mut out, &m1).unwrap();
    assert_eq!(out, b"payload");
    let mut m2 = Vec::new();
    let rk = r.write_message(&mut m2, b"").unwrap().unwrap();
    let ik = i.read_message(&mut Vec::new(), &m2).unwrap().unwrap();
    same_key(&ik.i2r, &rk.i2r);
    same_key(&ik.r2i, &rk.r2i);
}

#[test]
fn message_1_proves_the_initiator_key() {
    let k = keys();
    let psk = [5u8; 32];
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut m1 = Vec::new();
    i.write_message(&mut m1, b"").unwrap();
    let mut r = ours(&k.r_s, None, &psk);
    r.read_message(&mut Vec::new(), &m1).unwrap();
    assert_eq!(r.peer_static(), Some(&public(&k.i_s)));

    // Claiming i's static key with another private key: the MAC is right
    // (it needs only the network key), the payload does not open.
    let forger = StaticKeys::forged(dh::generate_private().unwrap(), public(&k.i_s));
    let mut f = HandshakeState::initiator(&PskKeys::new(&psk), &forger, &public(&k.r_s));
    let mut forged = Vec::new();
    f.write_message(&mut forged, b"").unwrap();
    let mut r = ours(&k.r_s, None, &psk);
    assert_eq!(
        r.read_message(&mut Vec::new(), &forged).unwrap_err(),
        NoiseError::Decrypt
    );
    assert_eq!(r.message_index(), 0);
    assert!(r.peer_static().is_none());
}

#[test]
fn tampered_messages_are_rejected() {
    let k = keys();
    let psk = [3u8; 32];
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut m1 = Vec::new();
    i.write_message(&mut m1, b"some payload").unwrap();

    // Every bit of message 1 is authenticated, the masked ephemeral key and
    // the MAC included.
    for pos in 0..m1.len() {
        for bit in [0x01, 0x80] {
            let mut bad = m1.clone();
            bad[pos] ^= bit;
            let mut r = ours(&k.r_s, None, &psk);
            assert_eq!(
                r.read_message(&mut Vec::new(), &bad).unwrap_err(),
                NoiseError::Mac,
                "msg1 byte {pos} bit {bit:#x}"
            );
        }
    }
    // Truncated: rejected without touching the state.
    let mut r = ours(&k.r_s, None, &psk);
    for len in [0, 10, 2 * PUBLIC_LEN + 31, m1.len() - 1] {
        assert!(r.read_message(&mut Vec::new(), &m1[..len]).is_err());
    }
    assert!(r.read_message(&mut Vec::new(), &m1).is_ok());

    let mut r = ours(&k.r_s, None, &psk);
    r.read_message(&mut Vec::new(), &m1).unwrap();
    let mut m2 = Vec::new();
    r.write_message(&mut m2, b"reply").unwrap();
    // Message 2: any flipped byte fails and changes nothing, so the
    // genuine message still completes.
    for pos in 0..m2.len() {
        let mut bad = m2.clone();
        bad[pos] ^= 0x80;
        assert!(
            i.read_message(&mut Vec::new(), &bad).is_err(),
            "msg2 byte {pos}"
        );
        assert_eq!(i.message_index(), 1);
    }
    let mut out = Vec::new();
    assert!(i.read_message(&mut out, &m2).unwrap().is_some());
    assert_eq!(out, b"reply");
}
