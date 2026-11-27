use std::net::IpAddr;

use rand::{Rng, RngCore, SeedableRng};

use super::*;
use crate::node::path::RolePreference;
use crate::wire::{HS_PAYLOAD_FIXED, HS_STAMP_LEN};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sample_control() -> Vec<u8> {
    encode_relay_control(ip("fd00::3"))
}

#[test]
fn relay_control_layout() {
    let b = sample_control();
    assert_eq!(hex::encode(&b), "fd000000000000000000000000000003");
    assert_eq!(decode_relay_control(&b), Some(ip("fd00::3")));
    // One length for both families, as in the relay prefix.
    let b = encode_relay_control(ip("10.0.0.7"));
    assert_eq!(hex::encode(&b), "00000000000000000000ffff0a000007");
    assert_eq!(decode_relay_control(&b), Some(ip("10.0.0.7")));
    assert_eq!(decode_relay_control(&[]), None);
    assert_eq!(decode_relay_control(&[10, 0, 0, 7]), None);
}

#[test]
fn handshake_payload() {
    let p = HandshakePayload::msg1(
        0xa0b0c0d0,
        0x0102030405060708,
        RolePreference::Follow,
        vec![0x30, 0x03, 1, 2, 3],
        vec![],
    );
    let mut b = Vec::new();
    p.encode(&mut b, 7).unwrap();
    assert_eq!(
        hex::encode(&b),
        "a0b0c0d0020102030405060708".to_string() + "0005300301020300" + "00000000000000"
    );
    assert_eq!(HandshakePayload::decode(&b, true).unwrap(), p);
    let fixed = HS_PAYLOAD_FIXED + HS_STAMP_LEN;
    assert_eq!(b.len(), fixed + 5 + 7);
    assert_eq!(
        HandshakePayload::decode(&b[..fixed - 1], true),
        Err(PayloadError::Truncated)
    );
    assert_eq!(
        HandshakePayload::decode(&b[..fixed + 4], true),
        Err(PayloadError::Truncated)
    );
    let mut v = b.clone();
    v[..4].copy_from_slice(&[0; 4]);
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::ZeroIndex)
    );
    let mut v = b.clone();
    v[4] = 3;
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::BadRole)
    );
    let mut v = b.clone();
    v[13..15].copy_from_slice(&[0, 0]);
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::NoCertificate)
    );
    // Message 2 has no stamp.
    let p = HandshakePayload::msg2(
        0xa0b0c0d0,
        RolePreference::Lead,
        vec![0x30, 0x03, 1, 2, 3],
        vec![],
    );
    let mut b = Vec::new();
    p.encode(&mut b, 2).unwrap();
    assert_eq!(
        hex::encode(&b),
        "a0b0c0d0000005300301020300".to_string() + "0000"
    );
    assert_eq!(HandshakePayload::decode(&b, false).unwrap(), p);
}

/// Random and mutated inputs never panic, and whatever decodes re-encodes
/// to something that decodes to the same value.
#[test]
fn fuzz_decoders() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed);
    let mut cands = Vec::new();
    encode_cands(
        &mut cands,
        &[
            "10.0.0.1:4242".parse().unwrap(),
            "[fd00::1]:1".parse().unwrap(),
        ],
    );
    let seeds = [cands, sample_control(), {
        let mut b = Vec::new();
        HandshakePayload::msg1(
            9,
            9,
            RolePreference::Follow,
            vec![1; 40],
            vec!["10.0.0.1:4242".parse().unwrap()],
        )
        .encode(&mut b, 3)
        .unwrap();
        b
    }];
    for i in 0..200_000 {
        let b: Vec<u8> = if i % 2 == 0 {
            let len = rng.random_range(0..64);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        } else {
            let mut b = seeds[i % seeds.len()].clone();
            for _ in 0..rng.random_range(1..4) {
                match rng.random_range(0..3) {
                    0 if !b.is_empty() => {
                        let p = rng.random_range(0..b.len());
                        b[p] = rng.random();
                    }
                    1 if !b.is_empty() => {
                        let l = rng.random_range(0..b.len());
                        b.truncate(l);
                    }
                    _ => b.push(rng.random()),
                }
            }
            b
        };
        if let Ok((c, _)) = decode_cands(&b) {
            let mut v = Vec::new();
            encode_cands(&mut v, &c);
            assert_eq!(decode_cands(&v).unwrap().0, c);
        }
        if let Some(a) = decode_relay_control(&b) {
            assert_eq!(decode_relay_control(&encode_relay_control(a)), Some(a));
        }
        for stamped in [true, false] {
            if let Ok(p) = HandshakePayload::decode(&b, stamped) {
                let mut v = Vec::new();
                p.encode(&mut v, 0).unwrap();
                assert_eq!(HandshakePayload::decode(&v, stamped).unwrap(), p);
            }
        }
        let _ = crate::wire::frame_body(&b);
    }
}
