//! Kani harnesses verifying that wire decoders for untrusted inputs never
//! panic, overflow, or read out of bounds for any byte sequence up to a bound.
//! Run with `cargo xtask kani core`.

use crate::codec::{HandshakePayload, decode_cands, decode_relay_control};
use crate::wire::{frame_body, get_relay_prefix, index};

fn bytes<const N: usize>() -> ([u8; N], usize) {
    let b: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    (b, n)
}

#[kani::proof]
#[kani::unwind(10)]
fn candidates() {
    let (b, n) = bytes::<64>();
    let _ = decode_cands(&b[..n]);
    kani::cover!(true, "a list");
}

#[kani::proof]
#[kani::unwind(10)]
fn handshake_payload() {
    let (b, n) = bytes::<64>();
    let _ = HandshakePayload::decode(&b[..n], kani::any());
    kani::cover!(true, "a payload");
}

#[kani::proof]
fn small_bodies() {
    let (b, n) = bytes::<24>();
    let b = &b[..n];
    let _ = decode_relay_control(b);
    let _ = get_relay_prefix(b);
    let _ = frame_body(b);
    let _ = index(b);
    kani::cover!(true, "a body");
}
