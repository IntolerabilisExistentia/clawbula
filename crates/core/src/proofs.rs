//! Kani harnesses verifying wire decoders, stateless relay rules, firewall
//! prefix matching, and token-bucket rate-limit invariants.
//! Run with `cargo xtask kani core`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::codec::{HandshakePayload, decode_cands, decode_relay_control};
use crate::firewall::prefix::Prefix;
use crate::node::relay::{Forward, ForwardView, Reach, accept, forward, notice, pick};
use crate::ratelimit::Bucket;
use crate::time::Instant;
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

fn any_v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(kani::any::<u32>()))
}

fn any_ip() -> IpAddr {
    if kani::any() {
        any_v4()
    } else {
        IpAddr::V6(Ipv6Addr::from(kani::any::<u128>()))
    }
}

struct SymbolicForwardView {
    am_relay: bool,
    me: IpAddr,
    in_networks: bool,
    reach: Reach,
    budget: bool,
    budget_calls: std::cell::Cell<usize>,
}

impl ForwardView for SymbolicForwardView {
    fn am_relay(&self) -> bool {
        self.am_relay
    }
    fn is_me(&self, addr: IpAddr) -> bool {
        addr == self.me
    }
    fn in_networks(&self, _addr: IpAddr) -> bool {
        self.in_networks
    }
    fn reach(&self, _addr: IpAddr) -> Reach {
        self.reach
    }
    fn budget(&self) -> bool {
        self.budget_calls.set(self.budget_calls.get() + 1);
        self.budget
    }
}

/// Verifies relay forwarding rules: only relays forward, never to self/sender/
/// outside networks, only over a direct hop with budget (spending budget iff
/// valid destination and direct hop), stamping `sender[0]`, and requesting a
/// handshake only when the destination session is missing.
#[kani::proof]
#[kani::unwind(18)]
fn relay_forward_rules() {
    let reach = match kani::any::<u8>() % 3 {
        0 => Reach::Missing,
        1 => Reach::NoPath,
        _ => Reach::Direct,
    };
    let v = SymbolicForwardView {
        am_relay: kani::any(),
        me: any_v4(),
        in_networks: kani::any(),
        reach,
        budget: kani::any(),
        budget_calls: std::cell::Cell::new(0),
    };
    let s0 = any_v4();
    let s1 = any_v4();
    let dest = any_v4();
    let two: bool = kani::any();
    let sender: &[IpAddr] = if two { &[s0, s1] } else { &[s0] };
    let valid_dest = v.am_relay && v.in_networks && dest != v.me && !sender.contains(&dest);
    let decision = forward(&v, sender, dest);
    assert_eq!(
        v.budget_calls.get(),
        usize::from(valid_dest && reach == Reach::Direct),
        "budget must be spent once iff dest is valid and direct"
    );
    match decision {
        Forward::Send { stamp } => {
            assert!(valid_dest, "send requires valid destination");
            assert!(reach == Reach::Direct, "send requires direct hop");
            assert!(v.budget, "send requires budget");
            assert!(stamp == sender[0], "stamp must be authenticated sender");
        }
        Forward::Unreachable { connect } => {
            assert!(valid_dest, "unreachable requires valid destination");
            assert!(
                reach != Reach::Direct,
                "unreachable only without direct hop"
            );
            assert_eq!(connect, reach == Reach::Missing, "connect iff missing");
        }
        Forward::Drop(_) => {
            assert!(
                !valid_dest || (reach == Reach::Direct && !v.budget),
                "drop only on invalid dest or exhausted budget"
            );
        }
    }
    kani::cover!(matches!(decision, Forward::Send { .. }), "forwarded");
    kani::cover!(
        matches!(decision, Forward::Unreachable { connect: true }),
        "missing dest"
    );
    kani::cover!(
        matches!(decision, Forward::Unreachable { connect: false }),
        "no path dest"
    );
    kani::cover!(
        valid_dest && reach == Reach::Direct && !v.budget,
        "dropped over sender budget"
    );
}

/// Verifies relay notice gating and receiver-side acceptance rules.
#[kani::proof]
#[kani::unwind(18)]
fn relay_accept_and_notice_rules() {
    let gate: bool = kani::any();
    assert_eq!(notice(gate, |_| false), gate);

    let own: bool = kani::any();
    let ours_for_peer: bool = kani::any();
    let stamp = any_v4();
    let p0 = any_v4();
    let p1 = any_v4();
    let two: bool = kani::any();
    let peer_addrs: &[IpAddr] = if two { &[p0, p1] } else { &[p0] };
    let ok = accept(own, ours_for_peer, stamp, peer_addrs, |_| false);
    assert_eq!(ok, (own || ours_for_peer) && peer_addrs.contains(&stamp));
    kani::cover!(ok, "accepted");
    kani::cover!(!ok, "rejected");
}

/// Verifies relay selection picks the first non-held, usable relay in order,
/// never invokes `usable` on held relays, and stops immediately at the first
/// usable relay (which `Node::find_relay` relies on to capture the hop). Covers
/// up to `MAX_RELAYS_PER_PEER` (4) relays.
#[kani::proof]
#[kani::unwind(6)]
fn relay_pick_rules() {
    let relays = [any_v4(), any_v4(), any_v4(), any_v4()];
    let len: usize = kani::any();
    kani::assume(len <= 4);
    let list = &relays[..len];

    let now = Instant::from_nanos(kani::any());
    let held_times: [Option<Instant>; 4] = [
        kani::any::<bool>().then(|| Instant::from_nanos(kani::any())),
        kani::any::<bool>().then(|| Instant::from_nanos(kani::any())),
        kani::any::<bool>().then(|| Instant::from_nanos(kani::any())),
        kani::any::<bool>().then(|| Instant::from_nanos(kani::any())),
    ];
    let usable_flags: [bool; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let idx = |r: IpAddr| -> usize {
        if r == relays[0] {
            0
        } else if r == relays[1] {
            1
        } else if r == relays[2] {
            2
        } else {
            3
        }
    };
    let is_held = |r: IpAddr| held_times[idx(r)].is_some_and(|t| now < t);
    let last_call = std::cell::Cell::new(None);
    let called_held = std::cell::Cell::new(false);
    let ever_true = std::cell::Cell::new(false);

    let chosen = pick(
        list,
        |r| held_times[idx(r)],
        now,
        |r| {
            if is_held(r) {
                called_held.set(true);
            }
            let ok = usable_flags[idx(r)];
            if ok {
                ever_true.set(true);
            }
            last_call.set(Some((r, ok)));
            ok
        },
        |_| false,
    );
    assert!(!called_held.get(), "must not query usable on held relays");
    match chosen {
        Some(r) => {
            assert_eq!(
                last_call.get(),
                Some((r, true)),
                "last usable call must be the chosen relay returning true"
            );
            assert!(
                !is_held(r) && usable_flags[idx(r)],
                "chosen relay must be available"
            );
            let mut found = false;
            for &cand in list {
                if cand == r {
                    found = true;
                    break;
                }
                assert!(
                    is_held(cand) || !usable_flags[idx(cand)],
                    "earlier relays must be unavailable"
                );
            }
            assert!(found, "chosen relay must be in list");
        }
        None => {
            assert!(
                !ever_true.get(),
                "none chosen implies no usable call returned true"
            );
            for &cand in list {
                assert!(
                    is_held(cand) || !usable_flags[idx(cand)],
                    "none chosen implies all unavailable"
                );
            }
        }
    }
    kani::cover!(chosen.is_some(), "picked a relay");
    kani::cover!(chosen.is_none(), "no relay available");
}

/// Verifies compiled firewall `Prefix::contains` matches `IpNet::contains` for
/// every IPv4/IPv6 CIDR and address, and `Prefix::host` matches exact equality.
#[kani::proof]
fn firewall_prefix_matches_ipnet() {
    let v6: bool = kani::any();
    let net = if v6 {
        let len: u8 = kani::any();
        kani::assume(len <= 128);
        IpNet::V6(Ipv6Net::new(Ipv6Addr::from(kani::any::<u128>()), len).unwrap())
    } else {
        let len: u8 = kani::any();
        kani::assume(len <= 32);
        IpNet::V4(Ipv4Net::new(Ipv4Addr::from(kani::any::<u32>()), len).unwrap())
    };
    let addr = any_ip();
    let prefix = Prefix::new(&net);
    assert_eq!(prefix.contains(addr), net.contains(&addr));
    assert_eq!(prefix.len(), net.prefix_len());

    let host = any_ip();
    assert_eq!(Prefix::host(host).contains(addr), host == addr);
    kani::cover!(prefix.contains(addr), "matched");
    kani::cover!(!prefix.contains(addr), "unmatched");
}

/// Inductive proof of token-bucket invariants over finite `rate ∈ (0, 1e6]`,
/// `burst ∈ [1, 1e6]`, fractional `tokens ∈ [0, burst]`, and arbitrary
/// timestamps: `tokens` stays within `[0, burst]`, `at` never moves backward,
/// backward time never refills, and `take` succeeds iff at least one token is
/// available.
#[kani::proof]
fn ratelimit_bucket_invariants() {
    let rate: f64 = kani::any();
    let burst: f64 = kani::any();
    let before: f64 = kani::any();
    kani::assume(rate.is_finite() && rate > 0.0 && rate <= 1_000_000.0);
    kani::assume(burst.is_finite() && burst >= 1.0 && burst <= 1_000_000.0);
    kani::assume(before.is_finite() && before >= 0.0 && before <= burst);

    let t0 = Instant::from_nanos(kani::any());
    let t1 = Instant::from_nanos(kani::any());
    let mut b = Bucket::from_parts(before, t0);

    b.refill(t1, rate, burst);
    assert_eq!(b.at(), t0.max(t1), "timestamp must never move backward");
    let after_refill = b.tokens();
    assert!(
        after_refill.is_finite() && after_refill >= before && after_refill <= burst,
        "refill must stay finite and within [before, burst]"
    );
    if t1 <= t0 {
        assert!(after_refill == before, "backward time must not refill");
    }

    let ok = b.take();
    assert_eq!(ok, after_refill >= 1.0);
    assert!(
        b.tokens().is_finite() && b.tokens() >= 0.0 && b.tokens() <= burst,
        "tokens must remain finite and within [0, burst]"
    );
    kani::cover!(ok && t1 > t0, "refilled and took");
    kani::cover!(!ok && t1 <= t0, "denied without refill");
}
