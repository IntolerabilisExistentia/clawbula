//! Kani proofs verifying that [`PeerPath`] steps preserve [`broken_invariant`](super::PeerPath::broken_invariant)
//! from arbitrary bounded states (`cargo xtask kani mach`).
//!
//! Proofs use [`arbitrary::Proof`] (data-independent `u8` addresses) and
//! fixed-capacity lists (`list`, `arbitrary`) to stay within CBMC memory and
//! runtime limits.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;

use super::arbitrary::{self, Addr, Proof};
use super::{Addrs, Class, Mutant, Random, Token, View};
use crate::Instant;
use crate::types::Now;

type PeerPath = super::PeerPath<Proof>;
type Event = super::Event<Proof>;
type Actions = super::Actions<Proof>;

/// Symbolic peer world over [`arbitrary::ADDRS`] covering hub/member, relay,
/// mixed address classes/v6/allow/usable flags, candidates, and peer timers.
struct World {
    hub: bool,
    leads: bool,
    relay: bool,
    class: [Class; 2],
    v6: [bool; 2],
    usable: [bool; 2],
    allowed: [bool; 2],
    candidates: Addrs<Addr>,
    dead_since: Option<Instant>,
    last_peer_data: Option<Instant>,
    last_tx: Option<Instant>,
    last_rx: Option<Instant>,
}

impl World {
    fn any() -> World {
        World {
            hub: kani::any(),
            leads: kani::any(),
            relay: kani::any(),
            class: [arbitrary::class(), arbitrary::class()],
            v6: [kani::any(), kani::any()],
            usable: [kani::any(), kani::any()],
            allowed: [kani::any(), kani::any()],
            candidates: arbitrary::subset(),
            dead_since: arbitrary::maybe(arbitrary::time),
            last_peer_data: arbitrary::maybe(arbitrary::time),
            last_tx: arbitrary::maybe(arbitrary::time),
            last_rx: arbitrary::maybe(arbitrary::time),
        }
    }

    fn slot(a: Addr) -> usize {
        usize::from(a != arbitrary::ADDRS[0])
    }
}

impl View<Proof> for World {
    fn hub(&self) -> bool {
        self.hub
    }
    fn leads(&self) -> bool {
        self.leads
    }
    fn class(&self, a: Addr) -> Class {
        self.class[Self::slot(a)]
    }
    fn v6(&self, a: Addr) -> bool {
        self.v6[Self::slot(a)]
    }
    fn usable(&self, a: Addr) -> bool {
        self.usable[Self::slot(a)]
    }
    fn candidates(&self) -> Addrs<Addr> {
        self.candidates.clone()
    }
    fn allowed(&self, a: Addr) -> bool {
        self.allowed[Self::slot(a)]
    }
    fn relay(&self) -> bool {
        self.relay
    }
    fn dead_since(&self) -> Option<Instant> {
        self.dead_since
    }
    fn last_peer_data(&self) -> Option<Instant> {
        self.last_peer_data
    }
    fn last_tx(&self) -> Option<Instant> {
        self.last_tx
    }
    fn last_rx(&self) -> Option<Instant> {
        self.last_rx
    }
    fn mutant(&self, _m: Mutant) -> bool {
        false
    }
}

struct Fixed;

impl Random<Proof> for Fixed {
    fn token(&mut self, _to: Addr, _challenge: bool) -> (Token, Token) {
        ([7; super::PROBE_TOKEN_LEN], [7; super::PROBE_TOKEN_LEN])
    }
    fn between(&mut self, lo: Duration, _hi: Duration) -> Duration {
        lo
    }
    fn jitter(&mut self, d: Duration, _frac: f64) -> Duration {
        d
    }
}

fn addr(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), 4242)
}

/// Minimal reproducer for a CBMC 6.11 enum-union folding quirk: when variants
/// have different layouts, reading a shared field through an earlier variant's
/// union layout prevents constant folding and forces symbolic branching.
#[cfg_attr(kani, repr(u8))]
#[derive(Clone, Copy)]
#[allow(dead_code)] // Only constructed as `Ev::H`.
enum Ev {
    R {
        from: Option<SocketAddr>,
        c: u16,
    },
    H {
        from: Option<SocketAddr>,
        m: bool,
        more: [(u32, u16); 2],
    },
}

#[inline(never)]
fn from_of(e: Ev) -> Option<SocketAddr> {
    match e {
        Ev::R { from, .. } | Ev::H { from, .. } => from,
    }
}

#[kani::proof]
fn union_read() {
    let from = from_of(Ev::H {
        from: Some(addr(1)),
        m: true,
        more: [(1, 2); 2],
    });
    let mut n = 0u8;
    if from.is_some() {
        n += 1;
    }
    assert!(n == 1);
}

/// Defines a step proof with common stubs (`unwind(7)` covers `MAX_MOVES = 6`).
macro_rules! step_proof {
    ($(#[$m:meta])* fn $name:ident() $body:block) => {
        $(#[$m])*
        #[kani::proof]
        #[kani::unwind(7)]
        #[kani::stub(super::PeerPath::prune, super::PeerPath::no_prune)]
        #[kani::stub(super::PeerPath::capped, super::PeerPath::capped_within)]
        fn $name() $body
    };
}

step_proof! {
    /// Verifies that any packet rejected by `Gates::rx_needed` leaves `gates()`
    /// unchanged and emits no actions.
    fn gates_keep_nothing() {
        let v = World::any();
        let mut m = PeerPath::any_small();
        let from = arbitrary::maybe(arbitrary::one_of);
        let clock = arbitrary::clock();
        let before = m.gates();
        kani::assume(!before.rx_needed(from, true, clock));
        let mut out = Actions::new();
        let c = &mut Now(arbitrary::time());
        m.handle(c, Event::Rx { from, clock }, &v, &mut Fixed, &mut out);
        assert!(m.gates() == before);
        assert!(out.is_empty());
        kani::cover!(true, "a packet");
        // Workaround: Kani 0.68 reports spurious deallocation errors when dropping `Actions`.
        core::mem::forget(out);
    }
}

step_proof! {
    fn invariants_after_rx() {
        let v = World::any();
        let mut m = PeerPath::any_small();
        kani::assume(m.broken_invariant().is_none());
        let from = arbitrary::maybe(arbitrary::one_of);
        let ev = Event::Rx {
            from,
            clock: arbitrary::clock(),
        };
        let mut out = Actions::new();
        m.handle(&mut Now(arbitrary::time()), ev, &v, &mut Fixed, &mut out);
        assert!(m.broken_invariant().is_none());
        kani::cover!(true, "a packet");
        core::mem::forget(out);
    }
}

/// Checks that `step` preserves `broken_invariant().is_none()` from any valid state.
fn invariants_kept(step: impl FnOnce(&mut PeerPath, &mut Now, &World, &mut Actions)) {
    let v = World::any();
    let mut m = PeerPath::any_small();
    kani::assume(m.broken_invariant().is_none());
    let mut out = Actions::new();
    step(&mut m, &mut Now(arbitrary::time()), &v, &mut out);
    assert!(m.broken_invariant().is_none());
    kani::cover!(true, "a step");
    core::mem::forget(out);
}

/// Checks that `step` leaves all invariant-relevant fields (`Concern`) unchanged.
fn concern_kept(step: impl FnOnce(&mut PeerPath, &mut Now, &World, &mut Actions)) {
    let v = World::any();
    let mut m = PeerPath::any_small();
    let before = m.concern();
    let mut out = Actions::new();
    step(&mut m, &mut Now(arbitrary::time()), &v, &mut out);
    assert!(m.concern() == before);
    kani::cover!(true, "a step");
    core::mem::forget(out);
}

// Compositional tick proofs: each sub-step of `PeerPath::tick` preserves the
// invariants from any valid state. Sub-calls that are proved separately
// (`climb`, `probe_round`, `probe`, `death`, `recover`) are stubbed out in
// their callers to keep solver formulas small.

step_proof! {
    #[kani::stub(super::PeerPath::climb, super::PeerPath::no_climb)]
    #[kani::stub(super::PeerPath::probe_round, super::PeerPath::no_round)]
    fn invariants_after_round() {
        concern_kept(|m, c, v, out| m.round(c, v, &mut Fixed, out));
    }
}

step_proof! {
    #[kani::stub(super::PeerPath::probe, super::PeerPath::no_probe)]
    fn invariants_after_probe_round() {
        concern_kept(|m, c, v, out| m.probe_round(c, v, &mut Fixed, out));
    }
}

step_proof! {
    #[kani::stub(super::PeerPath::probe, super::PeerPath::no_probe)]
    fn invariants_after_recover() {
        concern_kept(|m, c, v, out| m.recover(c, v, &mut Fixed, out));
    }
}

step_proof! {
    fn invariants_after_probe() {
        invariants_kept(|m, c, v, out| {
            m.probe(c, arbitrary::one_of(), v, &mut Fixed, out)
        });
    }
}

step_proof! {
    fn invariants_after_climb() {
        invariants_kept(|m, c, v, out| m.climb(c, v, out));
    }
}

step_proof! {
    fn invariants_after_probe_timers() {
        invariants_kept(|m, c, _, out| m.probe_timers(c, &mut Fixed, out));
    }
}

// `death` and `recover` are tail calls in `challenge_timers`; stub them here
// and verify them separately below (`no_climb` matches `death`'s signature).

step_proof! {
    #[kani::stub(super::PeerPath::death, super::PeerPath::no_climb)]
    #[kani::stub(super::PeerPath::recover, super::PeerPath::no_round)]
    fn invariants_after_challenge_timers() {
        invariants_kept(|m, c, v, out| m.challenge_timers(c, v, &mut Fixed, out));
    }
}

step_proof! {
    fn invariants_after_death() {
        invariants_kept(|m, c, v, out| m.death(c, v, out));
    }
}

step_proof! {
    fn invariants_after_check() {
        let v = World::any();
        let mut m = PeerPath::any_small();
        kani::assume(m.broken_invariant().is_none());
        let had = m.challenge().is_some();
        let mut out = Actions::new();
        m.check(&mut Now(arbitrary::time()), &v, &mut Fixed, &mut out);
        assert!(m.broken_invariant().is_none());
        kani::cover!(!had && m.challenge().is_some(), "started a challenge");
        core::mem::forget(out);
    }
}

/// Verifies `PeerPath::trim_reflexives` only clears `reflexive_at` on a subset
/// of entries (proving `havoc_reflexives` is an exact over-approximation for
/// `invariants_after_prune`), leaves `Concern` and all other `PathInfo` fields
/// untouched, and keeps the most recent reflexive entries when trimming.
#[kani::proof]
#[kani::unwind(6)]
fn invariants_after_trim_reflexives() {
    let mut m = PeerPath::any_for_prune();
    let before = m.concern();
    let before_info = [
        m.paths().get(&arbitrary::ADDRS[0]),
        m.paths().get(&arbitrary::ADDRS[1]),
    ];
    let r0 = before_info[0].and_then(|p| p.reflexive_at);
    let r1 = before_info[1].and_then(|p| p.reflexive_at);
    let max = if kani::any() {
        1
    } else {
        super::MAX_CANDIDATES
    };
    m.trim_reflexives(max);
    assert!(
        m.concern() == before,
        "trim_reflexives must not touch concern"
    );
    for (i, a) in arbitrary::ADDRS.into_iter().enumerate() {
        let after = m.paths().get(&a);
        match (before_info[i], after) {
            (None, None) => {}
            (Some(b), Some(p)) => {
                assert!(p.proven_at == b.proven_at, "proof unchanged");
                assert!(p.failures == b.failures, "failures unchanged");
                assert!(p.retry_at == b.retry_at, "retry_at unchanged");
                assert!(
                    p.reflexive_at == b.reflexive_at || p.reflexive_at.is_none(),
                    "reflexive_at may only be cleared"
                );
            }
            _ => panic!("trim_reflexives must not insert or remove path entries"),
        }
    }
    let after_r0 = m
        .paths()
        .get(&arbitrary::ADDRS[0])
        .and_then(|p| p.reflexive_at);
    let after_r1 = m
        .paths()
        .get(&arbitrary::ADDRS[1])
        .and_then(|p| p.reflexive_at);
    if max == 1
        && let (Some(t0), Some(t1)) = (r0, r1)
    {
        if t0 > t1 {
            assert!(after_r0.is_some() && after_r1.is_none());
        } else if t1 > t0 {
            assert!(after_r1.is_some() && after_r0.is_none());
        } else {
            assert!(after_r0.is_some() ^ after_r1.is_some());
        }
    }
    let trimmed = (r0.is_some() && after_r0.is_none()) || (r1.is_some() && after_r1.is_none());
    kani::cover!(trimmed, "trimmed an older reflexive entry");
}

/// Verifies `PeerPath::prune` (stubbed out in `step_proof!` harnesses) leaves
/// invariant-relevant state (`Concern`) untouched and never evicts fresh
/// proofs.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::PeerPath::capped, super::PeerPath::capped_within)]
#[kani::stub(super::PeerPath::trim_reflexives, super::PeerPath::havoc_reflexives)]
fn invariants_after_prune() {
    let proof_of =
        |m: &PeerPath, a: Addr| <super::Paths<Addr> as super::Table<Proof>>::proof(m.paths(), a);
    let v = World::any();
    let mut m = PeerPath::any_for_prune();
    let c = Now(arbitrary::time());
    let before = m.concern();
    let fresh: [bool; 2] = [
        proof_of(&m, arbitrary::ADDRS[0])
            .is_some_and(|t| PeerPath::fresh(&c, arbitrary::ADDRS[0], t)),
        proof_of(&m, arbitrary::ADDRS[1])
            .is_some_and(|t| PeerPath::fresh(&c, arbitrary::ADDRS[1], t)),
    ];
    m.prune(&c, &v);
    assert!(m.concern() == before, "prune must not touch concern");
    for (i, a) in arbitrary::ADDRS.into_iter().enumerate() {
        if fresh[i] {
            assert!(
                proof_of(&m, a).is_some(),
                "prune must not evict fresh proofs"
            );
        }
    }
    kani::cover!(fresh[0] || fresh[1], "preserved a fresh proof");
}

/// Verifies that `Time::room` and `Time::take` enforce exact sliding-window limits.
#[kani::proof]
#[kani::unwind(7)]
fn limits_room_take() {
    use super::{Limit, Limits, MAX_MOVES, MAX_PUNCHES, MOVE_WINDOW, PUNCH_WINDOW, Time};
    let mut l = Limits::default();
    for _ in 0..MAX_MOVES {
        if kani::any() {
            l.moves.push(arbitrary::time());
        }
    }
    for _ in 0..MAX_PUNCHES {
        if kani::any() {
            l.punches.push(arbitrary::time());
        }
    }
    let mut c = Now(arbitrary::time());
    let limit: Limit = if kani::any() {
        Limit::Moves
    } else {
        Limit::Punches
    };
    let (most, window) = match limit {
        Limit::Moves => (MAX_MOVES, MOVE_WINDOW),
        Limit::Punches => (MAX_PUNCHES, PUNCH_WINDOW),
    };
    let now = c.0;
    let within = |l: &Limits| match limit {
        Limit::Moves => l.moves.iter().filter(|t| now < *t + window).count(),
        Limit::Punches => l.punches.iter().filter(|t| now < *t + window).count(),
    };
    let n = within(&l);
    let room = <Now as Time<Proof>>::room(&mut c, limit, &mut l);
    assert_eq!(room, n < most);
    if room {
        <Now as Time<Proof>>::take(&mut c, limit, &mut l);
        assert_eq!(within(&l), n + 1);
    }
}

// Equivalence proofs between `Fixed` (`List` under proofs) and `Vec` for every
// operation used by the state machines, within capacity bounds.

/// Builds a `Vec` and `List` containing the same `n` symbolic bytes.
/// Length `n` is concrete to avoid symbolic heap allocation in CBMC.
fn same_items<const N: usize>(n: usize) -> (Vec<u8>, super::List<u8, N>) {
    let v: Vec<u8> = (0..n).map(|_| kani::any::<u8>() % 4).collect();
    let l = v.iter().copied().collect();
    (v, l)
}

fn agree<const N: usize>(v: &Vec<u8>, l: &super::List<u8, N>) {
    assert!(l.len() == v.len() && l.is_empty() == v.is_empty());
    assert!(l.iter().eq(v.iter()));
    assert!(l.to_vec() == *v);
    assert!(l.clone().into_iter().eq(v.iter().copied()));
}

fn count(s: impl Iterator<Item = u8>, x: u8) -> usize {
    s.filter(|y| *y == x).count()
}

/// Runs a `List` vs `Vec` equivalence proof for capacities 2 and 4.
macro_rules! list_proof {
    ($($name:ident($v:ident, $l:ident, $x:ident, $i:ident) $body:block)*) => {$(
        #[kani::proof]
        #[kani::unwind(7)]
        fn $name() {
            fn room<const N: usize>() {
                for n in 0..=N {
                    let (mut $v, mut $l) = same_items::<N>(n);
                    let ($x, $i): (u8, usize) = (kani::any::<u8>() % 4, kani::any());
                    $body;
                    agree(&$v, &$l);
                    core::mem::forget($v);
                }
            }
            room::<2>();
            room::<4>();
        }
    )*};
}

list_proof! {
    list_push(v, l, x, _i) {
        if v.len() < N {
            v.push(x);
            l.push(x);
        }
    }
    list_insert(v, l, x, i) {
        if v.len() < N && i <= v.len() {
            v.insert(i, x);
            l.insert(i, x);
        }
    }
    list_retain(v, l, x, _i) {
        v.retain(|y| y % 2 == x % 2);
        l.retain(|y| y % 2 == x % 2);
    }
    list_retain_mut(v, l, x, _i) {
        let keep = |y: &mut u8| {
            *y = y.wrapping_add(1);
            *y != x
        };
        v.retain_mut(keep);
        l.retain_mut(keep);
    }
    list_dedup(v, l, _x, _i) {
        v.dedup();
        l.dedup();
    }
    list_clear(v, l, _x, _i) {
        v.clear();
        l.clear();
    }
    list_reads(v, l, x, i) {
        assert!(l.contains(&x) == v.contains(&x));
        if i < v.len() {
            assert!(l[i] == v[i]);
            l[i] = x;
            v[i] = x;
        }
        if v.is_sorted() {
            match (l.binary_search_by(|y| y.cmp(&x)), v.binary_search_by(|y| y.cmp(&x))) {
                (Ok(a), Ok(b)) => assert!(l[a] == x && v[b] == x),
                (a, b) => assert!(a == b),
            }
        }
        let mut w: super::List<u8, N> = super::List::new();
        w.extend(v.iter());
        assert!(w == l);
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn list_sort_unstable_by() {
    fn room<const N: usize>() {
        for n in 0..=N {
            let (v, mut l) = same_items::<N>(n);
            l.sort_unstable_by(|a, b| b.cmp(a));
            assert!(l.iter().is_sorted_by(|a, b| a >= b));
            for x in 0..4 {
                assert!(count(l.iter().copied(), x) == count(v.iter().copied(), x));
            }
            core::mem::forget(v);
        }
    }
    room::<2>();
    room::<4>();
}

#[kani::proof]
#[kani::unwind(7)]
fn list_sort_by_key() {
    fn room<const N: usize>() {
        for n in 0..=N {
            let (v, mut l) = same_items::<N>(n);
            l.sort_by_key(|y| y / 2);
            assert!(l.iter().is_sorted_by_key(|y| y / 2));
            for k in 0..2 {
                let key = |y: &&u8| **y / 2 == k;
                assert!(l.iter().filter(key).eq(v.iter().filter(key)));
            }
            core::mem::forget(v);
        }
    }
    room::<2>();
    room::<4>();
}
