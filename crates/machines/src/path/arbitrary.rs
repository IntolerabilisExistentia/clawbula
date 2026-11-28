//! Kani proof instantiation ([`Proof`]), bounded symbolic state generators,
//! and method stubs for `path::proofs`.
//!
//! Written for CBMC tractability: straight-line pushes and fixed-index writes
//! avoid symbolic offsets that cause formula blowup.

use core::cmp::Ordering;
use core::time::Duration;

use super::discovery::Discovery;
use super::liveness::{Challenge, Liveness};
use super::recent::Recent;
use super::route::RouteState;
use super::*;
use crate::Instant;
use crate::types::{Out, Types};

/// Proof instantiation matching production collections, clock, tokens, and
/// caps, but replacing `SocketAddr` with `u8` ([`Addr`]).
///
/// Soundness by data independence: [`PeerPath`] and [`PeerPath::broken_invariant`]
/// are generic over `T::Addr`, and the collections ([`Addrs`], [`Paths`],
/// [`ProbeList`], [`Candidates`]) only compare (`Eq`) and order
/// ([`Address::order`]) addresses, while [`View`] supplies all address
/// properties. Any order-preserving injection from `u8` to `SocketAddr` maps
/// executions step-for-step, so proofs over two addresses ([`ADDRS`]) plus
/// relay hold for every production state with at most two distinct addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Proof;

impl Types for Proof {
    type Stamp = Instant;
    type Elapsed = Duration;
    type Session = u32;
    type Index = u32;
    type Order = crate::tunnel::Order;
    type Round = ();
    type Payload = alloc::vec::Vec<u8>;
    type Timing = crate::tunnel::Timing;
    type Cert = &'static str;
    type Addr = Addr;
    type Set = Addrs<Addr>;
    type Cands = Candidates<Addr>;
    type Token = Token;
    type Tag = Token;
    type Table = Paths<Addr>;
    type Probes = ProbeList<Addr>;
    type Limits = Limits;
    type Rtt = Option<Duration>;
}

pub type Addr = u8;

impl Address for u8 {
    fn order(&self, o: &u8) -> Ordering {
        self.cmp(o)
    }
}

pub const ADDRS: [Addr; 2] = [1, 2];

/// Symbolic timestamps are bounded to `[BASE, BASE + SPAN)`.
pub const BASE: Instant = Instant::from_nanos(1 << 40);
pub const SPAN: u64 = 1 << 39;

pub fn time() -> Instant {
    Instant::from_nanos(BASE.as_nanos() + kani::any::<u64>() % SPAN)
}

pub fn maybe<T>(f: impl FnOnce() -> T) -> Option<T> {
    if kani::any() { Some(f()) } else { None }
}

pub fn one_of() -> Addr {
    if kani::any() { ADDRS[0] } else { ADDRS[1] }
}

fn remote() -> Remote<Addr> {
    match kani::any::<u8>() % 3 {
        0 => Remote::None,
        1 => Remote::Relay,
        _ => Remote::Direct(one_of()),
    }
}

pub fn class() -> Class {
    match kani::any::<u8>() % 4 {
        0 => Class::Relay,
        1 => Class::Public,
        2 => Class::Private,
        _ => Class::OnLink,
    }
}

pub fn clock() -> Clock {
    kani::any()
}

fn recent<const N: usize>() -> Recent<N> {
    let mut r = Recent::default();
    for _ in 0..N {
        if kani::any() {
            r.push(time());
        }
    }
    r
}

pub fn subset() -> Addrs<Addr> {
    let mut s = List::new();
    if kani::any() {
        s.push(ADDRS[0]);
    }
    if kani::any() {
        s.push(ADDRS[1]);
    }
    Addrs::sorted(s)
}

/// Arbitrary state token (excludes `0xff` prefix reserved for test/proof fixtures).
fn token() -> Token {
    let token: Token = kani::any();
    kani::assume(token[0] != 0xff);
    token
}

fn probe(to: Addr) -> Probe<Addr> {
    Probe {
        token: token(),
        to,
        tries: kani::any(),
        sent_at: time(),
        next_at: time(),
        after_move: kani::any(),
        renewed: kani::any(),
    }
}

impl PeerPath<Proof> {
    /// Generates an arbitrary bounded [`PeerPath`] state over [`ADDRS`].
    pub fn any_small() -> PeerPath<Proof> {
        let mut m = Self::any_for_prune();
        m.limits = Limits {
            moves: recent(),
            punches: recent(),
        };
        m
    }

    /// Like [`Self::any_small`] with empty `limits` (unused by `PeerPath::prune`),
    /// allowing `unwind(4)` instead of `unwind(7)` in `invariants_after_prune`.
    pub fn any_for_prune() -> PeerPath<Proof> {
        let mut paths = Paths::default();
        for a in ADDRS {
            if kani::any() {
                let info = PathInfo {
                    proven_at: maybe(time),
                    reflexive_at: maybe(time),
                    failures: kani::any::<u32>() % 8,
                    retry_at: maybe(time),
                };
                paths.with(a, |p| *p = info);
            }
        }
        // At most two probes (one per address in `ADDRS`).
        let mut probes = ProbeList::default();
        for _ in 0..2 {
            if kani::any() {
                probes.put(probe(one_of()));
            }
        }
        PeerPath {
            route: RouteState {
                remote: remote(),
                leads: kani::any(),
                class: maybe(class),
                clock: clock(),
                followed: maybe(|| (clock(), remote())),
                remembered: [maybe(one_of), None],
            },
            life: Liveness {
                challenge: maybe(|| Challenge {
                    started: time(),
                    deadline: time(),
                    tag: token(),
                    tries: kani::any(),
                    sent_at: time(),
                    next_at: time(),
                    after_move: kani::any(),
                }),
                answered: maybe(time),
                rtt: maybe(|| Duration::from_millis(kani::any::<u64>() % 10_000)),
                resumed: kani::any(),
                suspicion_at: time(),
            },
            discovery: Discovery {
                paths,
                probes,
                round_at: maybe(time),
                want_round: kani::any(),
                seen: subset(),
                peer: Candidates::any(ADDRS),
                punched: kani::any(),
                next_check: time(),
                moved: kani::any(),
                change: kani::any(),
            },
            limits: Limits::default(),
        }
    }
}

/// Projection of the fields checked by [`PeerPath::broken_invariant`].
/// If a step leaves `Concern` unchanged, all invariants are preserved.
pub struct Concern {
    remote: Remote<Addr>,
    challenge: Option<Challenge<Proof>>,
    probes: ProbeList<Addr>,
}

impl PeerPath<Proof> {
    pub fn concern(&self) -> Concern {
        Concern {
            remote: self.route.remote,
            challenge: self.life.challenge.clone(),
            probes: self.discovery.probes.clone(),
        }
    }
}

impl PartialEq for Concern {
    fn eq(&self, o: &Concern) -> bool {
        // Compare tokens as u128 so CBMC avoids unrolling a 16-byte loop.
        let token = |t: Token| u128::from_ne_bytes(t);
        let same = |a: &Probe<Addr>, b: &Probe<Addr>| {
            token(a.token) == token(b.token)
                && (a.to, a.tries, a.sent_at, a.next_at) == (b.to, b.tries, b.sent_at, b.next_at)
        };
        let fields = |c: &Challenge<Proof>| {
            let t = (c.started, c.deadline, c.tries, c.sent_at, c.next_at);
            (token(c.tag), t)
        };
        self.remote == o.remote
            && self.challenge.as_ref().map(fields) == o.challenge.as_ref().map(fields)
            && self.probes.len() == o.probes.len()
            && self
                .probes
                .iter()
                .zip(o.probes.iter())
                .all(|(a, b)| same(a, b))
    }
}

/// Kani method stubs on `PeerPath<T>` (must match the stubbed method's generic parameters).
#[allow(dead_code)]
impl<T: Types> PeerPath<T> {
    /// Stub for [`PeerPath::capped`] asserting the input already fits within [`MAX_CANDIDATES`].
    pub(super) fn capped_within(&self, addrs: T::Set, _v: &impl View<T>) -> T::Set {
        kani::assert(addrs.iter().count() <= MAX_CANDIDATES, "within the cap");
        addrs
    }

    /// Stub for `prune`, which is unreachable in two-address proofs.
    pub(super) fn no_prune(&mut self, _c: &impl Time<T>, _v: &impl View<T>) {
        kani::assert(false, "no prune with so few paths");
    }

    /// Over-approximation of `trim_reflexives` for `invariants_after_prune`:
    /// nondeterministically clears `reflexive_at` on any subset of reflexive
    /// entries, leaving `concern` and all other `PathInfo` fields untouched.
    pub(super) fn havoc_reflexives(&mut self, _max: usize) {
        for a in self.discovery.paths.reflexives().iter() {
            if kani::any() {
                self.discovery.paths.unreflect(a);
            }
        }
    }

    pub(super) fn no_climb(
        &mut self,
        _c: &mut impl Time<T>,
        _v: &impl View<T>,
        _out: &mut impl Out<Action<T>>,
    ) {
    }

    pub(super) fn no_round(
        &mut self,
        _c: &mut impl Time<T>,
        _v: &impl View<T>,
        _rng: &mut impl Random<T>,
        _out: &mut impl Out<Action<T>>,
    ) {
    }

    pub(super) fn no_probe(
        &mut self,
        _c: &mut impl Time<T>,
        _to: T::Addr,
        _v: &impl View<T>,
        _rng: &mut impl Random<T>,
        _out: &mut impl Out<Action<T>>,
    ) {
    }
}
