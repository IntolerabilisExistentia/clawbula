//! Storage traits and timer definitions for [`PeerPath`](super::PeerPath).
//!
//! Production instantiates these with sorted lists and [`Instant`] timestamps
//! ([`Addrs`](super::Addrs), [`Paths`](super::Paths), [`ProbeList`](super::ProbeList));
//! `crates/spec` uses bitsets and unit timestamps. Storage types hold no
//! protocol logic.

use core::fmt::Debug;
use core::hash::Hash;
use core::time::Duration;

use crate::Instant;
use crate::types::{Clock, Name, Now, Types};

use super::{IDLE_PUNCH_AFTER, Limits, MOVE_WINDOW, PROOF_TTL, PUNCH_WINDOW};

/// Ordered set of peer addresses.
pub trait Set<A>: Clone + Eq + Hash + Debug + Default {
    fn contains(&self, a: A) -> bool;
    fn insert(&mut self, a: A);
    fn union(&mut self, o: &Self);
    fn is_empty(&self) -> bool;
    fn iter(&self) -> impl Iterator<Item = A> + '_;
    /// Visits each address in set order. Overridden by bitset models under Kani
    /// with a flat `0..32` concrete-index loop so CBMC avoids symbolic barrel
    /// shifters and `trailing_zeros` carry chains.
    fn for_each(&self, mut f: impl FnMut(A)) {
        for a in self.iter() {
            f(a);
        }
    }
    /// Retains up to `n` addresses with the highest `key` (breaking ties by
    /// set order) while preserving the set's iteration order.
    fn best<K: Ord>(self, n: usize, key: impl Fn(A) -> K) -> Self;
}

/// Inline candidate list carried in events.
pub trait Cands<S>: Copy + Eq + Hash + Debug + Default {
    fn set(&self) -> S;
}

/// Stored probe token matcher.
pub trait Tag<A, K>: Clone + Eq + Hash + Debug {
    fn matches(&self, token: &K, to: A, challenge: bool) -> bool;
}

/// Per-address path metadata table (proof timestamps, reflexive probe times,
/// failure counts, and retry backoffs).
pub trait Table<T: Types>: Clone + Eq + Hash + Debug + Default {
    fn proof(&self, a: T::Addr) -> Option<T::Stamp>;
    fn prove(&mut self, a: T::Addr, at: T::Stamp);
    /// Clears all proof timestamps except `keep`.
    fn forget_proofs(&mut self, keep: Option<T::Addr>);
    /// Iterates over `(addr, proven_at)` entries in address order.
    fn proofs(&self) -> impl Iterator<Item = (T::Addr, T::Stamp)> + '_;
    /// Visits each `(addr, proven_at)` entry in address order.
    fn for_each_proof(&self, mut f: impl FnMut(T::Addr, T::Stamp)) {
        for (a, t) in self.proofs() {
            f(a, t);
        }
    }
    fn reflexive(&self, a: T::Addr) -> Option<T::Stamp>;
    fn reflect(&mut self, a: T::Addr, at: T::Stamp);
    fn unreflect(&mut self, a: T::Addr);
    fn reflexives(&self) -> T::Set;
    fn failing(&self, a: T::Addr) -> bool;
    fn any_failing(&self) -> bool;
    /// Increments `a`'s failure count and returns the new count.
    fn fail(&mut self, a: T::Addr) -> u32;
    /// Sets `a`'s failure count to 1.
    fn fail_once(&mut self, a: T::Addr);
    fn retry(&self, a: T::Addr) -> Option<T::Stamp>;
    fn back_off(&mut self, a: T::Addr, at: T::Stamp);
    /// Resets failure count and backoff for `a`, or for all entries if `None`.
    fn clear_failures(&mut self, a: Option<T::Addr>);
    /// Returns true if the table exceeds [`MAX_PATHS`](super::MAX_PATHS) and needs pruning.
    fn crowded(&self) -> bool;
    fn addrs(&self) -> T::Set;
    fn remove(&mut self, a: T::Addr);
}

/// In-flight candidate probes (at most one per address; remote challenges are
/// stored separately in [`Challenge`](super::Challenge)).
pub trait Probes<T: Types>: Clone + Eq + Hash + Debug + Default {
    fn out(&self) -> T::Set;
    fn has(&self, a: T::Addr) -> bool;
    fn is_empty(&self) -> bool;
    fn tries(&self, a: T::Addr) -> u8;
    fn after_move(&self, a: T::Addr) -> bool;
    fn renewed(&self, a: T::Addr) -> bool;
    fn sent_at(&self, a: T::Addr) -> Option<T::Stamp>;
    fn next_at(&self, a: T::Addr) -> Option<T::Stamp>;
    /// Starts a new probe for `a` at attempt 1, replacing any existing probe for `a`.
    fn start(&mut self, a: T::Addr, tag: T::Tag, sent: T::Stamp, next: T::Stamp, after: bool);
    /// Records the next retry attempt for `a`.
    fn again(&mut self, a: T::Addr, tag: T::Tag, sent: T::Stamp, next: T::Stamp, after: bool);
    /// Resets `a`'s attempt count to 1 and marks it renewed.
    fn renew(&mut self, a: T::Addr);
    fn drop(&mut self, a: T::Addr);
    /// Clears `after_move` on all in-flight probes.
    fn clear_after_move(&mut self);
    /// Returns the target address whose latest attempt matches `token`.
    fn find(&self, token: &T::Token) -> Option<T::Addr>;
    /// Returns an address if duplicate probes exist for it (invariant check).
    fn twice(&self) -> Option<T::Addr>;
    /// Returns the first address matching `bad(tries, sent_at, next_at)`.
    fn find_bad(&self, bad: impl Fn(u8, T::Stamp, T::Stamp) -> bool) -> Option<T::Addr>;
}

/// Measured round-trip time storage (constant in abstract models).
pub trait Rtt<E>: Clone + Eq + Hash + Debug + Default {
    fn get(&self) -> Duration;
    fn sample(&mut self, d: E);
}

/// Default RTT assumed before any probe reply is measured.
pub const RTT: Duration = Duration::from_millis(330);

impl Rtt<Duration> for Option<Duration> {
    fn get(&self) -> Duration {
        self.unwrap_or(RTT)
    }
    fn sample(&mut self, d: Duration) {
        *self = Some(d);
    }
}

impl Rtt<()> for () {
    fn get(&self) -> Duration {
        RTT
    }
    fn sample(&mut self, _d: ()) {}
}

/// Bitset implementation of [`Set`] for small address IDs (`0..32`).
impl Set<u8> for u32 {
    fn contains(&self, a: u8) -> bool {
        self & bit(a) != 0
    }
    fn insert(&mut self, a: u8) {
        *self |= bit(a);
    }
    fn union(&mut self, o: &u32) {
        *self |= o;
    }
    fn is_empty(&self) -> bool {
        *self == 0
    }
    fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        bits(*self)
    }
    #[cfg(kani)]
    fn for_each(&self, mut f: impl FnMut(u8)) {
        let mut a = 0u8;
        while a < 32 {
            if *self & (1u32 << a) != 0 {
                f(a);
            }
            a += 1;
        }
    }
    fn best<K: Ord>(self, _n: usize, _key: impl Fn(u8) -> K) -> u32 {
        self
    }
}

impl Cands<u32> for u32 {
    fn set(&self) -> u32 {
        *self
    }
}

pub const fn bit(a: u8) -> u32 {
    if a < 32 { 1 << a } else { 0 }
}

/// Iterates over set bit positions in `s`, lowest first.
pub fn bits(mut s: u32) -> impl Iterator<Item = u8> {
    core::iter::from_fn(move || {
        (s != 0).then(|| {
            let a = s.trailing_zeros() as u8;
            s &= s - 1;
            a
        })
    })
}

/// Timer names queried on [`Clock`] by [`PeerPath`](super::PeerPath).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timer<A> {
    /// Proof expired (older than [`PROOF_TTL`]).
    Proof(A),
    Retry(A),
    Probe(A),
    Challenge,
    Deadline,
    Round,
    Check,
    /// Outbound data unanswered for the given suspicion window.
    Suspect(Duration),
    /// No peer data arrived since the last answered challenge began.
    Quiet,
    /// No traffic in either direction for [`IDLE_PUNCH_AFTER`].
    Idle,
    Look,
    Sent(A),
    Tried,
    Started,
    Reflected(A),
}

impl<A: Copy> Name for Timer<A> {
    fn window(self) -> Duration {
        match self {
            Timer::Proof(_) => PROOF_TTL,
            Timer::Suspect(w) => w,
            Timer::Idle => IDLE_PUNCH_AFTER,
            Timer::Retry(_)
            | Timer::Probe(_)
            | Timer::Challenge
            | Timer::Deadline
            | Timer::Round
            | Timer::Check
            | Timer::Quiet
            | Timer::Look
            | Timer::Sent(_)
            | Timer::Tried
            | Timer::Started
            | Timer::Reflected(_) => Duration::ZERO,
        }
    }
}

/// Rate-limited event categories ([`MAX_MOVES`](super::MAX_MOVES) per
/// [`MOVE_WINDOW`], [`MAX_PUNCHES`](super::MAX_PUNCHES) per [`PUNCH_WINDOW`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    Moves,
    Punches,
}

/// Path machine clock combining [`Clock`] queries with rate-limit accounting.
pub trait Time<T: Types>: Clock<T, Timer<T::Addr>> {
    /// Returns true if `l` has not reached its rate limit.
    fn room(&mut self, l: Limit, limits: &mut T::Limits) -> bool;
    /// Records one occurrence against rate limit `l`.
    fn take(&mut self, l: Limit, limits: &mut T::Limits);
}

impl<T: Types<Stamp = Instant, Elapsed = Duration, Limits = Limits>> Time<T> for Now {
    fn room(&mut self, l: Limit, limits: &mut Limits) -> bool {
        match l {
            Limit::Moves => {
                limits.moves.forget(self.0, MOVE_WINDOW);
                !limits.moves.is_full()
            }
            Limit::Punches => {
                limits.punches.forget(self.0, PUNCH_WINDOW);
                !limits.punches.is_full()
            }
        }
    }

    fn take(&mut self, l: Limit, limits: &mut Limits) {
        match l {
            Limit::Moves => limits.moves.push(self.0),
            Limit::Punches => limits.punches.push(self.0),
        }
    }
}
