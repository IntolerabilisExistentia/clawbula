//! Generic type bundles and traits shared across production, model-checking,
//! and specification instantiations of the state machines.
//!
//! Production, timed models, and proofs instantiate [`Types`] with [`Instant`]
//! timestamps ([`Now`]), socket addresses, sorted lists, and runtime handles.
//! `crates/spec` instantiates it with unit timestamps, small integer IDs,
//! bitsets, and symbolic clock responses so the specification executes the
//! same state-machine code.

use core::fmt::Debug;
use core::hash::Hash;
use core::time::Duration;

use crate::Instant;
use crate::path;
use crate::tunnel::Tries;

/// Type bundle parameterizing the state machines.
///
/// Machines interact with these types only through their trait bounds;
/// runtime-only payloads, timestamps, and error reasons are treated as opaque.
pub trait Types: Copy + Debug + Eq + Hash {
    /// Stored timestamp (`Instant` in production, `()` in abstract models).
    type Stamp: Copy + Ord + Hash + Debug;
    /// Elapsed duration for logging and RTT samples.
    type Elapsed: Copy + Eq + Hash + Debug;
    /// Opaque session handle.
    type Session: Clone + Debug;
    /// Local session or round identifier.
    type Index: Copy + Eq + Hash + Debug;
    /// Tie-breaking key for crossing handshakes ([`crate::tunnel::Order`]).
    type Order: Copy + Ord + Hash + Debug;
    /// Opaque handshake round state (initiator state and message 1).
    type Round: Debug;
    /// Opaque handshake attempt state (queued packets and metadata).
    type Payload: Debug + Default;
    /// Handshake retry schedule.
    type Timing: Tries;
    /// Certificate rejection reason for logs.
    type Cert: Copy + Eq + Hash + Debug;
    /// Peer underlay address.
    type Addr: Copy + Ord + Hash + Debug;
    /// Ordered set of underlay addresses.
    type Set: path::Set<Self::Addr>;
    /// Inline peer candidate list carried in events.
    type Cands: path::Cands<Self::Set>;
    /// Probe token carried on the wire.
    type Token: Copy + Eq + Hash + Debug;
    /// Stored probe token matcher.
    type Tag: path::Tag<Self::Addr, Self::Token>;
    /// Per-address path state table.
    type Table: path::Table<Self>;
    /// In-flight candidate probes.
    type Probes: path::Probes<Self>;
    /// Rate-limit tracking state.
    type Limits: Clone + Eq + Hash + Debug + Default;
    /// Measured round-trip time storage.
    type Rtt: path::Rtt<Self::Elapsed>;
}

/// Marker trait for instantiations whose handles and payloads are cloneable,
/// comparable, and hashable (used by models and tests; production handles hold
/// non-comparable crypto state and packet queues).
pub trait Plain:
    Types<Session: Clone + Eq + Hash, Round: Clone + Eq + Hash, Payload: Clone + Eq + Hash>
{
}

impl<T> Plain for T where
    T: Types<Session: Clone + Eq + Hash, Round: Clone + Eq + Hash, Payload: Clone + Eq + Hash>
{
}

/// Implements `Clone`, `PartialEq`, `Eq`, and `Hash` for generic state-machine
/// types when `T: Plain` (avoiding unconditional bounds from `#[derive]`).
macro_rules! plain {
    ($(struct $name:ident { $($f:ident),* $(,)? })*) => {$(
        impl<T: $crate::types::Plain> Clone for $name<T> {
            fn clone(&self) -> Self {
                $name { $($f: self.$f.clone()),* }
            }
        }
        impl<T: $crate::types::Plain> PartialEq for $name<T> {
            fn eq(&self, o: &Self) -> bool {
                true $(&& self.$f == o.$f)*
            }
        }
        impl<T: $crate::types::Plain> Eq for $name<T> {}
        impl<T: $crate::types::Plain> core::hash::Hash for $name<T> {
            fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
                $(self.$f.hash(h);)*
            }
        }
    )*};
    ($(enum $name:ident {
        $($v:ident $(($($tf:ident),*))? $({$($sf:ident),*})?),* $(,)?
    })*) => {$(
        impl<T: $crate::types::Plain> Clone for $name<T> {
            fn clone(&self) -> Self {
                match self {
                    $(Self::$v $(($($tf),*))? $({$($sf),*})? =>
                        Self::$v $(($($tf.clone()),*))? $({$($sf: $sf.clone()),*})?,)*
                }
            }
        }
        impl<T: $crate::types::Plain> PartialEq for $name<T> {
            #[allow(clippy::unit_cmp, unused_parens)]
            fn eq(&self, o: &Self) -> bool {
                match self {
                    $(Self::$v $(($($tf),*))? $({$($sf),*})? => {
                        let a = ($($($tf,)*)? $($($sf,)*)?);
                        #[allow(unreachable_patterns)]
                        match o {
                            Self::$v $(($($tf),*))? $({$($sf),*})? =>
                                a == ($($($tf,)*)? $($($sf,)*)?),
                            _ => false,
                        }
                    })*
                }
            }
        }
        impl<T: $crate::types::Plain> Eq for $name<T> {}
        impl<T: $crate::types::Plain> core::hash::Hash for $name<T> {
            fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
                core::mem::discriminant(self).hash(h);
                match self {
                    $(Self::$v $(($($tf),*))? $({$($sf),*})? => {
                        $($($tf.hash(h);)*)? $($($sf.hash(h);)*)?
                    })*
                }
            }
        }
    )*};
}
pub(crate) use plain;

/// Identifier for a timer query on [`Clock`], paired with its expiry window.
pub trait Name: Copy {
    fn window(self) -> Duration;
}

/// Abstract clock used by state machines during a single event step.
///
/// Machines never compare timestamps directly. Instead, they create stamps
/// via `now`, `after`, `until`, or `sooner` and query them by timer name `N`.
/// Production uses [`Now`] to compare real [`Instant`] values; `crates/spec`
/// answers queries symbolically and keeps answers consistent within a step.
///
/// Contract: each timer name `N` corresponds to a single stored timestamp and
/// is queried in one place. `after` and `sooner` require a strictly positive
/// duration `d`; use `now` for a zero offset.
pub trait Clock<T: Types, N: Name> {
    /// Returns the current timestamp for timer `t` (expired if `t.window()` is zero).
    fn now(&mut self, t: N) -> T::Stamp;
    /// Returns `now + d` for timer `t` (`d` must be non-zero; not yet expired).
    fn after(&mut self, t: N, d: Duration) -> T::Stamp;
    /// Records a future deadline `at > now` for timer `t` (not yet expired).
    fn until(&mut self, t: N, at: T::Stamp) -> T::Stamp;
    /// Returns `min(at, now + d)` for timer `t` (`d` must be non-zero),
    /// preserving whether `at` had already expired.
    fn sooner(&mut self, t: N, at: Option<T::Stamp>, d: Duration) -> T::Stamp;
    /// Returns whether `now >= at + t.window()`.
    fn passed(&self, t: N, at: T::Stamp) -> bool;
    /// Returns whether `a >= b + t.window()`.
    fn reached(&self, t: N, a: T::Stamp, b: T::Stamp) -> bool;
    /// Returns whether either timestamp in `of` is strictly newer than `than`
    /// (or present when `than` is `None`).
    fn newer(&self, t: N, of: [Option<T::Stamp>; 2], than: Option<T::Stamp>) -> bool;
    /// Returns whether either timestamp in `of` is within `t.window()` of now.
    fn recent(&self, t: N, of: [Option<T::Stamp>; 2]) -> bool;
    /// Returns elapsed time since `at` (for logs and RTT measurement).
    fn since(&self, at: T::Stamp) -> T::Elapsed;
    /// Returns the duration from `from` to `to` (saturating at zero; used for
    /// non-branching spacing calculations).
    fn span(&self, from: T::Stamp, to: T::Stamp) -> Duration;
    /// Returns `at + d` (for scheduling wakeups).
    fn add(&self, at: T::Stamp, d: Duration) -> T::Stamp;
}

/// Production [`Clock`] backed by the event's [`Instant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now(pub Instant);

impl<T: Types<Stamp = Instant, Elapsed = Duration>, N: Name> Clock<T, N> for Now {
    fn now(&mut self, _t: N) -> Instant {
        self.0
    }

    fn after(&mut self, _t: N, d: Duration) -> Instant {
        debug_assert!(!d.is_zero());
        self.0 + d
    }

    fn until(&mut self, _t: N, at: Instant) -> Instant {
        debug_assert!(at > self.0);
        at
    }

    fn sooner(&mut self, _t: N, at: Option<Instant>, d: Duration) -> Instant {
        debug_assert!(!d.is_zero());
        let t = self.0 + d;
        at.map_or(t, |a| a.min(t))
    }

    fn passed(&self, t: N, at: Instant) -> bool {
        self.0 >= at + t.window()
    }

    fn reached(&self, t: N, a: Instant, b: Instant) -> bool {
        a >= b + t.window()
    }

    fn newer(&self, _t: N, of: [Option<Instant>; 2], than: Option<Instant>) -> bool {
        of.into_iter().flatten().any(|a| than.is_none_or(|l| a > l))
    }

    fn recent(&self, t: N, of: [Option<Instant>; 2]) -> bool {
        of.into_iter().flatten().any(|a| self.0 < a + t.window())
    }

    fn since(&self, at: Instant) -> Duration {
        self.0.saturating_duration_since(at)
    }

    fn span(&self, from: Instant, to: Instant) -> Duration {
        to.saturating_duration_since(from)
    }

    fn add(&self, at: Instant, d: Duration) -> Instant {
        at + d
    }
}

/// Action sink for a state-machine step.
pub trait Out<A> {
    fn push(&mut self, a: A);
    /// Emits a non-semantic action (such as a wakeup or diagnostic log note).
    /// Abstract models may skip evaluating the closure.
    fn note(&mut self, a: impl FnOnce() -> A) {
        self.push(a());
    }
}

impl<A> Out<A> for alloc::vec::Vec<A> {
    fn push(&mut self, a: A) {
        alloc::vec::Vec::push(self, a);
    }
}

#[cfg(all(kani, feature = "proofs"))]
impl<A, const N: usize> Out<A> for crate::path::List<A, N> {
    fn push(&mut self, a: A) {
        crate::path::List::push(self, a);
    }
}

/// Test and proof instantiation using production types with `u32` session IDs.
#[cfg(any(test, kani))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Test;

#[cfg(any(test, kani))]
impl Types for Test {
    type Stamp = Instant;
    type Elapsed = Duration;
    type Session = u32;
    type Index = u32;
    type Order = crate::tunnel::Order;
    type Round = ();
    type Payload = alloc::vec::Vec<u8>;
    type Timing = crate::tunnel::Timing;
    type Cert = &'static str;
    type Addr = core::net::SocketAddr;
    type Set = path::Addrs;
    type Cands = path::Candidates;
    type Token = path::Token;
    type Tag = path::Token;
    type Table = path::Paths;
    type Probes = path::ProbeList;
    type Limits = path::Limits;
    type Rtt = Option<Duration>;
}
