//! Per-peer session and handshake state machine ([`Tunnel`]).
//!
//! Manages sending session selection, session expiry/eviction, rehandshakes,
//! and handshake retry attempts. Both peers execute the same rules so crossing
//! handshakes and session transitions converge symmetrically.
//!
//! Like WireGuard, a tunnel holds at most three sessions:
//! - `current`: active sending session (initiated locally, or answered once
//!   confirmed by the peer's first packet).
//! - `previous`: receive-only session kept while in-flight packets arrive
//!   after a switch, or a displaced responder session (see [`Tunnel::displace`]).
//! - `next`: single pending handshake slot (either our attempt's open round or
//!   an unconfirmed responder session waiting for the initiator's first packet).
//!
//! Switching `current` evicts any existing `previous` session.
//!
//! Crypto, packet queues, and round payloads stay opaque via [`Types`], time
//! queries go through [`Clock`], and external data-path facts come from
//! [`View`]. Building a new round is split into [`Action::Build`] and
//! [`Event::Built`] so state transitions never block on crypto or table locks.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use crate::path::List;
use crate::types::{Clock, Name, Out, Types};

/// Passive keepalive delay after receiving authenticated data without sending
/// anything back, scaled by `1 +/- KEEPALIVE_JITTER`.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const KEEPALIVE_JITTER: f64 = 0.2;
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Dead-peer timeout: if outbound data goes unacknowledged for this long,
/// trigger a new handshake.
pub const DEAD_PEER_TIMEOUT: Duration =
    Duration::from_secs(KEEPALIVE_TIMEOUT.as_secs() + REKEY_TIMEOUT.as_secs());
/// Lifetime after which an unconfirmed responder session may be dropped as an
/// orphan (message 2 lost or peer moved on).
pub const UNCONFIRMED_TIMEOUT: Duration = DEAD_PEER_TIMEOUT;

// Maximum jittered passive keepalive must arrive before the peer's dead-peer timeout.
const _: () = assert!(
    KEEPALIVE_TIMEOUT.as_secs_f64() * (1.0 + KEEPALIVE_JITTER) + 1.0
        < DEAD_PEER_TIMEOUT.as_secs_f64()
);

/// Minimum possible jittered passive keepalive delay.
pub const KEEPALIVE_EARLIEST: Duration =
    Duration::from_millis((KEEPALIVE_TIMEOUT.as_millis() as f64 * (1.0 - KEEPALIVE_JITTER)) as u64);

// Confirmation test retries must complete before the earliest passive keepalive.
const _: () =
    assert!(CONFIRM_GAP.as_millis() * (CONFIRM_TRIES as u128 - 1) < KEEPALIVE_EARLIEST.as_millis());

/// Total order for resolving crossing handshakes: message 1 timestamp, then
/// initiator static public key. Both peers observe both message 1s and choose
/// the higher `Order` as winner ([`Tunnel::answers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    pub time: u64,
    pub initiator: [u8; 32],
}

/// Disposition for an incoming handshake message 1 that passed replay,
/// certificate, and isolation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Message1 {
    /// Duplicate of the message 1 whose responder session is still waiting:
    /// resend the cached message 2.
    Again,
    /// Duplicate timestamp, but its session is no longer waiting: treat as replay.
    Replayed,
    /// Record timestamp (blocking duplicates) without answering: our open
    /// round has a higher [`Order`] and wins the crossing ([`Tunnel::answers`]).
    Crossed,
    /// Record timestamp and answer with a new responder session ([`Event::Answered`]).
    Answer,
}

/// Classifies an incoming message 1 given whether it is a `copy` of the newest
/// accepted timestamp, whether that session is still `waiting`, and whether
/// our open round beats it (`ours_wins`).
pub fn message1(copy: bool, waiting: bool, ours_wins: bool) -> Message1 {
    match (copy, waiting, ours_wins) {
        (true, true, _) => Message1::Again,
        (true, false, _) => Message1::Replayed,
        (false, _, true) => Message1::Crossed,
        (false, _, false) => Message1::Answer,
    }
}

/// Number of initial rekey attempts sent only to the active direct remote.
pub const REKEY_DIRECT_TRIES: u8 = 3;
/// Mean interval between periodic session/timer checks (scaled by `1 +/- CHECK_JITTER`).
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);
pub const CHECK_JITTER: f64 = 0.2;
pub const FIRST_CHECK: Duration = Duration::from_secs(1);
/// Silence period after which `previous` is removed once the peer has sent on `current`.
pub const ALTERNATE_SILENCE: Duration = Duration::from_secs(10);
/// Interval between confirmation `TestRequest` retries on a newly initiated session.
pub const CONFIRM_GAP: Duration = Duration::from_secs(1);
pub const CONFIRM_TRIES: u8 = 5;
const CHECK_GAP: Duration = Duration::from_millis(1);

/// Reason for a rehandshake ([`Action::Rekeying`]) or session removal ([`Action::Removed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Why<C = &'static str> {
    Age,
    NoPath,
    /// Dead-peer timer expired.
    NoAnswer,
    /// Message counter reached the rekey threshold.
    CounterRekey,
    Expired,
    /// Responder session was never confirmed by the initiator.
    NeverConfirmed,
    CounterSpent,
    /// `previous` session remained silent after the peer moved to `current`.
    Silent,
    /// Unconfirmed `next` session replaced by a newer peer handshake ([`Tunnel::displace`]).
    Replaced,
    /// `previous` session evicted by a session switch.
    Evicted,
    /// Session certificate is no longer valid ([`View::invalid`]).
    Invalid(C),
    /// Tunnel closed locally ([`Event::Close`]).
    Closed,
}

impl<C: core::fmt::Display> core::fmt::Display for Why<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Why::Invalid(why) = self {
            return why.fmt(f);
        }
        f.write_str(match self {
            Why::Age => "session age",
            Why::NoPath => "no path left",
            Why::NoAnswer => "no answer from the peer",
            Why::CounterRekey => "message counter rehandshake threshold reached",
            Why::Expired => "expired",
            Why::NeverConfirmed => "never confirmed",
            Why::CounterSpent => "message counter exhausted",
            Why::Silent => "old session silent",
            Why::Replaced => "replaced by a newer handshake",
            Why::Evicted => "evicted by a newer session",
            Why::Invalid(_) => unreachable!(),
            Why::Closed => "closed locally",
        })
    }
}

/// Minimum wait before retrying a handshake round.
/// Because each retry cancels the prior round, the first wait must exceed
/// typical high-latency RTTs (intercontinental or relayed).
pub const MIN_ROUND: Duration = Duration::from_millis(250);

/// Handshake retry schedule ([`Types::Timing`]); `wait` must return a non-zero duration.
pub trait Tries: Copy + Eq + core::hash::Hash + core::fmt::Debug {
    fn retries(&self) -> u8;
    fn wait(&self, n: u8) -> Duration;
}

impl Tries for Timing {
    fn retries(&self) -> u8 {
        Timing::retries(self)
    }
    fn wait(&self, n: u8) -> Duration {
        Timing::wait(self, n)
    }
}

/// Linear-backoff handshake retry schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timing {
    /// Attempt `n` waits `max(n * try_interval, MIN_ROUND)`.
    try_interval: Duration,
    retries: u8,
}

impl Timing {
    pub const fn new(try_interval: Duration, retries: u8) -> Timing {
        Timing {
            try_interval,
            retries,
        }
    }

    pub const fn retries(&self) -> u8 {
        self.retries
    }

    pub const fn wait(&self, n: u8) -> Duration {
        let most = if self.retries > 1 { self.retries } else { 1 };
        let w = self
            .try_interval
            .saturating_mul(if n < most { n } else { most } as u32);
        if w.as_nanos() > MIN_ROUND.as_nanos() {
            w
        } else {
            MIN_ROUND
        }
    }

    /// Total duration from the first attempt until giving up.
    pub const fn timeout(&self) -> Duration {
        let mut total = Duration::ZERO;
        let mut n = 0;
        while n < self.retries {
            n += 1;
            total = total.saturating_add(self.wait(n));
        }
        total
    }
}

/// Known-bad rule mutations used only by model-checker tests (`View::mutant`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Mutant {
    /// Send only one confirmation test request instead of repeating.
    NoConfirmRepeat,
    /// Never give up on a handshake attempt.
    NeverGiveUp,
    /// Drop unconfirmed responder sessions after `UNCONFIRMED_TIMEOUT` even
    /// without traffic on another session.
    OrphanEarly,
    /// Answer crossing message 1s even when our own round has a higher order.
    BothYield,
    /// Start a new round without waiting for young unproven sessions ([`Tunnel::waits`]).
    NoRoundWait,
    /// Always drop a displaced responder session instead of moving old ones to `previous`.
    DropDisplaced,
}

/// Timer names queried on [`Clock`] by [`Tunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timer<I> {
    Attempt,
    Confirm,
    Check,
    Looked,
    Expired(I),
    /// Session age reached [`UNCONFIRMED_TIMEOUT`].
    Young(I),
    /// Second session received traffic at least [`UNCONFIRMED_TIMEOUT`] after
    /// the first session was created.
    HeardLate(I, I),
    /// Session had no received traffic for [`ALTERNATE_SILENCE`].
    Silent(I),
    /// Jittered passive keepalive deadline.
    Keepalive(Duration),
    /// Dead-peer timeout elapsed.
    Dead,
    /// Traffic passed in either direction since `looked_at`.
    Traffic,
}

impl<I: Copy> Name for Timer<I> {
    fn window(self) -> Duration {
        match self {
            Timer::Young(_) | Timer::HeardLate(..) => UNCONFIRMED_TIMEOUT,
            Timer::Silent(_) => ALTERNATE_SILENCE,
            Timer::Keepalive(w) => w,
            Timer::Dead => DEAD_PEER_TIMEOUT,
            Timer::Attempt
            | Timer::Confirm
            | Timer::Check
            | Timer::Looked
            | Timer::Expired(_)
            | Timer::Traffic => Duration::ZERO,
        }
    }
}

/// External session and peer-timer facts queried by [`Tunnel`].
pub trait View<T: Types> {
    fn index(&self, s: &T::Session) -> T::Index;
    /// True if we initiated session `s` (peer already holds it via message 2).
    fn initiator(&self, s: &T::Session) -> bool;
    fn created(&self, s: &T::Session) -> T::Stamp;
    fn last_rx(&self, s: &T::Session) -> Option<T::Stamp>;
    fn expires(&self, s: &T::Session) -> Option<T::Stamp>;
    /// True if the session's send counter is exhausted.
    fn spent(&self, s: &T::Session) -> bool;
    /// Returns a rejection reason if the session's certificate is no longer valid.
    fn invalid(&self, s: &T::Session) -> Option<T::Cert>;
    /// True if the message counter passed the soft rehandshake threshold.
    fn counter_rekey(&self, s: &T::Session) -> bool;
    fn dead_since(&self) -> Option<T::Stamp>;
    fn keepalive_since(&self) -> Option<T::Stamp>;
    fn last_tx(&self) -> Option<T::Stamp>;
    fn last_peer_rx(&self) -> Option<T::Stamp>;
    fn mutant(&self, _m: Mutant) -> bool {
        false
    }
}

/// Per-step action list (bounded to 8 entries under Kani proofs; see [`List`]).
pub type Actions<T> = List<Action<T>, 8>;

/// Randomness source for timer jitter.
pub trait Env {
    /// Scales `d` by a random factor in `1 +/- frac`.
    fn jitter(&mut self, d: Duration, frac: f64) -> Duration;
}

/// Newly constructed handshake round returned via [`Event::Built`].
/// `order` is `None` for certificate requests.
#[derive(Debug)]
pub struct Built<T: Types> {
    pub index: T::Index,
    pub order: Option<T::Order>,
    pub payload: T::Round,
}

/// Result of receiving a valid message 2 for an open round.
#[derive(Debug)]
pub enum Answer<T: Types> {
    /// Session belongs to this peer; install it here.
    Peer(T::Session),
    /// Peer's certificate resolved to a different overlay address; the caller
    /// installs the session on that tunnel instead.
    Elsewhere,
}

#[derive(Debug)]
pub enum Event<T: Types> {
    /// Outbound traffic needs a session; start an attempt if none can send.
    Want,
    /// We answered the peer's message 1 ([`Tunnel::answers`]).
    Answered(T::Session),
    /// Install a session created by a round under another address ([`Answer::Elsewhere`]).
    Install(T::Session),
    Completed {
        round: T::Index,
        answer: Answer<T>,
    },
    FirstRx(T::Index),
    /// Request a rekey of `index` (ignored if `index` is not the active primary).
    Rekey {
        index: T::Index,
        why: Why<T::Cert>,
    },
    NoPath,
    /// Peer static key learned or changed during the open round; retry immediately.
    Retry,
    /// Response to [`Action::Build`]; `None` if building a round failed.
    Built {
        tries: u8,
        round: Option<Built<T>>,
    },
    /// Tear down all local sessions silently (no close message on the wire,
    /// matching WireGuard; IK handshakes re-establish immediately).
    Close {
        why: Why<T::Cert>,
    },
    Tick,
}

/// Target scope for a handshake attempt's message 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Scope {
    /// Send only to the active direct remote (initial rekey attempts).
    Remote,
    /// Send to all known peer addresses and relays.
    All,
}

/// Outcome of a finished handshake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum End<E> {
    Completed,
    /// Ended because a different proven primary session took over.
    Superseded,
    /// Completed under a different peer address.
    Elsewhere,
    GaveUp {
        tries: u8,
        after: E,
        rekey: bool,
    },
}

#[derive(Debug)]
pub enum Action<T: Types> {
    /// Construct a new handshake round for attempt `tries` and return it via [`Event::Built`].
    Build {
        tries: u8,
    },
    Send {
        round: T::Index,
        tries: u8,
        scope: Scope,
    },
    /// Register `round` index to accept message 2 replies.
    Opened(T::Index),
    /// Unregister `round` index.
    Shut(T::Index),
    Rekeying {
        why: Why<T::Cert>,
    },
    /// Attempt finished; returns its queued `payload` and target session `on`
    /// (`None` means drop queued packets).
    Done {
        payload: T::Payload,
        on: Option<T::Session>,
        end: End<T::Elapsed>,
    },
    Installed(T::Session),
    Removed {
        s: T::Session,
        why: Why<T::Cert>,
    },
    /// Active sending session changed (`None` if no sendable session remains).
    Primary(Option<T::Session>),
    Test(T::Session),
    Keepalive(T::Session),
    /// Newest live peer-proven session changed. Only packets on `Top`, a newer
    /// session, or `Primary` may roam the remote address.
    Top(Option<T::Session>),
    /// Mark peer dead until a response arrives (`disarm` clears the dead-peer timer).
    Dead {
        disarm: bool,
    },
    /// Last session removed; caller should disarm dead-peer detection.
    Down {
        why: Why<T::Cert>,
    },
}

#[derive(Debug)]
pub struct Round<T: Types> {
    pub index: T::Index,
    pub order: Option<T::Order>,
    pub payload: T::Round,
}

#[derive(Debug)]
pub struct Attempt<T: Types> {
    /// True for a rekey of an established tunnel (first tries use `Scope::Remote`).
    pub rekey: bool,
    /// Primary session index when the attempt started; switching to a
    /// different proven primary supersedes the attempt.
    pub from: Option<T::Index>,
    pub started: T::Stamp,
    pub tries: u8,
    pub next_at: T::Stamp,
    /// Active round; starting a new round cancels the previous one.
    pub round: Option<Round<T>>,
    pub payload: T::Payload,
}

/// Repeated `TestRequest` confirmation state for a newly initiated session.
#[derive(Debug)]
pub struct Confirm<T: Types> {
    pub index: T::Index,
    pub left: u8,
    pub next_at: T::Stamp,
}

#[derive(Debug)]
pub struct Tunnel<T: Types> {
    timing: T::Timing,
    current: Option<T::Session>,
    previous: Option<T::Session>,
    /// Unconfirmed responder session; mutually exclusive with `attempt.round`.
    next: Option<T::Session>,
    attempt: Option<Attempt<T>>,
    confirm: Option<Confirm<T>>,
    check_at: Option<T::Stamp>,
    /// Timestamp of the last periodic check, used to detect traffic for `counter_rekey`.
    looked_at: Option<T::Stamp>,
    published: Option<T::Index>,
    published_top: Option<T::Index>,
}

mod plain {
    use super::*;
    use crate::types::{Plain, plain};

    plain! {
        struct Built { index, order, payload }
        struct Round { index, order, payload }
        struct Attempt { rekey, from, started, tries, next_at, round, payload }
        struct Confirm { index, left, next_at }
        struct Tunnel {
            timing, current, previous, next, attempt, confirm, check_at, looked_at, published,
            published_top
        }
    }
    plain! {
        enum Answer { Peer(s), Elsewhere }
        enum Event {
            Want, Answered(s), Install(s), Completed { round, answer }, FirstRx(i),
            Rekey { index, why }, NoPath, Retry, Built { tries, round }, Close { why }, Tick
        }
        enum Action {
            Build { tries }, Send { round, tries, scope }, Opened(i), Shut(i), Rekeying { why },
            Done { payload, on, end }, Installed(s), Removed { s, why }, Primary(s), Test(s),
            Keepalive(s), Top(s), Dead { disarm }, Down { why }
        }
    }

    pub trait Small: Plain<Session: Copy, Round: Copy, Payload: Copy> {}
    impl<T: Plain<Session: Copy, Round: Copy, Payload: Copy>> Small for T {}

    impl<T: Small> Copy for Built<T> {}
    impl<T: Small> Copy for Answer<T> {}
    impl<T: Small> Copy for Event<T> {}
    impl<T: Small> Copy for Action<T> {}
    impl<T: Small> Copy for Round<T> {}
    impl<T: Small> Copy for Attempt<T> {}
    impl<T: Small> Copy for Confirm<T> {}
    impl<T: Small> Copy for Tunnel<T> {}
}

/// Mutable view into [`Tunnel`] fields for proofs and model checkers ([`Tunnel::parts_mut`]).
#[cfg(feature = "parts")]
pub struct Parts<'a, T: Types> {
    pub timing: &'a mut T::Timing,
    pub current: &'a mut Option<T::Session>,
    pub previous: &'a mut Option<T::Session>,
    pub next: &'a mut Option<T::Session>,
    pub attempt: &'a mut Option<Attempt<T>>,
    pub confirm: &'a mut Option<Confirm<T>>,
    pub check_at: &'a mut Option<T::Stamp>,
    pub looked_at: &'a mut Option<T::Stamp>,
    pub published: &'a mut Option<T::Index>,
    pub published_top: &'a mut Option<T::Index>,
}

/// Individual sub-steps of [`Tunnel::run`], exposed for compositional Kani proofs.
#[cfg(feature = "parts")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    TryOnce,
    Confirm,
    CheckSlot(Slot),
    CheckPrimary,
    Supersede,
    Publish,
}

/// Session slot identifier (ordered matching [`Tunnel::sessions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Slot {
    Current,
    Previous,
    Next,
}

/// Clock bound required by [`Tunnel`].
pub trait TunnelClock<T: Types>: Clock<T, Timer<T::Index>> {}
impl<T: Types, C: Clock<T, Timer<T::Index>>> TunnelClock<T> for C {}

impl<T: Types> Tunnel<T> {
    pub fn new(timing: T::Timing) -> Tunnel<T> {
        Tunnel {
            timing,
            current: None,
            previous: None,
            next: None,
            attempt: None,
            confirm: None,
            check_at: None,
            looked_at: None,
            published: None,
            published_top: None,
        }
    }

    // ---- state accessors ----------------------------------------------

    pub fn timing(&self) -> &T::Timing {
        &self.timing
    }

    pub fn current(&self) -> Option<T::Session> {
        self.current.clone()
    }

    pub fn previous(&self) -> Option<T::Session> {
        self.previous.clone()
    }

    pub fn next(&self) -> Option<T::Session> {
        self.next.clone()
    }

    pub fn slot(&self, slot: Slot) -> Option<&T::Session> {
        match slot {
            Slot::Current => self.current.as_ref(),
            Slot::Previous => self.previous.as_ref(),
            Slot::Next => self.next.as_ref(),
        }
    }

    pub fn attempt(&self) -> Option<&Attempt<T>> {
        self.attempt.as_ref()
    }

    pub fn confirm(&self) -> Option<&Confirm<T>> {
        self.confirm.as_ref()
    }

    pub fn check_at(&self) -> Option<T::Stamp> {
        self.check_at
    }

    pub fn looked_at(&self) -> Option<T::Stamp> {
        self.looked_at
    }

    pub fn published(&self) -> Option<T::Index> {
        self.published
    }

    pub fn published_top(&self) -> Option<T::Index> {
        self.published_top
    }

    /// Returns true when no sessions and no handshake attempt remain (safe to garbage-collect).
    pub fn is_empty(&self) -> bool {
        !self.holds() && self.attempt.is_none()
    }

    fn holds(&self) -> bool {
        self.current.is_some() || self.previous.is_some() || self.next.is_some()
    }

    // Plain indexed loop avoids iterator-adapter overhead in Kani/CBMC.
    fn find_held(&self, f: impl Fn(&T::Session) -> bool) -> Option<&T::Session> {
        let slots = [&self.current, &self.previous, &self.next];
        let mut k = 0;
        while k < 3 {
            if let Some(s) = slots[k]
                && f(s)
            {
                return Some(s);
            }
            k += 1;
        }
        None
    }

    /// Iterates over held sessions in slot order (`current`, `previous`, `next`).
    pub fn sessions(&self) -> impl Iterator<Item = &T::Session> + Clone {
        self.current
            .iter()
            .chain(self.previous.iter())
            .chain(self.next.iter())
    }

    /// Returns the unconfirmed responder session in `next`, if any.
    pub fn answered(&self) -> Option<&T::Session> {
        self.next.as_ref()
    }

    pub fn attempting(&self) -> bool {
        self.attempt.is_some()
    }

    pub fn confirming(&self) -> bool {
        self.confirm.is_some()
    }

    pub fn attempt_payload(&mut self) -> Option<&mut T::Payload> {
        self.attempt.as_mut().map(|a| &mut a.payload)
    }

    pub fn attempt_progress(&self) -> Option<(u8, T::Stamp, bool)> {
        self.attempt.as_ref().map(|a| (a.tries, a.started, a.rekey))
    }

    pub fn open_round(&self) -> Option<T::Index> {
        Some(self.attempt.as_ref()?.round.as_ref()?.index)
    }

    pub fn round(&self, index: T::Index) -> Option<&T::Round> {
        let r = self.attempt.as_ref()?.round.as_ref()?;
        (r.index == index).then_some(&r.payload)
    }

    pub fn session(&self, index: T::Index, v: &impl View<T>) -> Option<&T::Session> {
        self.find_held(|s| v.index(s) == index)
    }

    #[cfg(feature = "parts")]
    pub fn parts_mut(&mut self) -> Parts<'_, T> {
        Parts {
            timing: &mut self.timing,
            current: &mut self.current,
            previous: &mut self.previous,
            next: &mut self.next,
            attempt: &mut self.attempt,
            confirm: &mut self.confirm,
            check_at: &mut self.check_at,
            looked_at: &mut self.looked_at,
            published: &mut self.published,
            published_top: &mut self.published_top,
        }
    }

    #[cfg(feature = "parts")]
    pub fn event_only(
        &mut self,
        c: &mut impl TunnelClock<T>,
        ev: Event<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        self.event(c, ev, v, out);
    }

    #[cfg(feature = "parts")]
    pub fn part(
        &mut self,
        c: &mut impl TunnelClock<T>,
        part: Part,
        v: &impl View<T>,
        env: &mut impl Env,
        mut next: T::Stamp,
        out: &mut impl Out<Action<T>>,
    ) {
        match part {
            Part::TryOnce => self.try_once(c, v, out),
            Part::Confirm => self.confirm_step(c, v, out),
            Part::CheckSlot(slot) => {
                self.check_slot(c, slot, v, &mut next, out);
            }
            Part::CheckPrimary => self.check_primary(c, v, env, next, out),
            Part::Supersede => self.supersede_attempt(c, v, out),
            Part::Publish => self.publish(c, v, out),
        }
    }

    // ---- timer queries ------------------------------------------------
    //
    // Each `Timer` variant is queried in exactly one helper below against its
    // corresponding stored timestamp (see `types::Clock`).

    fn attempt_due(a: &Attempt<T>, c: &impl TunnelClock<T>) -> bool {
        c.passed(Timer::Attempt, a.next_at)
    }

    fn confirm_due(k: &Confirm<T>, c: &impl TunnelClock<T>) -> bool {
        c.passed(Timer::Confirm, k.next_at)
    }

    fn check_due(&self, c: &impl TunnelClock<T>) -> bool {
        self.check_at.is_some_and(|t| c.passed(Timer::Check, t))
    }

    fn live(s: &T::Session, c: &impl TunnelClock<T>, v: &impl View<T>) -> bool {
        v.expires(s)
            .is_none_or(|t| !c.passed(Timer::Expired(v.index(s)), t))
    }

    fn young(s: &T::Session, c: &impl TunnelClock<T>, v: &impl View<T>) -> bool {
        !c.passed(Timer::Young(v.index(s)), v.created(s))
    }

    fn heard_late(
        s: &T::Session,
        o: &T::Session,
        c: &impl TunnelClock<T>,
        v: &impl View<T>,
    ) -> bool {
        v.last_rx(o)
            .is_some_and(|r| c.reached(Timer::HeardLate(v.index(s), v.index(o)), r, v.created(s)))
    }

    fn quiet_since(s: &T::Session, v: &impl View<T>) -> T::Stamp {
        v.last_rx(s).unwrap_or(v.created(s))
    }

    fn silent(s: &T::Session, c: &impl TunnelClock<T>, v: &impl View<T>) -> bool {
        c.passed(Timer::Silent(v.index(s)), Self::quiet_since(s, v))
    }

    fn traffic(&self, c: &impl TunnelClock<T>, v: &impl View<T>) -> bool {
        c.newer(
            Timer::Traffic,
            [v.last_tx(), v.last_peer_rx()],
            self.looked_at,
        )
    }

    // ---- rules --------------------------------------------------------

    fn proven(&self, s: &T::Session, v: &impl View<T>) -> bool {
        v.last_rx(s).is_some()
    }

    /// True for a responder session that has not yet received any packet from the initiator.
    fn unconfirmed(&self, s: &T::Session, v: &impl View<T>) -> bool {
        !v.initiator(s) && !self.proven(s, v)
    }

    /// Returns the active sending session (`current` if live).
    pub fn primary(&self, c: &impl TunnelClock<T>, v: &impl View<T>) -> Option<&T::Session> {
        self.current.as_ref().filter(|s| Self::live(s, c, v))
    }

    /// Returns the newest live peer-proven session (`current` if proven, else
    /// `previous` if proven). A newly initiated rekey does not become `top`
    /// until the peer sends on it, so packets on `previous` can still roam.
    pub fn top(&self, c: &impl TunnelClock<T>, v: &impl View<T>) -> Option<&T::Session> {
        let ok = |s: &&T::Session| Self::live(s, c, v) && self.proven(s, v);
        self.current
            .as_ref()
            .filter(ok)
            .or(self.previous.as_ref().filter(ok))
    }

    /// Returns whether to answer a peer's message 1 with order `theirs`.
    ///
    /// Crossing handshakes are resolved by [`Order`]: the higher order wins on
    /// both peers. The winner ignores the lower-ordered message 1, while the
    /// loser answers it and cancels its own open round ([`Event::Answered`]).
    /// Because a peer never opens a new round while an answered session is
    /// pending, both sides cannot mutually yield. Certificate requests have no
    /// `Order` and always yield.
    pub fn answers(&self, theirs: T::Order, v: &impl View<T>) -> bool {
        let ours = self
            .attempt
            .as_ref()
            .and_then(|a| a.round.as_ref())
            .and_then(|r| r.order);
        v.mutant(Mutant::BothYield) || ours.is_none_or(|o| o < theirs)
    }

    pub fn next_wake(&self) -> Option<T::Stamp> {
        [
            self.attempt.as_ref().map(|a| a.next_at),
            self.confirm.as_ref().map(|c| c.next_at),
            self.check_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn handle(
        &mut self,
        c: &mut impl TunnelClock<T>,
        ev: Event<T>,
        v: &impl View<T>,
        env: &mut impl Env,
        out: &mut impl Out<Action<T>>,
    ) {
        self.event(c, ev, v, out);
        self.run(c, v, env, out);
    }

    fn event(
        &mut self,
        c: &mut impl TunnelClock<T>,
        ev: Event<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        match ev {
            Event::Want => self.want(c, v, out),
            Event::Answered(s) => self.answered_new(c, s, v, out),
            Event::Install(s) => self.switch(c, s, true, v, out),
            Event::Completed { round, answer } => self.completed(c, round, answer, v, out),
            Event::FirstRx(index) => self.first_rx(c, index, v, out),
            Event::Rekey { index, why } => {
                // Only rekey the active sending session; older sessions are retiring.
                if self.primary(c, v).is_some_and(|p| v.index(p) == index) {
                    self.rekey(c, why, Some(index), out);
                }
            }
            Event::NoPath => {
                if let Some(from) = self.primary(c, v).map(|p| v.index(p)) {
                    out.push(Action::Dead { disarm: false });
                    self.rekey(c, Why::NoPath, Some(from), out);
                }
            }
            // Retry immediately; if already on the final try, step back by one
            // so a key learned on the last try still gets one message 1 sent.
            Event::Retry => {
                let last = self.timing.retries().saturating_sub(1);
                if let Some(a) = &mut self.attempt {
                    a.tries = a.tries.min(last);
                    a.next_at = c.now(Timer::Attempt);
                }
            }
            Event::Built { tries, round } => self.built(c, tries, round, v, out),
            Event::Close { why } => self.remove_all(why, v, out),
            Event::Tick => {}
        }
    }

    fn want(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let expired = [&self.current, &self.previous, &self.next].map(|s| {
            s.as_ref()
                .filter(|s| !Self::live(s, c, v))
                .map(|s| v.index(s))
        });
        // Avoid `flatten` for cleaner Kani/CBMC unrolling.
        #[allow(clippy::manual_flatten)]
        for i in expired {
            if let Some(i) = i {
                self.remove(i, Why::Expired, v, out);
            }
        }
        if self.attempt.is_some() || self.primary(c, v).is_some() {
            return;
        }
        self.start(c, false, None);
    }

    fn start(&mut self, c: &mut impl TunnelClock<T>, rekey: bool, from: Option<T::Index>) {
        let now = c.now(Timer::Attempt);
        self.attempt = Some(Attempt {
            rekey,
            from,
            started: now,
            tries: 0,
            next_at: now,
            round: None,
            payload: T::Payload::default(),
        });
    }

    fn rekey(
        &mut self,
        c: &mut impl TunnelClock<T>,
        why: Why<T::Cert>,
        from: Option<T::Index>,
        out: &mut impl Out<Action<T>>,
    ) {
        if self.attempt.is_some() {
            return;
        }
        out.push(Action::Rekeying { why });
        self.start(c, true, from);
    }

    fn installed(
        &mut self,
        c: &mut impl TunnelClock<T>,
        s: T::Session,
        out: &mut impl Out<Action<T>>,
    ) {
        out.push(Action::Installed(s));
        self.check_at = Some(c.sooner(Timer::Check, self.check_at, FIRST_CHECK));
    }

    /// Promotes `s` to `current`, moving the old `current` to `previous` and
    /// evicting any prior `previous`. Stops any pending confirmation test for
    /// another session so silence on a superseded session does not trip
    /// dead-peer detection.
    fn switch(
        &mut self,
        c: &mut impl TunnelClock<T>,
        s: T::Session,
        new: bool,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let index = v.index(&s);
        if new {
            if self.session(index, v).is_some() {
                return;
            }
            if v.initiator(&s) {
                self.confirm = Some(Confirm {
                    index,
                    left: CONFIRM_TRIES,
                    next_at: c.now(Timer::Confirm),
                });
            }
            self.installed(c, s.clone(), out);
        }
        if self.confirm.as_ref().is_some_and(|k| k.index != index) {
            self.confirm = None;
        }
        if let Some(old) = self.current.replace(s)
            && let Some(p) = self.previous.replace(old)
        {
            self.removed(p, Why::Evicted, v, out);
        }
    }

    /// Installs an answered responder session in `next` and cancels any losing
    /// open round ([`Tunnel::answers`]).
    fn answered_new(
        &mut self,
        c: &mut impl TunnelClock<T>,
        s: T::Session,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if self.session(v.index(&s), v).is_some() {
            return;
        }
        if let Some(r) = self.attempt.as_mut().and_then(|a| a.round.take()) {
            out.push(Action::Shut(r.index));
        }
        if let Some(old) = self.next.take() {
            self.displace(c, old, v, out);
        }
        self.next = Some(s.clone());
        self.installed(c, s, out);
    }

    /// Displaces an unconfirmed responder session from `next` when a newer
    /// handshake arrives.
    ///
    /// Because an initiator will not start a fresh handshake until its
    /// unproven session is [`UNCONFIRMED_TIMEOUT`] old ([`Tunnel::waits`]), a
    /// young displaced session must be a retry from the same attempt and is
    /// dropped (`Why::Replaced`). An older displaced session may still be in
    /// use by the peer, so it moves to `previous` as receive-only.
    fn displace(
        &mut self,
        c: &impl TunnelClock<T>,
        old: T::Session,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if Self::young(&old, c, v) || v.mutant(Mutant::DropDisplaced) {
            self.removed(old, Why::Replaced, v, out);
        } else if let Some(p) = self.previous.replace(old) {
            self.removed(p, Why::Evicted, v, out);
        }
    }

    /// Returns true if a new outbound round must wait because an unproven
    /// session is still younger than [`UNCONFIRMED_TIMEOUT`].
    ///
    /// Waiting avoids crossing an answered handshake that may still complete,
    /// and ensures the peer's [`Tunnel::displace`] can distinguish retries
    /// from new attempts.
    fn waits(&self, c: &impl TunnelClock<T>, v: &impl View<T>) -> bool {
        !v.mutant(Mutant::NoRoundWait)
            && self
                .find_held(|s| !self.proven(s, v) && Self::young(s, c, v))
                .is_some()
    }

    fn waits_until(&self, c: &impl TunnelClock<T>, v: &impl View<T>) -> Option<T::Stamp> {
        let mut until = None;
        let slots = [&self.current, &self.previous, &self.next];
        let mut k = 0;
        while k < 3 {
            if let Some(s) = slots[k]
                && !self.proven(s, v)
            {
                until = until.max(Some(c.add(v.created(s), UNCONFIRMED_TIMEOUT)));
            }
            k += 1;
        }
        until
    }

    fn completed(
        &mut self,
        c: &mut impl TunnelClock<T>,
        round: T::Index,
        answer: Answer<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(a) = &self.attempt else { return };
        if a.round.as_ref().is_none_or(|r| r.index != round) {
            return;
        }
        match answer {
            Answer::Peer(s) => {
                self.switch(c, s.clone(), true, v, out);
                self.end(Some(s), End::Completed, out);
            }
            Answer::Elsewhere => self.end(None, End::Elsewhere, out),
        }
    }

    fn end(&mut self, on: Option<T::Session>, end: End<T::Elapsed>, out: &mut impl Out<Action<T>>) {
        let Some(a) = self.attempt.take() else { return };
        if let Some(r) = &a.round {
            out.push(Action::Shut(r.index));
        }
        out.push(Action::Done {
            payload: a.payload,
            on,
            end,
        });
    }

    /// Handles the first authenticated packet on `index`.
    ///
    /// Promotes a confirmed responder session from `next` to `current`. A
    /// displaced responder session in `previous` is promoted only when no
    /// `current` session exists, avoiding switching backward to an older
    /// session while the peer moves forward.
    fn first_rx(
        &mut self,
        c: &mut impl TunnelClock<T>,
        index: T::Index,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if self.confirm.as_ref().is_some_and(|k| k.index == index) {
            self.confirm = None;
        }
        let is = |s: &Option<T::Session>| s.as_ref().is_some_and(|s| v.index(s) == index);
        if is(&self.next) {
            let s = self.next.take().expect("next");
            self.switch(c, s, false, v, out);
        } else if is(&self.previous)
            && self.current.is_none()
            && self.previous.as_ref().is_some_and(|p| !v.initiator(p))
        {
            self.current = self.previous.take();
        }
    }

    fn scope(a: &Attempt<T>) -> Scope {
        if a.rekey && a.tries <= REKEY_DIRECT_TRIES {
            Scope::Remote
        } else {
            Scope::All
        }
    }

    fn remove(
        &mut self,
        index: T::Index,
        why: Why<T::Cert>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let is = |slot: &Option<T::Session>| slot.as_ref().is_some_and(|s| v.index(s) == index);
        let taken = if is(&self.current) {
            self.current.take()
        } else if is(&self.previous) {
            self.previous.take()
        } else if is(&self.next) {
            self.next.take()
        } else {
            None
        };
        if let Some(s) = taken {
            self.removed(s, why, v, out);
        }
    }

    /// Finalizes removal of session `s` after it has been taken from its slot.
    fn removed(
        &mut self,
        s: T::Session,
        why: Why<T::Cert>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let index = v.index(&s);
        if self.confirm.as_ref().is_some_and(|k| k.index == index) {
            self.confirm = None;
        }
        out.push(Action::Removed { s, why });
        if !self.holds() {
            self.check_at = None;
            self.looked_at = None;
            out.push(Action::Down { why });
        }
    }

    fn remove_all(&mut self, why: Why<T::Cert>, v: &impl View<T>, out: &mut impl Out<Action<T>>) {
        for _ in 0..3 {
            let Some(i) = self.find_held(|_| true).map(|s| v.index(s)) else {
                return;
            };
            self.remove(i, why, v, out);
        }
    }

    fn run(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        env: &mut impl Env,
        out: &mut impl Out<Action<T>>,
    ) {
        if self
            .attempt
            .as_ref()
            .is_some_and(|a| Self::attempt_due(a, c))
        {
            self.try_once(c, v, out);
        }
        self.confirm_step(c, v, out);
        if self.check_due(c) {
            self.check(c, v, env, out);
        }
        self.supersede_attempt(c, v, out);
        self.publish(c, v, out);
    }

    fn confirm_step(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        // Stop repeating once the session is gone or proven (even if FirstRx was missed).
        if let Some(k) = &self.confirm
            && self.session(k.index, v).is_none_or(|s| self.proven(s, v))
        {
            self.confirm = None;
        }
        if let Some(k) = &mut self.confirm
            && Self::confirm_due(k, c)
        {
            let index = k.index;
            k.left -= 1;
            k.next_at = c.after(Timer::Confirm, CONFIRM_GAP);
            if k.left == 0 || v.mutant(Mutant::NoConfirmRepeat) {
                self.confirm = None;
            }
            if let Some(s) = self.session(index, v) {
                out.push(Action::Test(s.clone()));
            }
        }
    }

    fn publish(
        &mut self,
        c: &impl TunnelClock<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let p = self.primary(c, v).cloned();
        let pi = p.as_ref().map(|p| v.index(p));
        if pi != self.published {
            self.published = pi;
            out.push(Action::Primary(p));
        }
        let t = self.top(c, v).cloned();
        let ti = t.as_ref().map(|t| v.index(t));
        if ti != self.published_top {
            self.published_top = ti;
            out.push(Action::Top(t));
        }
    }

    fn try_once(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let waits = self.waits(c, v);
        let until = if waits { self.waits_until(c, v) } else { None };
        let never = v.mutant(Mutant::NeverGiveUp);
        let Some(a) = &mut self.attempt else { return };
        if waits {
            a.next_at = match until {
                Some(t) => c.until(Timer::Attempt, t),
                None => c.now(Timer::Attempt),
            };
            return;
        }
        if a.tries >= self.timing.retries() && !never {
            let (tries, after, rekey) = (a.tries, c.since(a.started), a.rekey);
            self.end(
                None,
                End::GaveUp {
                    tries,
                    after,
                    rekey,
                },
                out,
            );
            return;
        }
        a.tries += 1;
        a.next_at = c.after(Timer::Attempt, self.timing.wait(a.tries));
        out.push(Action::Build { tries: a.tries });
    }

    /// Installs a newly built round for attempt `tries`, closing any previous
    /// open round (or immediately shutting this one if the attempt moved on).
    fn built(
        &mut self,
        c: &mut impl TunnelClock<T>,
        tries: u8,
        round: Option<Built<T>>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(r) = round else { return };
        let Some(a) = self.attempt.as_mut().filter(|a| a.tries == tries) else {
            out.push(Action::Shut(r.index));
            return;
        };
        // Only one round stays open at a time; a new ephemeral key cancels the previous round.
        let index = r.index;
        let last = a.round.replace(Round {
            index,
            order: r.order,
            payload: r.payload,
        });
        if let Some(l) = last {
            out.push(Action::Shut(l.index));
        }
        out.push(Action::Opened(index));
        out.push(Action::Send {
            round: index,
            tries,
            scope: Self::scope(a),
        });
        // Opening our own round displaces any timed-out responder session in `next`.
        if let Some(old) = self.next.take() {
            self.displace(c, old, v, out);
        }
    }

    /// Ends the attempt if a proven primary session other than `attempt.from` is active.
    fn supersede_attempt(
        &mut self,
        c: &impl TunnelClock<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(a) = &self.attempt else { return };
        let from = a.from;
        let Some(p) = self.primary(c, v).filter(|p| self.proven(p, v)).cloned() else {
            return;
        };
        if from != Some(v.index(&p)) {
            self.end(Some(p), End::Superseded, out);
        }
    }

    fn check(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        env: &mut impl Env,
        out: &mut impl Out<Action<T>>,
    ) {
        let mut next = c.after(Timer::Check, env.jitter(CHECK_INTERVAL, CHECK_JITTER));
        for slot in [Slot::Current, Slot::Previous, Slot::Next] {
            if !self.check_slot(c, slot, v, &mut next, out) {
                return;
            }
        }
        self.check_primary(c, v, env, next, out);
    }

    /// Inspects one session slot during periodic cleanup and updates `next`.
    /// Returns `false` if all sessions were removed (invalid primary cert).
    fn check_slot(
        &mut self,
        c: &impl TunnelClock<T>,
        slot: Slot,
        v: &impl View<T>,
        next: &mut T::Stamp,
        out: &mut impl Out<Action<T>>,
    ) -> bool {
        let Some(s) = self.slot(slot).cloned() else {
            return true;
        };
        let index = v.index(&s);
        if !Self::live(&s, c, v) {
            self.remove(index, Why::Expired, v, out);
            return true;
        }
        if self.unconfirmed(&s, v) {
            // Drop as orphan only after `UNCONFIRMED_TIMEOUT` if the peer has
            // since communicated on another session (proving it moved past this one).
            let elsewhere = self
                .find_held(|o| v.index(o) != index && Self::heard_late(&s, o, c, v))
                .is_some();
            if !Self::young(&s, c, v) && (elsewhere || v.mutant(Mutant::OrphanEarly)) {
                self.remove(index, Why::NeverConfirmed, v, out);
                return true;
            }
        }
        if let Some(why) = v.invalid(&s).map(Why::Invalid) {
            if slot == Slot::Current {
                self.remove_all(why, v, out);
                return false;
            }
            self.remove(index, why, v, out);
            return true;
        }
        if v.spent(&s) {
            self.remove(index, Why::CounterSpent, v, out);
            return true;
        }
        if slot == Slot::Previous
            && !self.unconfirmed(&s, v)
            && self.current.as_ref().is_some_and(|k| self.proven(k, v))
        {
            if Self::silent(&s, c, v) {
                self.remove(index, Why::Silent, v, out);
                return true;
            }
            *next = (*next).min(c.add(Self::quiet_since(&s, v), ALTERNATE_SILENCE));
        }
        if let Some(e) = v.expires(&s) {
            *next = (*next).min(e);
        }
        true
    }

    fn check_primary(
        &mut self,
        c: &mut impl TunnelClock<T>,
        v: &impl View<T>,
        env: &mut impl Env,
        mut next: T::Stamp,
        out: &mut impl Out<Action<T>>,
    ) {
        if !self.holds() {
            return;
        }
        if let Some(p) = self.primary(c, v).cloned() {
            if let Some(since) = v.keepalive_since() {
                let w = env.jitter(KEEPALIVE_TIMEOUT, KEEPALIVE_JITTER);
                if c.passed(Timer::Keepalive(w), since) {
                    out.push(Action::Keepalive(p.clone()));
                } else {
                    next = next.min(c.add(since, w));
                }
            }
            if let Some(since) = v.dead_since() {
                if c.passed(Timer::Dead, since) {
                    out.push(Action::Dead { disarm: true });
                    self.rekey(c, Why::NoAnswer, Some(v.index(&p)), out);
                } else {
                    next = next.min(c.add(since, DEAD_PEER_TIMEOUT));
                }
            }
            if self.traffic(c, v) && v.counter_rekey(&p) {
                let from = Some(v.index(&p));
                self.rekey(c, Why::CounterRekey, from, out);
            }
        }
        self.looked_at = Some(c.now(Timer::Looked));
        let least = c.after(Timer::Check, CHECK_GAP);
        self.check_at = Some(c.until(Timer::Check, next.max(least)));
    }

    /// Checks structural state invariants (checked in debug builds and models).
    pub fn check_invariants(
        &self,
        c: &impl TunnelClock<T>,
        v: &impl View<T>,
    ) -> Result<(), String> {
        let mut seen: Vec<T::Index> = Vec::new();
        for i in self.sessions().map(|s| v.index(s)).chain(self.open_round()) {
            if seen.contains(&i) {
                return Err(format!("index {i:?} twice"));
            }
            seen.push(i);
        }
        if let Some(a) = &self.attempt {
            if a.round.is_some() && self.next.is_some() {
                return Err("our round open and the peer's session pending".into());
            }
            if a.tries > self.timing.retries() && !v.mutant(Mutant::NeverGiveUp) {
                return Err(format!("{} tries", a.tries));
            }
        }
        if let Some(k) = &self.confirm
            && self.session(k.index, v).is_none()
        {
            return Err(format!("confirming session {:?} we do not have", k.index));
        }
        if self.check_at.is_some() != self.holds() {
            return Err("a check without sessions, or sessions without a check".into());
        }
        let p = self.primary(c, v).map(|p| v.index(p));
        if p != self.published {
            return Err(format!("published primary {:?}, not {p:?}", self.published));
        }
        Ok(())
    }
}

// Manual `kani::Arbitrary` impls because bounds depend on `T`'s associated types.
#[cfg(kani)]
mod any {
    use super::*;
    use kani::Arbitrary;

    impl<T: Types> Arbitrary for Round<T>
    where
        T::Index: Arbitrary,
        T::Order: Arbitrary,
        T::Round: Arbitrary,
    {
        fn any() -> Self {
            Round {
                index: kani::any(),
                order: kani::any(),
                payload: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Built<T>
    where
        T::Index: Arbitrary,
        T::Order: Arbitrary,
        T::Round: Arbitrary,
    {
        fn any() -> Self {
            Built {
                index: kani::any(),
                order: kani::any(),
                payload: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Attempt<T>
    where
        T::Index: Arbitrary,
        T::Order: Arbitrary,
        T::Round: Arbitrary,
        T::Stamp: Arbitrary,
        T::Payload: Arbitrary,
    {
        fn any() -> Self {
            Attempt {
                rekey: kani::any(),
                from: kani::any(),
                started: kani::any(),
                tries: kani::any(),
                next_at: kani::any(),
                round: kani::any(),
                payload: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Confirm<T>
    where
        T::Index: Arbitrary,
        T::Stamp: Arbitrary,
    {
        fn any() -> Self {
            Confirm {
                index: kani::any(),
                left: kani::any(),
                next_at: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Tunnel<T>
    where
        T::Timing: Arbitrary,
        T::Session: Arbitrary,
        T::Index: Arbitrary,
        T::Order: Arbitrary,
        T::Round: Arbitrary,
        T::Stamp: Arbitrary,
        T::Payload: Arbitrary,
    {
        fn any() -> Self {
            Tunnel {
                timing: kani::any(),
                current: kani::any(),
                previous: kani::any(),
                next: kani::any(),
                attempt: kani::any(),
                confirm: kani::any(),
                check_at: kani::any(),
                looked_at: kani::any(),
                published: kani::any(),
                published_top: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Action<T>
    where
        T::Session: Arbitrary,
        T::Index: Arbitrary,
        T::Payload: Arbitrary,
        T::Elapsed: Arbitrary,
        T::Cert: Arbitrary,
    {
        fn any() -> Self {
            match kani::any::<u8>() {
                0 => Action::Build { tries: kani::any() },
                1 => Action::Send {
                    round: kani::any(),
                    tries: kani::any(),
                    scope: kani::any(),
                },
                2 => Action::Opened(kani::any()),
                3 => Action::Shut(kani::any()),
                4 => Action::Rekeying { why: kani::any() },
                5 => Action::Done {
                    payload: kani::any(),
                    on: kani::any(),
                    end: kani::any(),
                },
                6 => Action::Installed(kani::any()),
                7 => Action::Removed {
                    s: kani::any(),
                    why: kani::any(),
                },
                8 => Action::Primary(kani::any()),
                9 => Action::Test(kani::any()),
                10 => Action::Keepalive(kani::any()),
                11 => Action::Top(kani::any()),
                12 => Action::Dead {
                    disarm: kani::any(),
                },
                _ => Action::Down { why: kani::any() },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Instant;
    use crate::types::{Now, Test};
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use std::cell::RefCell;

    #[test]
    fn a_message_1_is_answered_once() {
        assert_eq!(message1(false, false, false), Message1::Answer);
        assert_eq!(message1(true, true, false), Message1::Again);
        assert_eq!(message1(true, false, false), Message1::Replayed);
        assert_eq!(message1(false, false, true), Message1::Crossed);
    }

    #[derive(Debug, Clone, Default)]
    struct Facts {
        initiator: bool,
        created: Option<Instant>,
        rx: Option<Instant>,
        expires: Option<Instant>,
    }

    #[derive(Default)]
    struct V {
        s: RefCell<BTreeMap<u32, Facts>>,
        dead_since: Option<Instant>,
    }

    impl View<Test> for V {
        fn index(&self, s: &u32) -> u32 {
            *s
        }
        fn initiator(&self, s: &u32) -> bool {
            self.s.borrow()[s].initiator
        }
        fn created(&self, s: &u32) -> Instant {
            self.s.borrow()[s].created.unwrap()
        }
        fn last_rx(&self, s: &u32) -> Option<Instant> {
            self.s.borrow()[s].rx
        }
        fn expires(&self, s: &u32) -> Option<Instant> {
            self.s.borrow()[s].expires
        }
        fn spent(&self, _s: &u32) -> bool {
            false
        }
        fn invalid(&self, _s: &u32) -> Option<&'static str> {
            None
        }
        fn counter_rekey(&self, _s: &u32) -> bool {
            false
        }
        fn dead_since(&self) -> Option<Instant> {
            self.dead_since
        }
        fn keepalive_since(&self) -> Option<Instant> {
            None
        }
        fn last_tx(&self) -> Option<Instant> {
            None
        }
        fn last_peer_rx(&self) -> Option<Instant> {
            None
        }
    }

    struct E {
        next: u32,
    }

    impl Env for E {
        fn jitter(&mut self, d: Duration, _frac: f64) -> Duration {
            d
        }
    }

    impl E {
        fn round(&mut self) -> Built<Test> {
            self.next += 1;
            Built {
                index: self.next,
                order: Some(order(self.next as u64, 1)),
                payload: (),
            }
        }
    }

    fn order(time: u64, host: u8) -> Order {
        Order {
            time,
            initiator: [host; 32],
        }
    }

    type T = Tunnel<Test>;

    fn timing() -> Timing {
        Timing::new(Duration::from_millis(100), 10)
    }

    /// Feeds `ev` and immediately fulfills any emitted `Action::Build`.
    fn run(t: &mut T, now: Instant, ev: Event<Test>, v: &V, e: &mut E) -> Vec<Action<Test>> {
        let mut out = Vec::new();
        t.handle(&mut Now(now), ev, v, e, &mut out);
        t.check_invariants(&Now(now), v).unwrap();
        let mut all = Vec::new();
        for a in out {
            if let Action::Build { tries } = a {
                let round = Some(e.round());
                all.extend(run(t, now, Event::Built { tries, round }, v, e));
            } else {
                all.push(a);
            }
        }
        all
    }

    fn add(v: &V, i: u32, initiator: bool, now: Instant) {
        v.s.borrow_mut().insert(
            i,
            Facts {
                initiator,
                created: Some(now),
                ..Facts::default()
            },
        );
    }

    fn rx(v: &V, i: u32, now: Instant) {
        v.s.borrow_mut().get_mut(&i).unwrap().rx = Some(now);
    }

    fn sessions(t: &T) -> Vec<u32> {
        t.sessions().copied().collect()
    }

    fn sends(out: &[Action<Test>]) -> bool {
        out.iter().any(|a| matches!(a, Action::Send { .. }))
    }

    fn up(t0: Instant, v: &V, e: &mut E) -> T {
        let mut t = T::new(timing());
        add(v, 1, true, t0);
        rx(v, 1, t0);
        run(&mut t, t0, Event::Install(1), v, e);
        t
    }

    #[test]
    fn retries_then_gives_up() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        let out = run(&mut t, t0, Event::Want, &v, &mut e);
        let mut sends = out
            .iter()
            .filter(|a| matches!(a, Action::Send { .. }))
            .count();
        assert_eq!(sends, 1, "the first try at once");
        let mut now = t0;
        while let Some(w) = t.next_wake() {
            now = w;
            for a in run(&mut t, now, Event::Tick, &v, &mut e) {
                match a {
                    Action::Send { .. } => sends += 1,
                    Action::Done { end, .. } => {
                        assert!(matches!(end, End::GaveUp { tries: 10, .. }))
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(sends, 10);
        // 1st try immediately, then 250, 250, 300, ..., 1000 ms.
        assert_eq!(now - t0, Duration::from_millis(5700));
        assert!(t.is_empty());
    }

    #[test]
    fn a_key_learned_on_the_last_try_gets_its_try() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let first = t.open_round().unwrap();
        let out = run(&mut t, t0, Event::Retry, &v, &mut e);
        assert!(out.contains(&Action::Shut(first)) && sends(&out), "{out:?}");
        assert_eq!(t.attempt().unwrap().tries, 2);
        let mut now = t0;
        while t.attempt().unwrap().tries < 10 {
            now = t.next_wake().unwrap();
            run(&mut t, now, Event::Tick, &v, &mut e);
        }
        let last = t.open_round().unwrap();
        let out = run(&mut t, now, Event::Retry, &v, &mut e);
        assert!(out.contains(&Action::Shut(last)) && sends(&out), "{out:?}");
        assert_eq!(t.attempt().unwrap().tries, 10);
        assert_eq!(t.next_wake(), Some(now + timing().wait(10)));
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(
            out.iter().any(|a| matches!(
                a,
                Action::Done {
                    end: End::GaveUp { tries: 10, .. },
                    ..
                }
            )),
            "{out:?}"
        );
    }

    #[test]
    fn a_new_round_cancels_the_last() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let first = t.open_round().unwrap();
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(out.contains(&Action::Shut(first)), "{out:?}");
        let second = t.open_round().unwrap();
        assert_ne!(first, second);
        add(&v, 7, true, t0);
        let before = t.clone();
        let late = Event::Completed {
            round: first,
            answer: Answer::Peer(7),
        };
        let out = run(&mut t, w, late, &v, &mut e);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(t, before, "refused, and nothing changed");
    }

    #[test]
    fn completion_installs_and_confirms() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let round = t.open_round().unwrap();
        add(&v, 7, true, t0);
        let out = run(
            &mut t,
            t0,
            Event::Completed {
                round,
                answer: Answer::Peer(7),
            },
            &v,
            &mut e,
        );
        assert!(out.contains(&Action::Installed(7)));
        assert!(out.contains(&Action::Test(7)), "{out:?}");
        assert!(out.contains(&Action::Primary(Some(7))));
        assert!(!t.attempting());
        let out = run(&mut t, t0 + CONFIRM_GAP, Event::Tick, &v, &mut e);
        assert!(out.contains(&Action::Test(7)));
        rx(&v, 7, t0 + CONFIRM_GAP);
        run(&mut t, t0 + CONFIRM_GAP, Event::FirstRx(7), &v, &mut e);
        let out = run(&mut t, t0 + CONFIRM_GAP * 2, Event::Tick, &v, &mut e);
        assert!(!out.contains(&Action::Test(7)));
    }

    #[test]
    fn previous_goes_once_silent_or_evicted() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, true, t0);
        let out = run(&mut t, t0, Event::Install(2), &v, &mut e);
        assert!(out.contains(&Action::Primary(Some(2))));
        // Session 1 stays while session 2 has not yet received traffic.
        let late = t0 + Duration::from_secs(60);
        while t.next_wake().is_some_and(|w| w <= late) {
            let w = t.next_wake().unwrap();
            run(&mut t, w, Event::Tick, &v, &mut e);
        }
        assert_eq!(sessions(&t), [2, 1]);
        rx(&v, 2, late);
        run(&mut t, late, Event::FirstRx(2), &v, &mut e);
        let mut now = late;
        while sessions(&t).len() == 2 {
            now = t.next_wake().unwrap();
            run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(sessions(&t), [2]);
        assert!(now <= late + CHECK_INTERVAL, "1 was silent long before");

        let mut t = up(t0, &v, &mut e);
        run(&mut t, t0, Event::Install(2), &v, &mut e);
        add(&v, 3, true, t0);
        let out = run(&mut t, t0, Event::Install(3), &v, &mut e);
        assert!(
            out.contains(&Action::Removed {
                s: 1,
                why: Why::Evicted
            }),
            "{out:?}"
        );
        assert_eq!(sessions(&t), [3, 2]);
    }

    #[test]
    fn crossing_handshakes_cancel_the_lower() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        t.attempt_payload().unwrap().push(9);
        // Our open round has order (time = 101, key = 1).
        assert!(!t.answers(order(100, 2), &v));
        assert!(!t.answers(order(101, 0), &v));
        assert!(t.answers(order(101, 2), &v));
        assert!(t.answers(order(102, 0), &v));
        add(&v, 3, false, t0);
        let out = run(&mut t, t0, Event::Answered(3), &v, &mut e);
        assert!(out.contains(&Action::Shut(101)), "{out:?}");
        assert!(t.attempting() && t.open_round().is_none());
        assert_eq!(t.primary(&Now(t0), &v), None, "not usable yet");
        // Do not open a new round while the winner's handshake may still complete.
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(!sends(&out), "{out:?}");
        rx(&v, 3, w);
        let out = run(&mut t, w, Event::FirstRx(3), &v, &mut e);
        assert!(out.contains(&Action::Done {
            payload: vec![9],
            on: Some(3),
            end: End::Superseded,
        }));
        assert_eq!(t.primary(&Now(w), &v), Some(&3));
    }

    #[test]
    fn our_round_waits_for_the_peers_handshake() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, true, t0);
        run(&mut t, t0, Event::Install(2), &v, &mut e);
        add(&v, 3, false, t0);
        run(&mut t, t0, Event::Answered(3), &v, &mut e);
        assert_eq!(sessions(&t), [2, 1, 3]);
        let rekey = Event::Rekey {
            index: 2,
            why: Why::Age,
        };
        let out = run(&mut t, t0, rekey, &v, &mut e);
        assert!(out.contains(&Action::Rekeying { why: Why::Age }));
        assert!(!sends(&out), "{out:?}");
        let mut now = t0;
        let mut out = Vec::new();
        while !sends(&out) {
            now = t.next_wake().unwrap();
            out = run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(now, t0 + UNCONFIRMED_TIMEOUT);
        assert!(
            out.contains(&Action::Removed {
                s: 1,
                why: Why::Evicted
            }),
            "{out:?}"
        );
        assert_eq!(sessions(&t), [2, 3]);
        assert_eq!(t.answered(), None);
    }

    #[test]
    fn a_newer_handshake_displaces_the_pending_one() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, false, t0);
        run(&mut t, t0, Event::Answered(2), &v, &mut e);
        let t1 = t0 + Duration::from_millis(200);
        add(&v, 3, false, t1);
        let out = run(&mut t, t1, Event::Answered(3), &v, &mut e);
        assert!(out.contains(&Action::Removed {
            s: 2,
            why: Why::Replaced
        }));
        assert_eq!(sessions(&t), [1, 3]);
        let t2 = t1 + UNCONFIRMED_TIMEOUT;
        add(&v, 4, false, t2);
        run(&mut t, t2, Event::Answered(4), &v, &mut e);
        assert_eq!(sessions(&t), [1, 3, 4]);
        // Displaced session 3 in `previous` does not preempt active primary 1.
        rx(&v, 3, t2);
        run(&mut t, t2, Event::FirstRx(3), &v, &mut e);
        assert_eq!(sessions(&t), [1, 3, 4]);
        assert_eq!(t.primary(&Now(t2), &v), Some(&1));
        rx(&v, 4, t2);
        run(&mut t, t2, Event::FirstRx(4), &v, &mut e);
        assert_eq!(sessions(&t), [4, 1]);
        assert_eq!(t.primary(&Now(t2), &v), Some(&4));
    }

    #[test]
    fn a_displaced_session_becomes_the_only_one() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        add(&v, 2, false, t0);
        run(&mut t, t0, Event::Answered(2), &v, &mut e);
        let t1 = t0 + UNCONFIRMED_TIMEOUT;
        add(&v, 3, false, t1);
        run(&mut t, t1, Event::Answered(3), &v, &mut e);
        assert_eq!(sessions(&t), [2, 3]);
        rx(&v, 2, t1);
        run(&mut t, t1, Event::FirstRx(2), &v, &mut e);
        assert_eq!(t.primary(&Now(t1), &v), Some(&2));
        assert_eq!(sessions(&t), [2, 3]);
    }

    #[test]
    fn the_peers_session_ends_our_test() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let round = t.open_round().unwrap();
        add(&v, 7, true, t0);
        let done = Event::Completed {
            round,
            answer: Answer::Peer(7),
        };
        run(&mut t, t0, done, &v, &mut e);
        assert!(t.confirming());
        add(&v, 8, false, t0);
        run(&mut t, t0, Event::Answered(8), &v, &mut e);
        rx(&v, 8, t0);
        run(&mut t, t0, Event::FirstRx(8), &v, &mut e);
        assert_eq!(t.primary(&Now(t0), &v), Some(&8));
        assert!(!t.confirming());
        let out = run(&mut t, t0 + CONFIRM_GAP, Event::Tick, &v, &mut e);
        assert!(!out.contains(&Action::Test(7)), "{out:?}");
    }

    #[test]
    fn dead_peer_rehandshakes() {
        let t0 = Instant::now();
        let v = V {
            dead_since: Some(t0),
            ..V::default()
        };
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        let mut now = t0;
        let mut out = Vec::new();
        while !out.contains(&Action::Dead { disarm: true }) {
            now = t.next_wake().unwrap();
            out = run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(now, t0 + DEAD_PEER_TIMEOUT);
        assert!(out.contains(&Action::Rekeying { why: Why::NoAnswer }));
    }
}
