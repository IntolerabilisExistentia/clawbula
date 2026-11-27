//! Path state machine instantiated with the spec's [`Model`] types and
//! abstract clock ([`Now`]).
//!
//! Model abstractions:
//! - Addresses are underlay [`Addr`] values (`0..32`), and path/probe tables
//!   (`model::Table`, `model::Probes`) are represented as bitsets.
//! - Time comparisons are answered symbolically by [`Now`] predicates, which
//!   update when the machine schedules a timer within a step (matching a real
//!   clock at one instant). Because any predicate answer is a valid run,
//!   properties proved here hold regardless of how timers fire.
//! - Probe tokens identify `(to, challenge)` ([`Token`]), so a reply to an
//!   earlier probe try also matches (unlike the node, which matches only the
//!   latest try's random token).
//! - Size caps (`MAX_CANDIDATES`, `MAX_PATHS`) are no-ops because the model has
//!   fewer addresses than those limits.

use core::time::Duration;

use clawbula_machines::path::{
    self as code, Class, Key, Limit, Mutant, PROBE_TRIES, RELAY_KEY, Timer,
};
use clawbula_machines::types::{self, Name, Out};

pub use crate::model::{Model, Probes, Table};
use crate::net::Addr;
use crate::{Set, bit};

pub type Path = code::PeerPath<Model>;
pub type Remote = code::Remote<Addr>;
pub type Event = code::Event<Model>;
pub type Challenge = code::Challenge<Model>;

/// Probe token identifying the target address and whether it is a challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Token {
    pub to: Addr,
    pub challenge: bool,
}

/// Abstract `path::View` describing peer address classification and policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct View {
    pub hub: bool,
    pub leads: bool,
    pub relay: bool,
    /// Address class bitsets: on-link, private, IPv6 (others are public IPv4).
    pub onlink: Set,
    pub private: Set,
    pub v6: Set,
    /// Addresses permitted by the allow list and isolation level.
    pub allowed: Set,
    /// Valid routable candidate addresses.
    pub usable: Set,
    /// Configured or lighthouse-known peer addresses outside handshakes/punches.
    pub known: Set,
    pub mutant: Option<Mutant>,
    /// Whether outbound data is currently unanswered (`View::dead_since`).
    pub unanswered: bool,
}

impl View {
    pub fn class(&self, a: Addr) -> Class {
        if self.onlink & bit(a) != 0 {
            Class::OnLink
        } else if self.private & bit(a) != 0 {
            Class::Private
        } else {
            Class::Public
        }
    }

    pub fn key_of(&self, r: Remote) -> Option<Key> {
        match r {
            Remote::None => None,
            Remote::Relay => Some(RELAY_KEY),
            Remote::Direct(a) => Some(Key(self.class(a), self.v6 & bit(a) != 0)),
        }
    }
}

impl code::View<Model> for View {
    fn hub(&self) -> bool {
        self.hub
    }
    fn leads(&self) -> bool {
        self.leads
    }
    fn class(&self, a: Addr) -> Class {
        View::class(self, a)
    }
    fn v6(&self, a: Addr) -> bool {
        self.v6 & bit(a) != 0
    }
    fn usable(&self, a: Addr) -> bool {
        self.usable & bit(a) != 0
    }
    fn candidates(&self) -> Set {
        self.known
    }
    fn allowed(&self, a: Addr) -> bool {
        self.allowed & bit(a) != 0
    }
    fn relay(&self) -> bool {
        self.relay
    }
    fn dead_since(&self) -> Option<()> {
        self.unanswered.then_some(())
    }
    fn last_peer_data(&self) -> Option<()> {
        Some(())
    }
    fn last_tx(&self) -> Option<()> {
        Some(())
    }
    fn last_rx(&self) -> Option<()> {
        Some(())
    }
    fn mutant(&self, m: Mutant) -> bool {
        self.mutant == Some(m)
    }
}

/// Abstract clock and rate-limit predicates answering [`Timer`] queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Now {
    /// Proofs older than `PROOF_TTL`.
    pub stale: Set,
    /// Addresses whose failure backoff has expired.
    pub expired: Set,
    /// Move rate limit allows an upward move (`MAX_MOVES` per `MOVE_WINDOW`).
    pub may_move: bool,
    /// Punch rate limit allows a punch request (`MAX_PUNCHES` per `PUNCH_WINDOW`).
    pub punch_room: bool,
    /// Tunnel carried recent traffic (`IDLE_PUNCH_AFTER`).
    pub in_use: bool,
    pub check_due: bool,
    pub round_due: bool,
    /// Probes whose retry or final timeout is due.
    pub probes_due: Set,
    pub challenge_due: bool,
    pub deadline: bool,
    /// Outbound data has been unanswered long enough to challenge the remote.
    pub suspect: bool,
    /// Output flag set when an upward move consumes `Limit::Moves`.
    pub up: bool,
}

impl Now {
    fn stored(&mut self, t: Timer<Addr>, ran_out: bool) {
        let mark = |s: &mut Set, a: Addr| {
            if ran_out {
                *s |= bit(a);
            } else {
                *s &= !bit(a);
            }
        };
        match t {
            Timer::Proof(a) => mark(&mut self.stale, a),
            Timer::Retry(a) => mark(&mut self.expired, a),
            Timer::Probe(a) => mark(&mut self.probes_due, a),
            Timer::Challenge => self.challenge_due = ran_out,
            Timer::Deadline => self.deadline = ran_out,
            Timer::Round => self.round_due = ran_out,
            Timer::Check => self.check_due = ran_out,
            _ => {}
        }
    }
}

impl types::Clock<Model, Timer<Addr>> for Now {
    fn now(&mut self, t: Timer<Addr>) {
        self.stored(t, t.window().is_zero());
    }
    fn after(&mut self, t: Timer<Addr>, _d: Duration) {
        self.stored(t, false);
    }
    fn until(&mut self, t: Timer<Addr>, _at: ()) {
        self.stored(t, false);
    }
    fn sooner(&mut self, t: Timer<Addr>, at: Option<()>, _d: Duration) {
        if at.is_none() {
            self.stored(t, false);
        }
    }
    fn passed(&self, t: Timer<Addr>, _at: ()) -> bool {
        match t {
            Timer::Proof(a) => self.stale & bit(a) != 0,
            Timer::Retry(a) => self.expired & bit(a) != 0,
            Timer::Probe(a) => self.probes_due & bit(a) != 0,
            Timer::Challenge => self.challenge_due,
            Timer::Deadline => self.deadline,
            Timer::Round => self.round_due,
            Timer::Check => self.check_due,
            Timer::Suspect(_) => self.suspect,
            _ => false,
        }
    }
    // Only `Quiet` queries `reached`, and the model omits its quiet wait.
    fn reached(&self, _t: Timer<Addr>, _a: (), _b: ()) -> bool {
        false
    }
    fn newer(&self, _t: Timer<Addr>, _of: [Option<()>; 2], _than: Option<()>) -> bool {
        false
    }
    fn recent(&self, t: Timer<Addr>, _of: [Option<()>; 2]) -> bool {
        matches!(t, Timer::Idle) && self.in_use
    }
    fn since(&self, _at: ()) {}
    fn span(&self, _from: (), _to: ()) -> Duration {
        Duration::ZERO
    }
    fn add(&self, _at: (), _d: Duration) {}
}

impl code::Time<Model> for Now {
    fn room(&mut self, l: Limit, _limits: &mut ()) -> bool {
        match l {
            Limit::Moves => self.may_move,
            Limit::Punches => self.punch_room,
        }
    }
    fn take(&mut self, l: Limit, _limits: &mut ()) {
        if l == Limit::Moves {
            self.up = true;
        }
    }
}

/// Deterministic `path::Random` returning structured [`Token`]s with no jitter.
pub struct Tokens;

impl code::Random<Model> for Tokens {
    fn token(&mut self, to: Addr, challenge: bool) -> ((), Token) {
        ((), Token { to, challenge })
    }
    fn between(&mut self, lo: Duration, _hi: Duration) -> Duration {
        lo
    }
    fn jitter(&mut self, d: Duration, _frac: f64) -> Duration {
        d
    }
}

/// Maximum actions emitted by a single event (smaller under Kani).
#[cfg(not(kani))]
pub const ACTIONS: usize = 16;
#[cfg(kani)]
pub const ACTIONS: usize = 8;

/// Subset of `path::Action` excluding no-op `Wake` and `Note` variants to keep
/// array slots compact for Kani.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Action {
    Probe { to: Addr, token: Token },
    ProbeReply { to: Addr, token: Token },
    Punch(code::PunchReason),
    Rehandshake,
    Keepalive,
    WantRelay,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Actions {
    pub list: [Option<Action>; ACTIONS],
    pub len: usize,
    pub overflow: bool,
}

impl Out<code::Action<Model>> for Actions {
    fn note(&mut self, _a: impl FnOnce() -> code::Action<Model>) {}

    // Single-index write avoids branch blowup in Kani.
    fn push(&mut self, a: code::Action<Model>) {
        let a = match a {
            code::Action::Probe { to, token } => Action::Probe { to, token },
            code::Action::ProbeReply { to, token } => Action::ProbeReply { to, token },
            code::Action::Punch(r) => Action::Punch(r),
            code::Action::Rehandshake => Action::Rehandshake,
            code::Action::Keepalive => Action::Keepalive,
            code::Action::WantRelay => Action::WantRelay,
            code::Action::Wake | code::Action::Note(_) => return,
        };
        let room = self.len < ACTIONS;
        let k = if room { self.len } else { ACTIONS - 1 };
        self.list[k] = if room {
            Some(a)
        } else {
            self.list[ACTIONS - 1]
        };
        if room {
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }
}

impl Actions {
    pub fn iter(&self) -> IntoIter {
        (*self).into_iter()
    }

    /// Scans all slots without short-circuiting to avoid path explosion in Kani.
    pub fn all(&self, f: impl Fn(Action) -> bool) -> bool {
        let mut all = true;
        let mut k = 0;
        while k < ACTIONS {
            if let Some(a) = self.list[k] {
                all &= f(a);
            }
            k += 1;
        }
        all
    }

    pub fn any(&self, f: impl Fn(Action) -> bool) -> bool {
        !self.all(|a| !f(a))
    }

    pub fn count(&self, f: impl Fn(Action) -> bool) -> usize {
        let mut n = 0;
        let mut k = 0;
        while k < ACTIONS {
            if let Some(a) = self.list[k] {
                n += usize::from(f(a));
            }
            k += 1;
        }
        n
    }
}

pub struct IntoIter(Actions, usize);

impl Iterator for IntoIter {
    type Item = Action;
    fn next(&mut self) -> Option<Action> {
        let a = if self.1 < ACTIONS {
            self.0.list[self.1]
        } else {
            None
        };
        self.1 += 1;
        a
    }
}

impl IntoIterator for Actions {
    type Item = Action;
    type IntoIter = IntoIter;
    fn into_iter(self) -> IntoIter {
        IntoIter(self, 0)
    }
}

impl clawbula_machines::peer::PathAction for Action {
    fn rehandshake(&self) -> bool {
        rehandshake(self)
    }
}

pub fn rehandshake(a: &Action) -> bool {
    matches!(a, Action::Rehandshake)
}

pub fn new(now: &mut Now) -> Path {
    Path::new(now)
}

pub fn start(p: &mut Path, from: Option<Addr>, v: &View, now: &mut Now, out: &mut Actions) {
    p.start(now, from, v, out);
}

pub fn handle(p: &mut Path, ev: Event, v: &View, now: &mut Now, out: &mut Actions) {
    p.handle(now, ev, v, &mut Tokens, out);
}

#[cfg(kani)]
pub use clawbula_machines::path::Part;

#[cfg(kani)]
pub fn part(p: &mut Path, part: Part<Addr>, v: &View, now: &mut Now, out: &mut Actions) {
    p.part(now, part, v, &mut Tokens, out);
}

/// Helper queries and Kani invariants on [`Path`].
pub trait Kept {
    fn tries(&self, a: Addr) -> u8;
    /// Returns true if `a` has an active probe or challenge.
    fn probing_to(&self, a: Addr) -> bool;
    /// Remembered direct remotes as a bitset (unrolled to avoid iterator cost in Kani).
    fn remembered_set(&self) -> Set;
    /// Checks all stored addresses are < 32.
    #[cfg(any(kani, feature = "check"))]
    fn addrs(&self) -> bool;
    /// Checks [`Kept::kept`] and bounds every address bitset to at most 3 elements.
    #[cfg(any(kani, feature = "check"))]
    fn small(&self) -> bool;
    /// Checks [`Kept::addrs`] and that any active challenge targets a direct
    /// remote with `tries <= PROBE_TRIES`.
    #[cfg(any(kani, feature = "check"))]
    fn kept(&self) -> bool;
}

impl Kept for Path {
    fn tries(&self, a: Addr) -> u8 {
        code::Probes::<Model>::tries(self.probes(), a)
    }

    fn probing_to(&self, a: Addr) -> bool {
        self.probes().probing & bit(a) != 0
            || (self.challenge().is_some() && self.remote() == Remote::Direct(a))
    }

    fn remembered_set(&self) -> Set {
        let [a, b] = self.remembered();
        a.map_or(0, bit) | b.map_or(0, bit)
    }

    #[cfg(any(kani, feature = "check"))]
    fn addrs(&self) -> bool {
        let [a, b] = self.remembered();
        a.is_none_or(|a| a < 32)
            && b.is_none_or(|b| b < 32)
            && !matches!(self.remote(), Remote::Direct(a) if a >= 32)
    }

    #[cfg(any(kani, feature = "check"))]
    fn small(&self) -> bool {
        // Bound only the sets that `PeerPath<Model>` actually iterates over;
        // non-iterated sets (`failing`, `retry`, `second`, `third`, `after`,
        // `renewed`, `seen`) are queried only by bit-test and stay unconstrained.
        let (t, q) = (self.paths(), self.probes());
        let sets = [self.peer(), t.proofs, t.reflexive, q.probing];
        sets.iter().all(|s| s.count_ones() <= 3) && self.kept()
    }

    #[cfg(any(kani, feature = "check"))]
    fn kept(&self) -> bool {
        self.addrs()
            && self.challenge().is_none_or(|c| {
                c.tries <= PROBE_TRIES && matches!(self.remote(), Remote::Direct(_))
            })
    }
}

/// Zero-overflow bitset recorder of emitted probe/reply targets for Kani
/// `path::contract` proofs (avoids fixed-capacity array overflow and symbolic
/// array indexing in CBMC).
#[cfg(kani)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Probed {
    pub targets: Set,
    pub bad_addr: bool,
}

#[cfg(kani)]
impl Out<code::Action<Model>> for Probed {
    fn note(&mut self, _a: impl FnOnce() -> code::Action<Model>) {}

    fn push(&mut self, a: code::Action<Model>) {
        match a {
            code::Action::Probe { to, .. } | code::Action::ProbeReply { to, .. } => {
                if to < 32 {
                    self.targets |= bit(to);
                } else {
                    self.bad_addr = true;
                }
            }
            _ => {}
        }
    }
}

/// Path machine contract assumed by member proofs and verified by `proofs::path_*`:
/// 0. Known remotes: proofs and direct remotes come only from prior proofs,
///    prior direct remote, or the current event's source address.
/// 1. Allow list state: held addresses (proofs, remote, probes, remembered)
///    stay within `open` (a superset of `v.allowed`) if handshakes arrive from `open`.
/// 2. Allow list sends: emitted probes and probe replies target only addresses in `open`.
/// 3. Isolation: if `v.allowed == 0`, no direct source arrives, and `before` has
///    no direct path state, `after` retains none and emits no probes or replies.
#[cfg(kani)]
pub fn contract(
    before: &Path,
    ev: Event,
    v: &View,
    open: Set,
    after: &Path,
    probed: Probed,
) -> [bool; 4] {
    let src = match ev {
        Event::Rx { from, .. }
        | Event::Probe { from, .. }
        | Event::Reply { from, .. }
        | Event::Handshake { from, .. } => from,
        _ => None,
    };
    let direct = |p: &Path| match p.remote() {
        Remote::Direct(a) => bit(a),
        _ => 0,
    };
    let held = |p: &Path| p.paths().proofs | direct(p) | p.probes().probing | p.remembered_set();
    let known = before.paths().proofs | direct(before) | src.map_or(0, bit);
    let handshake_open = match ev {
        Event::Handshake { from: Some(a), .. } => open & bit(a) != 0,
        _ => true,
    };
    let iso = |p: &Path| {
        p.paths().proofs == 0
            && p.probes().probing == 0
            && p.challenge().is_none()
            && direct(p) == 0
    };
    let isolated = v.allowed == 0 && src.is_none() && iso(before);
    let within = held(before) & !open == 0 && handshake_open;
    let probes = |inside: Set| !probed.bad_addr && probed.targets & !inside == 0;
    [
        (after.paths().proofs | direct(after)) & !known == 0,
        !within || held(after) & !open == 0,
        !within || probes(open),
        !isolated || (iso(after) && probes(0)),
    ]
}
