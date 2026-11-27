//! Session and handshake-attempt state machine instantiated with the spec's
//! [`Model`] types and abstract [`Clock`].
//!
//! [`Facts`] tracks session ownership and confirmation for `tunnel::View`,
//! while [`Clock`] answers every time comparison as boolean/bitset predicates.
//! Within a single event, `Clock` updates its predicates when the machine
//! schedules or arms a timer, matching a real clock at a single instant.
//! Because any clock answer is a valid run, safety holds regardless of timer
//! ordering.

use clawbula_machines::tunnel::{self as code, Timer};
use clawbula_machines::types::{self, Out};

pub use crate::model::{Model, Order, Retries};
pub use clawbula_machines::tunnel::{CONFIRM_TRIES, Mutant, REKEY_DIRECT_TRIES, Scope, Slot, Why};

use crate::{Set, bit};

/// Session or handshake round index (0..32).
pub type Id = u8;

pub type Tunnel = code::Tunnel<Model>;
pub type Event = code::Event<Model>;
pub type Action = code::Action<Model>;
pub type Answer = code::Answer<Model>;
pub type Built = code::Built<Model>;
pub type Round = code::Round<Model>;
pub type Attempt = code::Attempt<Model>;
pub type Confirm = code::Confirm<Model>;
pub type End = code::End<()>;

/// Per-session bitsets corresponding to `View::initiator` and `View::last_rx`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Facts {
    pub initiator: Set,
    pub proven: Set,
}

/// Abstract clock and node-view predicates answering [`Timer`] queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Clock {
    pub attempt_due: bool,
    pub confirm_due: bool,
    pub check_due: bool,
    /// Sessions past expiry or still within `UNCONFIRMED_TIMEOUT`.
    pub expired: Set,
    pub young: Set,
    /// Sessions that received traffic at least `UNCONFIRMED_TIMEOUT` after
    /// the queried session was created.
    pub heard_late: Set,
    /// Sessions silent for at least `ALTERNATE_SILENCE`.
    pub silent: Set,
    pub keepalive_due: bool,
    pub dead_due: bool,
    pub traffic: bool,
    /// Sessions with exhausted counters, invalid certs, or counter rekey due.
    pub spent: Set,
    pub invalid: Set,
    pub counter_rekey: Set,
    pub mutant: Option<Mutant>,
}

impl Clock {
    fn stored(&mut self, t: Timer<Id>, ran_out: bool) {
        match t {
            Timer::Attempt => self.attempt_due = ran_out,
            Timer::Confirm => self.confirm_due = ran_out,
            Timer::Check => self.check_due = ran_out,
            // Nothing is newer than the current instant.
            Timer::Looked => self.traffic = false,
            _ => {}
        }
    }
}

impl types::Clock<Model, Timer<Id>> for Clock {
    fn now(&mut self, t: Timer<Id>) {
        self.stored(t, true);
    }
    fn after(&mut self, t: Timer<Id>, _d: core::time::Duration) {
        self.stored(t, false);
    }
    fn until(&mut self, t: Timer<Id>, _at: ()) {
        self.stored(t, false);
    }
    fn sooner(&mut self, t: Timer<Id>, at: Option<()>, _d: core::time::Duration) {
        if at.is_none() {
            self.stored(t, false);
        }
    }
    fn passed(&self, t: Timer<Id>, _at: ()) -> bool {
        match t {
            Timer::Attempt => self.attempt_due,
            Timer::Confirm => self.confirm_due,
            Timer::Check => self.check_due,
            Timer::Expired(s) => self.expired & bit(s) != 0,
            Timer::Young(s) => self.young & bit(s) == 0,
            Timer::Silent(s) => self.silent & bit(s) != 0,
            Timer::Keepalive(_) => self.keepalive_due,
            Timer::Dead => self.dead_due,
            Timer::Looked | Timer::HeardLate(..) | Timer::Traffic => false,
        }
    }
    fn reached(&self, t: Timer<Id>, _a: (), _b: ()) -> bool {
        match t {
            Timer::HeardLate(_, o) => self.heard_late & bit(o) != 0,
            _ => false,
        }
    }
    fn newer(&self, _t: Timer<Id>, _of: [Option<()>; 2], _than: Option<()>) -> bool {
        self.traffic
    }
    fn recent(&self, _t: Timer<Id>, _of: [Option<()>; 2]) -> bool {
        false
    }
    fn since(&self, _at: ()) {}
    fn span(&self, _from: (), _to: ()) -> core::time::Duration {
        core::time::Duration::ZERO
    }
    fn add(&self, _at: (), _d: core::time::Duration) {}
}

/// `tunnel::View` combining member [`Facts`] with [`Clock`] flags.
#[derive(Clone, Copy)]
pub struct View {
    pub f: Facts,
    pub spent: Set,
    pub invalid: Set,
    pub counter_rekey: Set,
    pub mutant: Option<Mutant>,
}

impl View {
    pub fn new(f: &Facts, c: &Clock) -> View {
        View {
            f: *f,
            spent: c.spent,
            invalid: c.invalid,
            counter_rekey: c.counter_rekey,
            mutant: c.mutant,
        }
    }
}

impl code::View<Model> for View {
    fn index(&self, s: &Id) -> Id {
        *s
    }
    fn initiator(&self, s: &Id) -> bool {
        self.f.initiator & bit(*s) != 0
    }
    fn created(&self, _s: &Id) {}
    fn last_rx(&self, s: &Id) -> Option<()> {
        (self.f.proven & bit(*s) != 0).then_some(())
    }
    fn expires(&self, _s: &Id) -> Option<()> {
        Some(())
    }
    fn spent(&self, s: &Id) -> bool {
        self.spent & bit(*s) != 0
    }
    fn invalid(&self, s: &Id) -> Option<()> {
        (self.invalid & bit(*s) != 0).then_some(())
    }
    fn counter_rekey(&self, s: &Id) -> bool {
        self.counter_rekey & bit(*s) != 0
    }
    fn dead_since(&self) -> Option<()> {
        Some(())
    }
    fn keepalive_since(&self) -> Option<()> {
        Some(())
    }
    fn last_tx(&self) -> Option<()> {
        Some(())
    }
    fn last_peer_rx(&self) -> Option<()> {
        Some(())
    }
    fn mutant(&self, m: Mutant) -> bool {
        self.mutant == Some(m)
    }
}

/// Deterministic `tunnel::Env` with no jitter.
pub struct Fixed;

impl code::Env for Fixed {
    fn jitter(&mut self, d: core::time::Duration, _frac: f64) -> core::time::Duration {
        d
    }
}

/// Maximum actions emitted by a single event (smaller under Kani).
#[cfg(not(kani))]
pub const ACTIONS: usize = 16;
#[cfg(kani)]
pub const ACTIONS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Actions {
    pub list: [Option<Action>; ACTIONS],
    pub len: usize,
    pub overflow: bool,
}

impl Out<Action> for Actions {
    // Plain loops and single-index writes avoid branch blowup in Kani.
    fn push(&mut self, a: Action) {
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

pub fn handle(t: &mut Tunnel, ev: Event, f: &Facts, c: &mut Clock, out: &mut Actions) {
    let v = View::new(f, c);
    t.handle(c, ev, &v, &mut Fixed, out);
}

/// Helper queries on [`Tunnel`] used by the specification and proofs.
pub trait Held {
    fn has(&self, s: Id) -> bool;
    /// First occupied session slot (`current`, `previous`, then `next`).
    fn first_held(&self) -> Option<Id>;
    fn all_held(&self, f: impl Fn(Id) -> bool) -> bool;
    fn any_held(&self, f: impl Fn(Id) -> bool) -> bool;
    fn held(&self) -> Set;
    /// Whether peer packets on `s` may trigger path roaming (`top_roams`):
    /// `s` is at least `published_top`, or `s` is the published primary session.
    fn roams_on(&self, s: Id) -> bool;
    fn primary_at(&self, c: &Clock) -> Option<Id>;
    fn top_at(&self, f: &Facts, c: &Clock) -> Option<Id>;
    /// Checks model bounds (IDs < 32, retry cap <= 3) and session machine
    /// structural invariants: distinct slot/round IDs, no open round alongside
    /// `next`, valid `confirm` target and tries, and `check_at` iff held.
    #[cfg(any(kani, feature = "check"))]
    fn ids_small(&self) -> bool;
}

impl Held for Tunnel {
    fn has(&self, s: Id) -> bool {
        self.current() == Some(s) || self.previous() == Some(s) || self.next() == Some(s)
    }

    fn first_held(&self) -> Option<Id> {
        self.current().or(self.previous()).or(self.next())
    }

    // Plain loop avoids iterator overhead in Kani.
    fn all_held(&self, f: impl Fn(Id) -> bool) -> bool {
        let slots = [self.current(), self.previous(), self.next()];
        let mut k = 0;
        while k < 3 {
            if let Some(s) = slots[k]
                && !f(s)
            {
                return false;
            }
            k += 1;
        }
        true
    }

    fn any_held(&self, f: impl Fn(Id) -> bool) -> bool {
        !self.all_held(|s| !f(s))
    }

    fn held(&self) -> Set {
        let bit = |s: Option<Id>| s.map_or(0, crate::bit);
        bit(self.current()) | bit(self.previous()) | bit(self.next())
    }

    fn roams_on(&self, s: Id) -> bool {
        self.published_top().is_none_or(|t| s >= t) || self.published() == Some(s)
    }

    fn primary_at(&self, c: &Clock) -> Option<Id> {
        self.primary(c, &View::new(&Facts::default(), c)).copied()
    }

    fn top_at(&self, f: &Facts, c: &Clock) -> Option<Id> {
        self.top(c, &View::new(f, c)).copied()
    }

    #[cfg(any(kani, feature = "check"))]
    fn ids_small(&self) -> bool {
        let small = |i: Option<Id>| i.is_none_or(|i| i < 32);
        let ids = [
            self.current(),
            self.previous(),
            self.next(),
            self.open_round(),
        ];
        let distinct = (0..4).all(|i| (0..i).all(|j| ids[i].is_none() || ids[i] != ids[j]));
        let a = self.attempt();
        self.timing().0 <= 3
            && a.is_none_or(|a| a.tries <= self.timing().0)
            && distinct
            && !(self.open_round().is_some() && self.next().is_some())
            && self
                .confirm()
                .is_none_or(|c| (1..=CONFIRM_TRIES).contains(&c.left) && self.has(c.index))
            && self.check_at().is_some() == self.first_held().is_some()
            && [
                self.current(),
                self.previous(),
                self.next(),
                a.and_then(|a| a.from),
                a.and_then(|a| a.round).map(|r| r.index),
                self.confirm().map(|c| c.index),
                self.published(),
                self.published_top(),
            ]
            .into_iter()
            .all(small)
    }
}

/// Zero-overflow action flag recorder for Kani `tunnel::contract` proofs.
#[cfg(kani)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Sent {
    pub sends: bool,
}

#[cfg(kani)]
impl Out<Action> for Sent {
    fn push(&mut self, a: Action) {
        if matches!(
            a,
            Action::Build { .. }
                | Action::Send { .. }
                | Action::Done { .. }
                | Action::Test(_)
                | Action::Keepalive(_)
                | Action::Installed(_)
        ) {
            self.sends = true;
        }
    }
}

/// Session machine contract assumed by member proofs and verified by
/// `proofs::tunnel_*`: from an idle state (no attempt, no sessions), only
/// `Want`, `Answered`, or `Install` can create state or emit sends.
#[cfg(kani)]
pub fn contract(before: &Tunnel, ev: Event, after: &Tunnel, sent: Sent) -> bool {
    let idle = |t: &Tunnel| t.attempt().is_none() && t.first_held().is_none();
    let makes = matches!(ev, Event::Want | Event::Answered(_) | Event::Install(_));
    !idle(before) || makes || (idle(after) && !sent.sends)
}
