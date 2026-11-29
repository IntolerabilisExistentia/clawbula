//! Abstract protocol specification of two members (`A`, `B`) establishing a
//! tunnel through a hub (lighthouse) and converging on an underlay path,
//! compact enough for exhaustive model checking with Stateright and bounded
//! verification with Kani.
//!
//! Each member runs the production session ([`tunnel`]) and path ([`path`])
//! state machines instantiated with abstract types over the [`net`] underlay.
//! Time is abstract: under normal (calm) scheduling, timers fire only when no
//! datagrams are in flight, and a direct remote is suspected only when no
//! scripted data sends remain. Scenario chaos ([`Step::Early`], [`Step::Again`])
//! temporarily breaks this timing assumption (partial synchrony) to verify that
//! untimed safety properties hold throughout (safe session deletion and `quick`
//! recovery require calm timing) and the tunnel recovers once the network calms.
// Kani expands stub attributes recursively.
#![cfg_attr(kani, recursion_limit = "512")]

pub mod member;
#[cfg(feature = "check")]
pub mod mirror;
pub mod model;
pub mod net;
pub mod path;
pub mod tunnel;

#[cfg(feature = "check")]
pub mod check;

pub mod outage;
pub mod recovery;

#[cfg(kani)]
mod calm;
#[cfg(kani)]
mod proofs;

use crate::tunnel::Held;
pub use clawbula_machines::path::Class;
pub use member::{Inner, Input, Level, Member, Out, Outbox, Remote, Timer, Via};
use net::{Addr, HUB, NO_ADDR, Nat, Net, Reach, Router};
use path::Now;

/// 32-bit address or session-ID bitset.
pub type Set = u32;

/// Single-bit mask for `a` (`0` if `a >= 32`).
pub const fn bit(a: Addr) -> Set {
    if a < 32 { 1 << a } else { 0 }
}

/// Iterates over set bits in ascending order.
pub fn bits(mut s: Set) -> impl Iterator<Item = Addr> {
    std::iter::from_fn(move || {
        (s != 0).then(|| {
            let a = s.trailing_zeros() as Addr;
            s &= s - 1;
            a
        })
    })
}

pub const A: usize = 0;
pub const B: usize = 1;

pub const fn other(m: usize) -> usize {
    1 - m
}

/// Maximum datagrams simultaneously in flight.
pub const FLIGHT: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Msg {
    Keepalive,
    /// Hub reply reporting the sender's reflexive address.
    Seen(Addr),
    /// Relay-forwarded message: destination member going to hub, sender coming from hub.
    Forward(u8, Inner),
    Direct(Inner),
}

/// Authenticated datagram sender (abstracts cryptographic verification).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Who {
    Hub,
    Member(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Datagram {
    pub src: Addr,
    pub dst: Addr,
    pub from: Who,
    pub msg: Msg,
}

/// Initial configuration and fault script for a model-checking scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Setup {
    pub name: &'static str,
    pub lan: [u8; 2],
    pub nat: [Nat; net::LANS],
    pub level: [Level; 2],
    /// Minimum isolation level configured for any peer (<= `level[m]`).
    pub lowest: [Level; 2],
    /// Member that leads path selection (`A` or `B`).
    pub leader: usize,
    /// Whether each member has initial application data to send.
    pub wants: [bool; 2],
    /// Whether `A` initially knows `B`'s static key.
    pub key: bool,
    /// Whether `A` is statically configured with `B`'s address.
    pub configured: bool,
    /// Target LAN for `A` to move to after the tunnel settles.
    pub move_to: Option<u8>,
    /// Whether the leader has exhausted `MAX_MOVES` when `A` moves.
    pub limited: bool,
    /// Whether NAT holes expire after settling, followed by `A` resuming sends.
    pub idle: bool,
    /// Require lossless recovery without challenge timeouts or slow-timer rescues.
    pub quick: bool,
    /// Budget of network packet drops.
    pub losses: u8,
    /// Budget of timing-assumption violations ([`Step::Early`], [`Step::Again`]).
    pub chaos: u8,
    /// Whether each public member has a second public address.
    pub multi: [bool; 2],
    /// Members whose outbound route silently switches to their second address once up.
    pub rehome: [bool; 2],
    /// Members starting with crossed routes to the peer's two addresses.
    pub crossed: [bool; 2],
    /// Members whose routes cross simultaneously after the tunnel settles.
    pub cross: [bool; 2],
    /// Members whose inbound non-hub traffic is dropped once the tunnel is up.
    pub deafen: [bool; 2],
    /// Budget of off-path injector packet races.
    pub races: u8,
    /// Number of additional application sends per member once the tunnel is up.
    pub sends: [u8; 2],
    /// Addresses denied by each member's allow list (`remote_allow_list`).
    pub deny: [Set; 2],
    /// Whether the hub relays session packets (otherwise only handshakes/certs).
    pub relay: bool,
    /// Whether a lighthouse/hub is present.
    pub hub: bool,
    /// Members that answer direct certificate requests without a lighthouse (`listen.public = true`).
    pub public: [bool; 2],
    /// Number of age/counter-triggered rekeys per member once active.
    pub rekeys: [u8; 2],
    /// Optional fault-injection mutant applied to both members.
    pub mutant: Option<member::Mutant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub mutant: Option<member::Mutant>,
    pub net: Net,
    pub members: [Member; 2],
    /// External address the hub currently associates with each member.
    pub hub: [Addr; 2],
    pub flight: [Option<Datagram>; FLIGHT],
    /// Monotonic counter for message 1 stamps / session IDs.
    pub stamp: u8,
    pub losses: u8,
    pub chaos: u8,
    /// Whether any chaos step has occurred in this run.
    pub chaotic: bool,
    pub move_to: Option<u8>,
    pub limited: bool,
    pub idle: bool,
    pub rehome: [bool; 2],
    pub cross: [bool; 2],
    pub deafen: [bool; 2],
    pub races: u8,
    pub sends: [u8; 2],
    pub rekeys: [u8; 2],
    /// Tracks whether each member has performed its final liveness-check send.
    pub finale: [bool; 2],
    /// Member that sends its finale packet first (`A` in scenarios; may be mirrored).
    pub first: usize,
    pub relay: bool,
    pub hubbed: bool,
    pub public: [bool; 2],
    pub lowest: [Level; 2],
    /// Addresses whose failure backoff has already expired once since the last
    /// failure/handshake/peer-probe, and addresses already granted one probe
    /// renewal per failure (prevents infinite periodic retry loops in the model).
    pub backoffs: [Set; 2],
    pub renewed: [Set; 2],
    /// Enables periodic lighthouse keepalives (`Wake::Lighthouse`), used for
    /// arbitrary/mixed starts (`check::mixed`).
    pub lighthouse: bool,
    /// Ghost counter of attempts started per member in `check::outage`.
    pub started: [u8; 2],
    /// Clock-order ghost: `late[m]` is true when `m`'s dead-peer timer was
    /// armed strictly after the peer's, so `m`'s 15s timer cannot fire before
    /// the peer's while both remain armed. Cleared when either clears/fires or
    /// when relative ordering becomes ambiguous within a step.
    pub late: [bool; 2],
    pub violation: Option<&'static str>,
}

/// Per-step ghost deltas emitted by [`State::step`]. Kept off [`State`] so the
/// type system guarantees transition behavior cannot depend on ghost counters
/// and equivalent protocol states merge in model checking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StepDelta {
    pub roams: [u8; 2],
    pub handshakes: [u8; 2],
    pub deaths: u8,
    pub rescues: u8,
    pub started: [bool; 2],
}

/// World transition step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Deliver(usize),
    Lose(usize),
    Race(usize),
    Timer(usize, Wake),
    /// Chaos: fire a timer before normal scheduling order.
    Early(usize, Wake),
    /// Chaos: deliver a datagram while leaving a duplicate in flight.
    Again(usize),
    Move,
    Idle,
    Send(usize),
    Rehome(usize),
    Cross,
    Deafen(usize),
    Rekey(usize),
    Finale(usize),
}

impl Step {
    /// Returns true if this step introduces a fault or network change from
    /// which the tunnel must recover.
    pub fn upsets(self) -> bool {
        !matches!(
            self,
            Step::Deliver(_) | Step::Timer(..) | Step::Send(_) | Step::Finale(_)
        )
    }
}

/// Timer wakeups scheduled by the abstract world.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Wake {
    /// Application data waiting for a tunnel (`Member::wants`).
    Start,
    /// Path machine tick (probes, rounds, challenges, suspicion).
    Path,
    /// Session attempt retry tick.
    Retry,
    /// Repeated confirmation test request tick.
    Confirm,
    /// Passive keepalive tick.
    Keepalive,
    /// Dead-peer timeout tick.
    Dead,
    /// Session aging (`UNCONFIRMED_TIMEOUT`, `ALTERNATE_SILENCE`).
    Age,
    /// Backoff expiration and promotion check round.
    Promote,
    /// Periodic lighthouse keepalive when reflexive address changed.
    Lighthouse,
}

/// Maps a member's [`Out`] to `(destination_addr, Msg)`.
pub fn sent(m: usize, o: Out) -> (Addr, Msg) {
    match o {
        Out::Direct(a, inner) => (a, Msg::Direct(inner)),
        Out::Hub(inner) => (HUB, Msg::Forward(other(m) as u8, inner)),
        Out::HubKeepalive => (HUB, Msg::Keepalive),
    }
}

/// Converts a delivered datagram into a member [`Input`], if addressed to `m`.
pub fn received(m: usize, d: &Datagram) -> Option<Input> {
    match (d.from, d.msg) {
        (Who::Hub, Msg::Seen(a)) => Some(Input::Seen(a)),
        (Who::Hub, Msg::Forward(from, inner)) if from as usize == other(m) => {
            Some(Input::Peer(Via::Hub, inner))
        }
        (Who::Member(from), Msg::Direct(inner)) if from as usize == other(m) => {
            Some(Input::Peer(Via::Direct(d.src), inner))
        }
        _ => None,
    }
}

impl State {
    pub fn new(s: &Setup) -> State {
        let mut net = Net {
            lan: s.lan,
            routers: s.nat.map(Router::new),
            multi: s.multi,
            rehomed: [false; 2],
            crossed: s.crossed,
            deaf: [false; 2],
        };
        // Initialize hub tunnels and reflexive addresses.
        let mut hub = [NO_ADDR; 2];
        for m in [A, B].into_iter().filter(|_| s.hub) {
            hub[m] = net.egress(m, HUB).expect("a mapping to the hub");
        }
        let configured = match (s.configured, s.lan[B]) {
            (false, _) => NO_ADDR,
            (true, 0) => net::public(B),
            (true, _) => hub[B],
        };
        let mut st = State {
            mutant: s.mutant,
            members: [
                Member::new(
                    s.level[A],
                    s.leader == A,
                    s.wants[A],
                    s.key,
                    configured,
                    hub[A],
                ),
                Member::new(s.level[B], s.leader == B, s.wants[B], true, NO_ADDR, hub[B]),
            ],
            net,
            hub,
            flight: [None; FLIGHT],
            stamp: 0,
            losses: s.losses,
            chaos: s.chaos,
            chaotic: false,
            move_to: s.move_to,
            limited: s.limited,
            idle: s.idle,
            rehome: s.rehome,
            cross: s.cross,
            deafen: s.deafen,
            races: s.races,
            sends: s.sends,
            rekeys: s.rekeys,
            finale: [false; 2],
            first: A,
            relay: s.relay,
            hubbed: s.hub,
            public: s.public,
            lowest: [s.lowest[A].min(s.level[A]), s.lowest[B].min(s.level[B])],
            backoffs: [0; 2],
            renewed: [0; 2],
            lighthouse: false,
            started: [0; 2],
            late: [false; 2],
            violation: None,
        };
        for m in [A, B] {
            st.members[m].deny = s.deny[m];
        }
        st
    }

    pub fn in_flight(&self) -> usize {
        let mut n = 0;
        let mut k = 0;
        while k < FLIGHT {
            n += usize::from(self.flight[k].is_some());
            k += 1;
        }
        n
    }

    pub fn ctx(&self, m: usize) -> member::Ctx {
        member::Ctx {
            local: self.net.local(m),
            local2: self.net.local2(m),
            lan: self.net.lan[m],
            me: m as u8,
            relay: self.relay,
            public: self.public[m],
            lowest: self.lowest[m],
            mutant: self.mutant,
        }
    }

    pub fn class(&self, m: usize, r: Remote) -> Option<Class> {
        let x = &self.members[m];
        x.view(&self.ctx(m)).key_of(r).map(|k| k.0)
    }

    /// Constructs the abstract clock for member `m` at `wake` (`None` for
    /// packet delivery). Proof TTLs, session lifetimes, and move-rate windows
    /// do not expire during a run; only the timer corresponding to `wake` is
    /// reported due. A direct remote is marked `suspect` when data is
    /// unanswered, no scripted sends remain, and no challenge has already been
    /// answered (`!x.doubted`).
    pub fn clock(&self, m: usize, wake: Option<Wake>) -> member::Clock {
        let x = &self.members[m];
        // Borrow `x.path` to avoid copying `Path` in Kani proofs.
        let (retry, probing, challenge, remote) =
            x.path.as_ref().map_or((0, 0, None, Remote::None), |p| {
                (
                    p.paths().retry,
                    p.probes().probing,
                    p.challenge(),
                    p.remote(),
                )
            });
        let promote = wake == Some(Wake::Promote);
        let tick = wake == Some(Wake::Path) || promote;
        let age = wake == Some(Wake::Age);
        let path = Now {
            stale: 0,
            expired: if promote {
                retry & !self.backoffs[m]
            } else {
                0
            },
            may_move: usize::from(x.ups) < clawbula_machines::path::MAX_MOVES,
            punch_room: true,
            in_use: true,
            // Run the initial check when establishing the first primary session.
            check_due: promote || x.primary().is_none(),
            round_due: tick,
            probes_due: if tick { probing } else { 0 },
            challenge_due: tick,
            deadline: tick
                && challenge.is_some_and(|c| c.tries >= clawbula_machines::path::PROBE_TRIES),
            suspect: tick
                && matches!(remote, Remote::Direct(_))
                && x.unanswered
                && !x.doubted
                && self.sends == [0, 0],
            up: false,
        };
        let sessions = x.tunnel.held();
        let tunnel = tunnel::Clock {
            attempt_due: wake == Some(Wake::Retry),
            confirm_due: wake == Some(Wake::Confirm),
            check_due: matches!(wake, Some(Wake::Keepalive | Wake::Dead | Wake::Age)),
            expired: 0,
            young: x.young,
            heard_late: x.heard_since,
            silent: if age { sessions } else { 0 },
            keepalive_due: wake == Some(Wake::Keepalive),
            dead_due: wake == Some(Wake::Dead),
            traffic: false,
            spent: 0,
            invalid: 0,
            counter_rekey: 0,
            mutant: match self.mutant {
                Some(member::Mutant::Tunnel(m)) => Some(m),
                _ => None,
            },
        };
        member::Clock { path, tunnel }
    }

    /// Canonicalizes `flight` ordering to deduplicate equivalent states.
    fn sort_flight(&mut self) {
        #[cfg(not(kani))]
        self.flight.sort();
    }

    fn push(&mut self, d: Datagram) {
        let mut k = 0;
        while k < FLIGHT {
            if self.flight[k].is_none() {
                self.flight[k] = Some(d);
                self.sort_flight();
                return;
            }
            k += 1;
        }
        self.violation = Some("more datagrams in flight than the network holds");
    }

    fn send(&mut self, from: Who, src: Addr, dst: Addr, msg: Msg) {
        if dst != NO_ADDR {
            self.push(Datagram {
                src,
                dst,
                from,
                msg,
            });
        }
    }

    fn send_from(&mut self, m: usize, dst: Addr, msg: Msg) {
        if let Some(src) = self.net.egress(m, dst) {
            self.send(Who::Member(m as u8), src, dst, msg);
        }
    }

    /// Feeds `input` (at `wake`) to member `m` and enqueues all resulting sends.
    #[cfg(test)]
    fn feed(&mut self, m: usize, input: Input, wake: Option<Wake>) {
        let mut delta = StepDelta::default();
        self.feed_with(m, input, wake, &mut delta);
    }

    /// Feeds `input` (at `wake`) to member `m`, enqueues all resulting sends,
    /// and accumulates ghost deltas into `delta`.
    fn feed_with(&mut self, m: usize, input: Input, wake: Option<Wake>, delta: &mut StepDelta) {
        let ctx = self.ctx(m);
        let clock = self.clock(m, wake);
        let mut out = Outbox::default();
        let armed = self.members[m].unanswered;
        // Session packets only answer peer timers if the session is currently held.
        let answers = match input {
            Input::Peer(
                _,
                Inner::Data { sess, .. }
                | Inner::Probe { sess, .. }
                | Inner::Reply { sess, .. }
                | Inner::Punch { sess, .. },
            ) => self.members[m].tunnel.has(sess),
            _ => false,
        };
        self.members[m].handle(&ctx, &clock, &mut self.stamp, input, &mut out);
        self.order_dead(m, armed, answers);
        delta.roams[m] = delta.roams[m].saturating_add(out.roams);
        delta.handshakes[m] = delta.handshakes[m].saturating_add(out.handshakes);
        if let Some(v) = out.violation {
            self.violation = Some(v);
        }
        let mut k = 0;
        while k < member::OUT {
            if let Some(o) = out.sends[k] {
                let (dst, msg) = sent(m, o);
                if dst != HUB || self.hubbed {
                    self.send_from(m, dst, msg);
                }
            }
            k += 1;
        }
        // Reset backoff/renewal tracking after a new handshake or cleared failure.
        if out.handshakes > 0 {
            self.backoffs[m] = 0;
            self.renewed[m] = 0;
        }
        let failing = self.members[m]
            .path
            .as_ref()
            .map_or(0, |p| p.paths().failing);
        self.backoffs[m] &= failing;
        self.renewed[m] &= failing;
    }

    /// Updates [`State::late`] after member `m` handles an input.
    fn order_dead(&mut self, m: usize, armed: bool, answers: bool) {
        let now = [self.members[A].unanswered, self.members[B].unanswered];
        if !now[A] || !now[B] {
            self.late = [false; 2];
        } else if !armed {
            (self.late[m], self.late[other(m)]) = (true, false);
        } else if answers {
            self.late[other(m)] = false;
        }
    }

    /// Returns whether epoch `e` is member `m`'s active epoch while awaiting an answer.
    pub fn current(&self, m: usize, e: u8) -> bool {
        let x = &self.members[m];
        x.awaits_answer() && e == x.epoch
    }

    /// Returns the bitset of sessions where `y`'s newest received packet from
    /// the peer belongs to the peer's current epoch.
    pub fn took(&self, y: usize) -> Set {
        let w = &self.members[y].newest;
        let one = |k: usize| {
            if w[k].0 != 0 && w[k].0 < 32 && self.current(other(y), w[k].2) {
                bit(w[k].0)
            } else {
                0
            }
        };
        one(0) | one(1) | one(2)
    }

    /// Canonicalizes epochs to `1` (active/matching) or `0` (inactive/stale)
    /// so states differing only in historical epoch numbers collapse in search.
    #[cfg(not(kani))]
    pub(crate) fn settle(&mut self) {
        let now = [A, B].map(|m| {
            let x = &self.members[m];
            x.awaits_answer().then_some(x.epoch)
        });
        let at = |m: usize, e: &mut u8| *e = u8::from(now[m] == Some(*e));
        for d in self.flight.iter_mut().flatten() {
            let (x, i) = match (d.from, &mut d.msg) {
                (Who::Member(x), Msg::Direct(i) | Msg::Forward(_, i)) => (usize::from(x), i),
                (Who::Hub, Msg::Forward(x, i)) => (usize::from(*x), i),
                _ => continue,
            };
            match i {
                Inner::Data { ack, epoch, .. } => {
                    at(other(x), ack);
                    at(x, epoch);
                }
                Inner::Probe { ack, .. } | Inner::Reply { ack, .. } | Inner::Punch { ack, .. } => {
                    at(other(x), ack)
                }
                _ => {}
            }
        }
        for y in [A, B] {
            for e in &mut self.members[y].newest {
                at(other(y), &mut e.2);
            }
        }
        for x in &mut self.members {
            x.epoch = 1;
        }
        self.sort_flight();
    }

    /// Applies Kani-verified exact bisimulation canonicalizations (`compress_seq`,
    /// `compress_moves`, `prune_deleted`) for exhaustive model checking.
    #[cfg(not(kani))]
    pub(crate) fn canonicalize(&mut self) {
        self.compress_seq();
        #[cfg(feature = "check")]
        self.compress_moves();
        self.prune_deleted();
        self.sort_flight();
    }

    /// Order-preservingly rank-compresses each sender's sequence numbers
    /// (`sent`, peer's `newest[*].1`, and in-flight `Data.n`) to `1..=k`
    /// while preserving `0`.
    #[cfg(not(kani))]
    pub(crate) fn compress_seq(&mut self) {
        for m in [A, B] {
            let o = other(m);
            let mut vals = [0u8; 16];
            let mut len = 0usize;
            let mut add = |v: u8| {
                if v != 0 && !vals[..len].contains(&v) {
                    vals[len] = v;
                    len += 1;
                }
            };
            add(self.members[m].sent);
            for &(sess, n, _) in &self.members[o].newest {
                if sess != 0 {
                    add(n);
                }
            }
            for d in self.flight.iter().flatten() {
                let sender = match (d.from, &d.msg) {
                    (Who::Member(x), Msg::Direct(i) | Msg::Forward(_, i)) => (usize::from(x), i),
                    (Who::Hub, Msg::Forward(x, i)) => (usize::from(*x), i),
                    _ => continue,
                };
                if sender.0 == m
                    && let Inner::Data { n, .. } = *sender.1
                {
                    add(n);
                }
            }
            vals[..len].sort_unstable();
            let map = |v: u8| -> u8 {
                if v == 0 {
                    0
                } else {
                    (vals[..len].iter().position(|&x| x == v).unwrap() + 1) as u8
                }
            };
            self.members[m].sent = map(self.members[m].sent);
            for e in &mut self.members[o].newest {
                if e.0 != 0 {
                    e.1 = map(e.1);
                }
            }
            for d in self.flight.iter_mut().flatten() {
                let sender = match (d.from, &mut d.msg) {
                    (Who::Member(x), Msg::Direct(i) | Msg::Forward(_, i)) => (usize::from(x), i),
                    (Who::Hub, Msg::Forward(x, i)) => (usize::from(*x), i),
                    _ => continue,
                };
                if sender.0 == m
                    && let Inner::Data { n, .. } = sender.1
                {
                    *n = map(*n);
                }
            }
        }
    }

    /// Order-preservingly rank-compresses each member's path-clock `moves`
    /// space (`clock.moves`, peer's `clock.echo`, `followed`, and in-flight
    /// `moves`/`echo`) to `1..=k` while preserving `0`.
    #[cfg(all(not(kani), feature = "check"))]
    pub(crate) fn compress_moves(&mut self) {
        for m in [A, B] {
            let o = other(m);
            let mut vals = [0u16; 20];
            let mut len = 0usize;
            let mut add = |v: u16| {
                if v != 0 && !vals[..len].contains(&v) {
                    vals[len] = v;
                    len += 1;
                }
            };
            if let Some(p) = &self.members[m].path {
                add(p.clock().moves);
                if let Some((c, _)) = p.followed() {
                    add(c.echo);
                }
            }
            if let Some(p) = &self.members[o].path {
                add(p.clock().echo);
                if let Some((c, _)) = p.followed() {
                    add(c.moves);
                }
            }
            for d in self.flight.iter().flatten() {
                let (x, i) = match (d.from, &d.msg) {
                    (Who::Member(x), Msg::Direct(i) | Msg::Forward(_, i)) => (usize::from(x), i),
                    (Who::Hub, Msg::Forward(x, i)) => (usize::from(*x), i),
                    _ => continue,
                };
                if x == m {
                    if let Inner::Data { moves, .. } = *i {
                        add(moves);
                    }
                } else {
                    match *i {
                        Inner::Data { echo, .. }
                        | Inner::Probe { echo, .. }
                        | Inner::Reply { echo, .. }
                        | Inner::Punch { echo, .. } => add(echo),
                        _ => {}
                    }
                }
            }
            vals[..len].sort_unstable();
            let map = |v: u16| -> u16 {
                if v == 0 {
                    0
                } else {
                    (vals[..len].iter().position(|&x| x == v).unwrap() + 1) as u16
                }
            };
            if let Some(p) = &mut self.members[m].path {
                let parts = p.parts_mut();
                parts.clock.moves = map(parts.clock.moves);
                if let Some((c, _)) = parts.followed.as_mut() {
                    c.echo = map(c.echo);
                }
            }
            if let Some(p) = &mut self.members[o].path {
                let parts = p.parts_mut();
                parts.clock.echo = map(parts.clock.echo);
                if let Some((c, _)) = parts.followed.as_mut() {
                    c.moves = map(c.moves);
                }
            }
            for d in self.flight.iter_mut().flatten() {
                let (x, i) = match (d.from, &mut d.msg) {
                    (Who::Member(x), Msg::Direct(i) | Msg::Forward(_, i)) => (usize::from(x), i),
                    (Who::Hub, Msg::Forward(x, i)) => (usize::from(*x), i),
                    _ => continue,
                };
                if x == m {
                    if let Inner::Data { moves, .. } = i {
                        *moves = map(*moves);
                    }
                } else {
                    match i {
                        Inner::Data { echo, .. }
                        | Inner::Probe { echo, .. }
                        | Inner::Reply { echo, .. }
                        | Inner::Punch { echo, .. } => *echo = map(*echo),
                        _ => {}
                    }
                }
            }
        }
    }

    /// Drops `Member::deleted` bits for sessions that are neither in flight
    /// nor held by the peer (so they can never arrive again).
    #[cfg(not(kani))]
    pub(crate) fn prune_deleted(&mut self) {
        let mut flight_sess: Set = 0;
        for d in self.flight.iter().flatten() {
            let i = match &d.msg {
                Msg::Direct(i) | Msg::Forward(_, i) => i,
                _ => continue,
            };
            match *i {
                Inner::Msg1 { stamp, .. } | Inner::Msg2 { stamp, .. } => flight_sess |= bit(stamp),
                Inner::Data { sess, .. }
                | Inner::Probe { sess, .. }
                | Inner::Reply { sess, .. }
                | Inner::Punch { sess, .. } => flight_sess |= bit(sess),
                _ => {}
            }
        }
        let held = [self.members[A].tunnel.held(), self.members[B].tunnel.held()];
        self.members[A].deleted &= flight_sess | held[B];
        self.members[B].deleted &= flight_sess | held[A];
    }

    /// Restarts member `m` with a fresh state (preserving config and allow list).
    pub fn restart(&mut self, m: usize) {
        let x = &self.members[m];
        let mut fresh = Member::new(x.level, x.leads, x.wants, x.key, x.configured, x.reflexive);
        fresh.deny = x.deny;
        self.restart_as(m, fresh);
    }

    /// Replaces member `m` with `x` while preserving its epoch counter so new
    /// packets stay distinct from in-flight ones.
    pub fn restart_as(&mut self, m: usize, x: Member) {
        let epoch = self.members[m].epoch;
        self.members[m] = Member { epoch, ..x };
        #[cfg(not(kani))]
        self.settle();
    }

    fn deliver(&mut self, i: usize, delta: &mut StepDelta) {
        let d = self.flight[i].take().expect("in flight");
        self.sort_flight();
        self.arrive(d, delta);
    }

    fn arrive(&mut self, d: Datagram, delta: &mut StepDelta) {
        let Some(to) = self.net.ingress(d.src, d.dst) else {
            return;
        };
        match (to, d.from, d.msg) {
            (Reach::Hub, Who::Member(m), Msg::Keepalive) => {
                self.hub[m as usize] = d.src;
                self.send(Who::Hub, HUB, d.src, Msg::Seen(d.src));
            }
            (Reach::Hub, Who::Member(m), Msg::Forward(to, inner)) => {
                self.hub[m as usize] = d.src;
                let session = matches!(
                    inner,
                    Inner::Data { .. }
                        | Inner::Probe { .. }
                        | Inner::Reply { .. }
                        | Inner::Punch { .. }
                );
                if session && !self.relay {
                    return;
                }
                let dst = self.hub[to as usize];
                self.send(Who::Hub, HUB, dst, Msg::Forward(m, inner));
            }
            (Reach::Member(m), ..) => {
                // Allow one backoff renewal per failure when a direct probe arrives.
                if let Msg::Direct(Inner::Probe { .. }) = d.msg
                    && self.renewed[m] & bit(d.src) == 0
                {
                    self.backoffs[m] &= !bit(d.src);
                    self.renewed[m] |= bit(d.src);
                }
                if let Some(input) = received(m, &d) {
                    self.feed_with(m, input, None, delta);
                    // Safe deletion relies on the timing assumption, so ignore under chaos.
                    if self.chaotic && self.violation == Some(member::DATA_ON_DELETED) {
                        self.violation = None;
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns whether packets from `m` to `r` reach the peer (relay always does).
    pub fn reaches(&self, m: usize, r: Remote) -> bool {
        match r {
            Remote::Direct(a) => self.net.reaches(m, a),
            r => r == Remote::Relay,
        }
    }

    /// Returns whether `r` works symmetrically for `m` (relay always does).
    pub fn works(&self, m: usize, r: Remote) -> bool {
        match r {
            Remote::Direct(a) => self.net.works(m, a),
            r => r == Remote::Relay,
        }
    }

    fn path_due(&self, m: usize) -> bool {
        self.members[m].path.is_some_and(|p| {
            p.want_round()
                || p.round_at().is_some()
                || p.probes().probing != 0
                || p.challenge().is_some()
        }) || self.clock(m, Some(Wake::Path)).path.suspect
    }

    /// Returns whether member `m` has any fast timer due (path, retry, or confirm).
    fn fast_due(&self, m: usize) -> bool {
        self.path_due(m) || self.fast_wake(m, Wake::Retry) || self.fast_wake(m, Wake::Confirm)
    }

    fn wakes_fast(&self, m: usize) -> impl Iterator<Item = Wake> + '_ {
        [Wake::Retry, Wake::Confirm]
            .into_iter()
            .filter(move |&w| self.fast_wake(m, w))
    }

    fn fast_wake(&self, m: usize, w: Wake) -> bool {
        let x = &self.members[m];
        match w {
            Wake::Retry => {
                x.tunnel.attempt().is_some()
                    && !x
                        .tunnel
                        .any_held(|s| x.facts.proven & bit(s) == 0 && x.young & bit(s) != 0)
            }
            _ => x.tunnel.confirm().is_some(),
        }
    }

    fn lighthouse_due(&self, m: usize) -> bool {
        let seen = || self.net.clone().egress(m, HUB);
        self.lighthouse && self.hubbed && seen().is_some_and(|a| a != self.members[m].reflexive)
    }

    fn timer_start(&self, m: usize) -> bool {
        let x = &self.members[m];
        x.wants && x.level != Level::None && x.primary().is_none() && x.tunnel.attempt().is_none()
    }

    fn slow_wakes(&self, m: usize) -> impl Iterator<Item = Wake> + '_ {
        [
            Wake::Keepalive,
            Wake::Dead,
            Wake::Age,
            Wake::Promote,
            Wake::Lighthouse,
        ]
        .into_iter()
        .filter(move |&w| self.slow_due(m, w))
    }

    fn slow_due(&self, m: usize, w: Wake) -> bool {
        let x = &self.members[m];
        let primary = x.primary().is_some();
        match w {
            Wake::Keepalive => primary && x.owe,
            // Dead-peer timeout (15s) fires only after path challenges (3s + 8s),
            // keepalives/lighthouse updates (10s), scripted sends, and an earlier-armed
            // peer timer (`late`) have run.
            Wake::Dead => {
                let y = &self.members[other(m)];
                primary
                    && x.unanswered
                    && !(self.late[m] && y.unanswered && y.primary().is_some())
                    && self.sends == [0, 0]
                    && !x.owe
                    && !y.owe
                    && !self.lighthouse_due(A)
                    && !self.lighthouse_due(B)
                    && x.path.is_none_or(|p| {
                        p.challenge().is_none()
                            && (x.doubted || !matches!(p.remote(), Remote::Direct(_)))
                    })
            }
            Wake::Age => x.young != 0,
            // Only fire Promote when the round would probe a newly unbacked-off address.
            Wake::Promote => {
                primary
                    && x.path.is_some_and(|p| {
                        let expired = p.paths().retry & !self.backoffs[m];
                        let v = x.view(&self.ctx(m));
                        let now = Now {
                            expired,
                            ..Now::default()
                        };
                        p.round_targets(&now, &v) & expired != 0
                    })
            }
            Wake::Lighthouse => self.lighthouse_due(m),
            _ => false,
        }
    }

    /// Formats all due wakes for diagnostic output.
    #[cfg(feature = "check")]
    pub fn due_wakes(&self) -> String {
        let mut t = String::new();
        for m in [A, B] {
            t += &format!(
                " {}: start {} path {} fast {:?} slow {:?};",
                ["A", "B"][m],
                self.timer_start(m),
                self.path_due(m),
                self.wakes_fast(m).collect::<Vec<_>>(),
                self.slow_wakes(m).collect::<Vec<_>>()
            );
        }
        t
    }

    pub fn timers(&self, m: usize) -> Vec<Wake> {
        let mut v = Vec::new();
        self.candidate_timers(m, &mut v);
        // Drop no-op wakes.
        v.retain(|&w| {
            let mut t = self.clone();
            let mut d = StepDelta::default();
            t.wake(m, w, &mut d);
            t.members != self.members || t.flight != self.flight
        });
        v
    }

    fn candidate_timers(&self, m: usize, v: &mut Vec<Wake>) {
        if self.timer_start(m) {
            v.push(Wake::Start);
        }
        if self.path_due(m) {
            v.push(Wake::Path);
        }
        v.extend(self.wakes_fast(m));
        // Slow timers (>= 10s) wait until no fast timers are due on either side.
        if !self.fast_due(A) && !self.fast_due(B) {
            v.extend(self.slow_wakes(m));
        }
    }

    /// Returns state-changing wakes that chaos may fire out of order.
    fn early(&self, m: usize) -> Vec<Wake> {
        let mut v = Vec::new();
        self.candidate_early(m, &mut v);
        v.retain(|&w| {
            let mut t = self.clone();
            let mut d = StepDelta::default();
            t.wake(m, w, &mut d);
            t.members != self.members || t.flight != self.flight
        });
        v
    }

    fn candidate_early(&self, m: usize, v: &mut Vec<Wake>) {
        let x = &self.members[m];
        if x.path.is_some() {
            v.push(Wake::Path);
        }
        if x.tunnel.attempt().is_some() {
            v.push(Wake::Retry);
        }
        if x.tunnel.confirm().is_some() {
            v.push(Wake::Confirm);
        }
        if x.owe {
            v.push(Wake::Keepalive);
        }
        if x.unanswered {
            v.push(Wake::Dead);
        }
        if x.young != 0 {
            v.push(Wake::Age);
        }
    }

    fn wake(&mut self, m: usize, w: Wake, delta: &mut StepDelta) {
        let input = match w {
            Wake::Start => Input::Send,
            Wake::Path => Input::Timer(Timer::Path),
            Wake::Age => {
                self.feed_with(m, Input::Age, None, delta);
                let t = |s: &State| {
                    let t = &s.members[m].tunnel;
                    (t.current(), t.previous(), t.next(), t.attempt().copied())
                };
                let before = t(self);
                self.feed_with(m, Input::Timer(Timer::Session), Some(w), delta);
                if t(self) != before {
                    delta.rescues = delta.rescues.saturating_add(1);
                }
                return;
            }
            Wake::Dead => {
                delta.rescues = delta.rescues.saturating_add(1);
                Input::Timer(Timer::Session)
            }
            Wake::Lighthouse => {
                self.send_from(m, HUB, Msg::Keepalive);
                return;
            }
            Wake::Promote => {
                self.feed_with(m, Input::Traffic, Some(w), delta);
                let retry = self.members[m].path.as_ref().map_or(0, |p| p.paths().retry);
                let input = Input::Timer(Timer::Path);
                self.feed_with(m, input, Some(w), delta);
                self.backoffs[m] |= retry;
                return;
            }
            _ => Input::Timer(Timer::Session),
        };
        self.feed_with(m, input, Some(w), delta);
    }

    fn dies(&self, m: usize) -> bool {
        let p = self.members[m].path;
        p.is_some_and(|p| p.challenge().is_some()) && self.clock(m, Some(Wake::Path)).path.deadline
    }

    pub fn steps(&self) -> Vec<Step> {
        let mut v = Vec::new();
        for (i, d) in self.flight.iter().enumerate() {
            if d.is_some() {
                v.push(Step::Deliver(i));
                if self.losses > 0 {
                    v.push(Step::Lose(i));
                }
                // Race a data packet only while the sender still has more data
                // to send, so the receiver can roam back before a timeout.
                let data = match d {
                    Some(Datagram {
                        from: Who::Member(m),
                        msg: Msg::Direct(Inner::Data { .. }),
                        ..
                    }) => self.sends[*m as usize] > 0,
                    _ => false,
                };
                let late = self.finale.contains(&true);
                if self.races > 0 && data && !late && self.in_flight() < FLIGHT {
                    v.push(Step::Race(i));
                }
            }
        }
        // Under calm scheduling, timers fire only when nothing is in flight.
        if self.in_flight() == 0 {
            for m in [A, B] {
                v.extend(self.timers(m).into_iter().map(|t| Step::Timer(m, t)));
            }
        }
        if self.chaos > 0 {
            for (i, d) in self.flight.iter().enumerate() {
                if d.is_some() {
                    v.push(Step::Again(i));
                }
            }
            for m in [A, B] {
                for w in self.early(m) {
                    if !v.contains(&Step::Timer(m, w)) {
                        v.push(Step::Early(m, w));
                    }
                }
            }
        }
        // Scripted traffic, rekeys, and network changes fire once the tunnel is up.
        let crossing = self.cross.contains(&true);
        for m in [A, B] {
            let x = &self.members[m];
            if x.top().is_some() && x.remote() != Remote::None {
                if self.sends[m] > 0 && !crossing && self.in_flight() < FLIGHT {
                    v.push(Step::Send(m));
                }
                if self.rehome[m] {
                    v.push(Step::Rehome(m));
                }
                if self.deafen[m] {
                    v.push(Step::Deafen(m));
                }
                if self.rekeys[m] > 0 && x.primary().is_some_and(|p| x.young & bit(p) == 0) {
                    v.push(Step::Rekey(m));
                }
            }
        }
        // Moves, crossings, idle expiration, and final liveness sends run once quiescent.
        if v.is_empty() && (self.members[A].top().is_some() || self.lighthouse) {
            if self.move_to.is_some() {
                v.push(Step::Move);
            } else if crossing {
                v.push(Step::Cross);
            } else if self.idle {
                v.push(Step::Idle);
            } else if let Some(m) = [self.first, other(self.first)]
                .into_iter()
                .find(|&m| !self.finale[m])
            {
                v.push(Step::Finale(m));
            }
        }
        v
    }

    fn finish_step(
        &mut self,
        attempts: [Option<crate::tunnel::Attempt>; 2],
        delta: &mut StepDelta,
    ) {
        for m in [A, B] {
            let started = match (attempts[m], self.members[m].tunnel.attempt()) {
                (None, Some(_)) => true,
                (Some(x), Some(y)) => y.tries < x.tries,
                _ => false,
            };
            delta.started[m] = started;
            if self.lighthouse {
                self.started[m] = self.started[m].saturating_add(u8::from(started));
            }
        }
        #[cfg(not(kani))]
        self.settle();
    }

    /// Computes all enabled `(Step, next_state, StepDelta)` transitions in one
    /// pass without re-simulating timer/early wakes after no-op filtering.
    #[cfg(not(kani))]
    pub fn transitions(&self, out: &mut Vec<(Step, State, StepDelta)>) {
        out.clear();
        let attempts = [
            self.members[A].tunnel.attempt().copied(),
            self.members[B].tunnel.attempt().copied(),
        ];
        let push_step = |out: &mut Vec<(Step, State, StepDelta)>, s: Step| {
            let mut t = self.clone();
            let d = t.step(s);
            t.canonicalize();
            out.push((s, t, d));
        };
        let in_flight = self.in_flight();
        for (i, d) in self.flight.iter().enumerate() {
            if d.is_some() {
                push_step(out, Step::Deliver(i));
                if self.losses > 0 {
                    push_step(out, Step::Lose(i));
                }
                let data = match d {
                    Some(Datagram {
                        from: Who::Member(m),
                        msg: Msg::Direct(Inner::Data { .. }),
                        ..
                    }) => self.sends[*m as usize] > 0,
                    _ => false,
                };
                let late = self.finale.contains(&true);
                if self.races > 0 && data && !late && in_flight < FLIGHT {
                    push_step(out, Step::Race(i));
                }
            }
        }
        let mut wakes = Vec::new();
        // Under calm scheduling, timers fire only when nothing is in flight.
        if in_flight == 0 {
            for m in [A, B] {
                wakes.clear();
                self.candidate_timers(m, &mut wakes);
                for &w in &wakes {
                    let mut t = self.clone();
                    let mut d = StepDelta::default();
                    if w == Wake::Path && self.dies(m) {
                        d.deaths = 1;
                    }
                    t.wake(m, w, &mut d);
                    if t.members != self.members || t.flight != self.flight {
                        t.finish_step(attempts, &mut d);
                        t.canonicalize();
                        out.push((Step::Timer(m, w), t, d));
                    }
                }
            }
        }
        if self.chaos > 0 {
            for (i, d) in self.flight.iter().enumerate() {
                if d.is_some() {
                    push_step(out, Step::Again(i));
                }
            }
            for m in [A, B] {
                wakes.clear();
                self.candidate_early(m, &mut wakes);
                for &w in &wakes {
                    if out.iter().any(|(st, _, _)| *st == Step::Timer(m, w)) {
                        continue;
                    }
                    let mut t = self.clone();
                    let mut d = StepDelta::default();
                    if w == Wake::Path && self.dies(m) {
                        d.deaths = 1;
                    }
                    t.wake(m, w, &mut d);
                    if t.members != self.members || t.flight != self.flight {
                        t.chaos -= 1;
                        t.chaotic = true;
                        t.finish_step(attempts, &mut d);
                        t.canonicalize();
                        out.push((Step::Early(m, w), t, d));
                    }
                }
            }
        }
        // Scripted traffic, rekeys, and network changes fire once the tunnel is up.
        let crossing = self.cross.contains(&true);
        for m in [A, B] {
            let x = &self.members[m];
            if x.top().is_some() && x.remote() != Remote::None {
                if self.sends[m] > 0 && !crossing && in_flight < FLIGHT {
                    push_step(out, Step::Send(m));
                }
                if self.rehome[m] {
                    push_step(out, Step::Rehome(m));
                }
                if self.deafen[m] {
                    push_step(out, Step::Deafen(m));
                }
                if self.rekeys[m] > 0 && x.primary().is_some_and(|p| x.young & bit(p) == 0) {
                    push_step(out, Step::Rekey(m));
                }
            }
        }
        // Moves, crossings, idle expiration, and final liveness sends run once quiescent.
        if out.is_empty() && (self.members[A].top().is_some() || self.lighthouse) {
            if self.move_to.is_some() {
                push_step(out, Step::Move);
            } else if crossing {
                push_step(out, Step::Cross);
            } else if self.idle {
                push_step(out, Step::Idle);
            } else if let Some(m) = [self.first, other(self.first)]
                .into_iter()
                .find(|&m| !self.finale[m])
            {
                push_step(out, Step::Finale(m));
            }
        }
    }

    pub fn step(&mut self, s: Step) -> StepDelta {
        let attempts = [
            self.members[A].tunnel.attempt().copied(),
            self.members[B].tunnel.attempt().copied(),
        ];
        let mut delta = StepDelta::default();
        self.act(s, &mut delta);
        self.finish_step(attempts, &mut delta);
        delta
    }

    fn act(&mut self, s: Step, delta: &mut StepDelta) {
        match s {
            Step::Deliver(i) => self.deliver(i, delta),
            Step::Lose(i) => {
                self.flight[i] = None;
                self.sort_flight();
                self.losses -= 1;
            }
            Step::Race(i) => {
                let d = self.flight[i].expect("in flight");
                self.races -= 1;
                self.push(Datagram {
                    src: net::INJECTOR,
                    ..d
                });
            }
            Step::Timer(m, w) => {
                if w == Wake::Path && self.dies(m) {
                    delta.deaths = delta.deaths.saturating_add(1);
                }
                self.wake(m, w, delta);
            }
            Step::Early(m, w) => {
                self.chaos -= 1;
                self.chaotic = true;
                if w == Wake::Path && self.dies(m) {
                    delta.deaths = delta.deaths.saturating_add(1);
                }
                self.wake(m, w, delta);
            }
            Step::Again(i) => {
                self.chaos -= 1;
                self.chaotic = true;
                let d = self.flight[i].expect("in flight");
                self.arrive(d, delta);
            }
            Step::Move => {
                let to = self.move_to.take().expect("a move");
                if self.limited {
                    let leader = (0..2).find(|&m| self.members[m].leads).unwrap_or(A);
                    self.members[leader].ups = clawbula_machines::path::MAX_MOVES as u8;
                }
                self.net.moved(A, to);
                self.feed_with(A, Input::Moved, None, delta);
            }
            Step::Idle => {
                self.idle = false;
                self.net.forget_holes();
                self.feed_with(A, Input::Resume, None, delta);
            }
            Step::Send(m) => {
                self.sends[m] -= 1;
                self.feed_with(m, Input::Send, None, delta);
            }
            Step::Rehome(m) => {
                self.rehome[m] = false;
                self.net.rehome(m);
            }
            Step::Cross => {
                for m in [A, B] {
                    self.net.crossed[m] |= self.cross[m];
                }
                self.cross = [false; 2];
            }
            Step::Deafen(m) => {
                self.deafen[m] = false;
                self.net.deaf[m] = true;
            }
            Step::Rekey(m) => {
                self.rekeys[m] -= 1;
                self.feed_with(m, Input::Rekey, None, delta);
            }
            Step::Finale(m) => {
                self.finale[m] = true;
                self.feed_with(m, Input::Send, None, delta);
            }
        }
    }

    /// Returns true when no further steps are enabled (quiescent).
    pub fn settled(&self) -> bool {
        self.steps().is_empty()
    }
}
