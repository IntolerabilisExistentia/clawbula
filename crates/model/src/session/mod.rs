//! Stateright model of two nodes and their sessions for checking [`Tunnel`].
//!
//! Each node runs the real `Tunnel` state machine while the model simulates
//! data-path timer stamps, responder `Msg1` replay checks (accepting a newer
//! timestamp, or retrying `Msg2` for the currently answered waiting session),
//! and the network. Because `Msg1` authenticates its sender via Noise IK, no
//! third party can forge sessions:
//!
//! - Handshake messages (`Msg1`, `Msg2`) and session packets (data, test
//!   request, test reply) may be reordered, dropped, or duplicated within
//!   configured budgets. Under [`Config::timely`], packets arrive before
//!   logical time advances; otherwise they may be delayed up to `UNTIMED_DELAY`.
//! - Either node may restart, clearing its state while its wall clock continues.
//! - Wall clocks may differ by a fixed offset ([`Config::clocks`]).
//! - Full bidirectional link outages may occur, during which either side's
//!   path machine may report `NoPath`.
//! - Application sends (queued behind a handshake if no live primary exists)
//!   and time-based rekey triggers occur within the initial window.
//! - Logical time advances to the next machine wake-up or packet arrival deadline.
//!
//! Checked properties (see [`SessionModel::properties`]; safe deletion,
//! delivery, no storm, progress, and bounded traffic apply only under the
//! timing assumption because arbitrarily delayed packets can find expired
//! sessions or trigger dead-peer timers):
//!
//! 1. Invariants: `Tunnel::check_invariants` holds and published indexes
//!    (pending rounds, installed sessions, primary) match the machine.
//! 2. Safe deletion: without restarts, no data packet arrives at a node that
//!    already deleted its session, except when evicted as the previous session
//!    during a switch.
//! 3. Agreement and fresh primary: at the end, both sides send on the same
//!    mutually held session (or neither holds a session if idle tunnels
//!    expired); under the timing assumption, a node never picks a primary
//!    unknown to the peer once it has proven a shared session.
//! 4. Delivery: without packet loss, each side's final packet arrives; without
//!    restarts or outages as well, every sent packet arrives.
//! 5. No storm: after the last disturbance, each side completes at most
//!    `CALM_HANDSHAKES` handshakes plus one per dropped packet.
//! 6. Progress: every timely run settles within [`Config::horizon`].
//! 7. Bounded traffic: each attempt sends at most `retries` `Msg1` packets,
//!    and packets in flight stay bounded under the timing assumption.
//!
//! A run reaches the end when all budgets are spent, the link is up, nothing
//! is in flight, no handshake attempt or confirmation is active, no dead-peer
//! timer is armed, and no wake-up is due at the current instant.

pub mod scenarios;

use std::collections::BTreeMap;
use std::fmt;
use std::process::ExitCode;
use std::time::Duration;

use clawbula_machines::Instant;
use clawbula_machines::types::Now;

use clawbula_core::check::path::{SIDES, other};
use clawbula_core::check::session::{CALM_HANDSHAKES, SessionCheck};
use clawbula_core::node::timers::{self, Plain, Stamps};
use clawbula_core::node::tunnel::{
    Action, Answer, Built, End, Env, Event, Message1, Order, Timing, Tunnel, View, Why, message1,
};
use stateright::{Model, Property};

use crate::{Checked, IDLE_STEP, at, max_delay, since, stamp_at};

pub use clawbula_core::node::tunnel::Mutant;

const A: usize = 0;
const B: usize = 1;

/// Maximum allowed packets in flight under the timing assumption.
const MAX_FLIGHT: usize = 12;
/// Logical time window within which initial sends and disturbances occur.
const WINDOW: Duration = Duration::from_secs(20);

/// Synthetic static key for side `x`, used to break crossing-handshake ties.
fn key(x: usize) -> [u8; 32] {
    [x as u8 + 1; 32]
}

/// Session state machine specialized for [`crate::ModelTypes`].
pub type Machine = Tunnel<crate::ModelTypes>;

#[derive(Clone, Debug)]
pub struct Config {
    pub name: &'static str,
    pub sends: [u8; 2],
    pub late: [u8; 2],
    pub losses: u8,
    pub dups: u8,
    pub restarts: [u8; 2],
    /// Number of link outages and per-side `NoPath` reports allowed during outages.
    pub cuts: u8,
    pub no_path: [u8; 2],
    pub rekeys: [u8; 2],
    /// Constant wall-clock offset per node ahead of model time, in milliseconds.
    pub clocks: [u64; 2],
    pub lifetime: Duration,
    pub timely: bool,
    pub horizon: Duration,
    pub mutants: Vec<Mutant>,
}

impl Config {
    fn timing(&self) -> Timing {
        Timing::new(Duration::from_millis(100), 10)
    }

    fn max_delay(&self) -> Duration {
        max_delay(self.timely, Duration::ZERO)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Application data carrying its packet ID.
    Data(u8),
    Test,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Payload {
    Msg1 { round: u8, time: u64 },
    Msg2 { round: u8, id: u8 },
    Session { id: u8, kind: Kind },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Packet {
    /// Latest delivery time.
    pub due: Duration,
    pub to: u8,
    pub payload: Payload,
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = ["a", "b"];
        let (from, to) = (n[1 - self.to as usize], n[self.to as usize]);
        match self.payload {
            Payload::Msg1 { round, .. } => write!(f, "Msg1 r{round} {from} -> {to}"),
            Payload::Msg2 { round, id } => write!(f, "Msg2 r{round} s{id} {from} -> {to}"),
            Payload::Session { id, kind } => write!(f, "{kind:?} on s{id} {from} -> {to}"),
        }
    }
}

/// Shared metadata for a handshake round or session ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Facts {
    /// Initiator's `Msg1` replay timestamp.
    pub stamp: u64,
    pub initiator: u8,
    /// Round ID (for a session, the round it answered).
    pub round: u8,
}

/// Per-node state for an installed session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Local {
    pub created: Duration,
    pub rx: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    pub m: Machine,
    pub stamps: Stamps<Plain>,
    /// Data-path session table.
    pub have: BTreeMap<u8, Local>,
    /// Highest accepted peer `Msg1` timestamp for replay filtering.
    pub replay: Option<u64>,
    /// Published tables mirrored from machine actions: pending rounds,
    /// installed sessions, and primary session.
    pub pending: Vec<u8>,
    pub installed: Vec<u8>,
    pub primary: Option<u8>,
    /// Last locally generated `Msg1` replay timestamp (cleared on restart).
    pub hs_time: u64,
    pub sends: u8,
    pub late: u8,
    /// Counters for handshake attempts started and `Msg1` sends (excluding retries).
    pub attempts: u8,
    pub tries: u8,
    /// Top session published by `Action::Top`.
    pub top: Option<u8>,
}

impl Node {
    fn new(timing: Timing, sends: u8, late: u8, hs_time: u64) -> Node {
        Node {
            m: Machine::new(timing),
            stamps: Stamps::default(),
            have: BTreeMap::new(),
            replay: None,
            pending: Vec::new(),
            installed: Vec::new(),
            primary: None,
            hs_time,
            sends,
            late,
            attempts: 0,
            tries: 0,
            top: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub now: Duration,
    pub nodes: [Node; 2],
    /// Shared ID table for both handshake rounds and sessions.
    pub ids: Vec<Facts>,
    pub flight: Vec<Packet>,
    pub link: bool,
    pub losses: u8,
    pub dups: u8,
    pub restarts: [u8; 2],
    pub cuts: u8,
    pub no_path: [u8; 2],
    pub rekeys: [u8; 2],
    pub next_pid: u8,
    /// Ghost flags recording whether a packet was lost, the link was disturbed,
    /// or either node restarted.
    pub lost: bool,
    pub broken: bool,
    pub restarted: bool,
    pub violation: Option<&'static str>,
    pub check: SessionCheck<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Deliver(usize),
    Lose(usize),
    Dup(usize),
    Send(usize),
    Late(usize),
    Restart(usize),
    Cut,
    Heal,
    NoPath(usize),
    Rekey(usize),
    Wake(usize),
    Advance,
}

struct NodeView<'a> {
    cfg: &'a Config,
    s: &'a State,
    x: usize,
}

impl View<crate::ModelTypes> for NodeView<'_> {
    fn index(&self, s: &u8) -> u32 {
        *s as u32
    }
    fn initiator(&self, s: &u8) -> bool {
        self.s.ids[*s as usize].initiator as usize == self.x
    }
    fn created(&self, s: &u8) -> Instant {
        at(self.local(s).created)
    }
    fn last_rx(&self, s: &u8) -> Option<Instant> {
        self.local(s).rx.map(at)
    }
    fn expires(&self, s: &u8) -> Option<Instant> {
        Some(at(self.local(s).created + self.cfg.lifetime))
    }
    fn spent(&self, _s: &u8) -> bool {
        false
    }
    fn invalid(&self, _s: &u8) -> Option<&'static str> {
        None
    }
    fn counter_rekey(&self, _s: &u8) -> bool {
        false
    }
    fn dead_since(&self) -> Option<Instant> {
        stamp_at(self.stamps().dead_since())
    }
    fn keepalive_since(&self) -> Option<Instant> {
        stamp_at(self.stamps().keepalive_since())
    }
    fn last_tx(&self) -> Option<Instant> {
        stamp_at(self.stamps().last_tx())
    }
    fn last_peer_rx(&self) -> Option<Instant> {
        stamp_at(self.stamps().last_rx())
    }
    fn mutant(&self, m: Mutant) -> bool {
        self.cfg.mutants.contains(&m)
    }
}

impl NodeView<'_> {
    fn local(&self, s: &u8) -> Local {
        self.s.nodes[self.x].have[s]
    }
    fn stamps(&self) -> &Stamps<Plain> {
        &self.s.nodes[self.x].stamps
    }
}

/// Allocates handshake round IDs and monotonic wall-clock replay timestamps.
struct NodeEnv {
    x: u8,
    next: u8,
    ms: u64,
    hs_time: u64,
    made: Vec<Facts>,
}

impl Env for NodeEnv {
    fn jitter(&mut self, d: Duration, _frac: f64) -> Duration {
        d
    }
}

impl NodeEnv {
    fn round(&mut self) -> Option<Built<crate::ModelTypes>> {
        let id = self.next;
        self.next = self.next.checked_add(1)?;
        self.hs_time = self.ms.max(self.hs_time + 1);
        self.made.push(Facts {
            stamp: self.hs_time,
            initiator: self.x,
            round: id,
        });
        let order = Order {
            time: self.hs_time,
            initiator: key(self.x as usize),
        };
        Some(Built {
            index: id as u32,
            order: Some(order),
            payload: (),
        })
    }
}

pub struct SessionModel {
    pub cfg: Config,
}

impl SessionModel {
    fn feed(&self, s: &mut State, x: usize, ev: Event<crate::ModelTypes>) {
        let now = at(s.now);
        let mut m = s.nodes[x].m.clone();
        let mut env = NodeEnv {
            x: x as u8,
            next: s.ids.len() as u8,
            ms: s.now.as_millis() as u64 + self.cfg.clocks[x],
            hs_time: s.nodes[x].hs_time,
            made: Vec::new(),
        };
        let mut out = Vec::new();
        {
            let v = NodeView {
                cfg: &self.cfg,
                s,
                x,
            };
            m.handle(&mut Now(now), ev, &v, &mut env, &mut out);
            // Build requested rounds synchronously, matching node behavior.
            let mut i = 0;
            while i < out.len() {
                if let Action::Build { tries } = out[i] {
                    let round = env.round();
                    let mut more = Vec::new();
                    m.handle(
                        &mut Now(now),
                        Event::Built { tries, round },
                        &v,
                        &mut env,
                        &mut more,
                    );
                    out.splice(i..=i, more);
                } else {
                    i += 1;
                }
            }
        }
        s.ids.extend(env.made);
        s.nodes[x].hs_time = env.hs_time;
        s.nodes[x].m = m;
        for a in out {
            self.apply(s, x, a);
        }
        let v = NodeView {
            cfg: &self.cfg,
            s,
            x,
        };
        let n = &s.nodes[x];
        if let Err(e) = n.m.check_invariants(&Now(now), &v) {
            eprintln!("invariant: {e}");
            s.violation.get_or_insert("invariants");
            return;
        }
        let rounds: Vec<u8> = n.m.open_round().map(|r| r as u8).into_iter().collect();
        let mut pending = n.pending.clone();
        pending.sort();
        let mut want = rounds.clone();
        want.sort();
        let mut sessions: Vec<u8> = n.m.sessions().copied().collect();
        sessions.sort();
        let mut installed = n.installed.clone();
        installed.sort();
        let primary = n.m.primary(&Now(now), &v).copied();
        if pending != want || sessions != installed || primary != n.primary {
            s.violation.get_or_insert("invariants");
        }
    }

    fn apply(&self, s: &mut State, x: usize, a: Action<crate::ModelTypes>) {
        let n = &mut s.nodes[x];
        match a {
            // Already handled synchronously in `feed`.
            Action::Build { .. } => {}
            Action::Top(t) => n.top = t,
            Action::Send { round, .. } => {
                n.tries = n.tries.saturating_add(1);
                let time = s.ids[round as usize].stamp;
                self.push(
                    s,
                    other(x),
                    Payload::Msg1 {
                        round: round as u8,
                        time,
                    },
                );
            }
            Action::Opened(r) => n.pending.push(r as u8),
            Action::Shut(r) => n.pending.retain(|p| *p as u32 != r),
            Action::Rekeying { .. } => n.attempts += 1,
            Action::Done {
                payload, on, end, ..
            } => {
                if let (Some(id), End::Completed | End::Superseded) = (on, end) {
                    for pid in payload {
                        self.send_on(s, x, id, Kind::Data(pid));
                    }
                }
            }
            Action::Installed(id) => {
                n.installed.push(id);
                let created = n.have.get(&id).map_or(s.now, |l| l.created);
                s.check.installed(x, id, at(created + self.cfg.lifetime));
                if s.ids[id as usize].initiator as usize == x {
                    let allowed = self.allowed(s);
                    s.check.handshake(x, allowed);
                }
            }
            Action::Removed { s: id, why } => {
                n.installed.retain(|i| *i != id);
                n.have.remove(&id);
                s.check.removed(x, &id, why == Why::Evicted);
            }
            Action::Primary(p) => {
                n.primary = p;
                s.check.primary(x, p);
            }

            Action::Test(id) => self.send_on(s, x, id, Kind::Test),
            Action::Keepalive(id) => self.send_on(s, x, id, Kind::Reply),
            Action::Dead { disarm } => {
                if disarm {
                    n.stamps.reset_dead();
                }
                n.stamps.mark_dead(timers::stamp(s.now));
            }
            // No session remains alive, so reset the dead-peer timer for the next session.
            Action::Down { .. } => n.stamps.reset_dead(),
        }
    }

    fn push(&self, s: &mut State, to: usize, payload: Payload) {
        if !s.link {
            return;
        }
        s.flight.push(Packet {
            due: s.now + self.cfg.max_delay(),
            to: to as u8,
            payload,
        });
        s.flight.sort();
    }

    fn send_on(&self, s: &mut State, x: usize, id: u8, kind: Kind) {
        let n = &s.nodes[x];
        let Some(l) = n.have.get(&id) else { return };
        if s.now >= l.created + self.cfg.lifetime {
            return;
        }
        let data = kind != Kind::Reply;
        n.stamps.sent(timers::stamp(s.now), data);
        self.push(s, other(x), Payload::Session { id, kind });
    }

    /// Sends application data on the live primary session, or queues it behind
    /// a handshake attempt.
    fn send(&self, s: &mut State, x: usize) {
        let pid = s.next_pid;
        s.next_pid += 1;
        s.check.app_sent(x, pid as u32);
        let live = s.nodes[x].primary.filter(|p| {
            s.nodes[x]
                .have
                .get(p)
                .is_some_and(|l| s.now < l.created + self.cfg.lifetime)
        });
        if let Some(p) = live {
            self.send_on(s, x, p, Kind::Data(pid));
            return;
        }
        let attempting = s.nodes[x].m.attempting();
        self.feed(s, x, Event::Want);
        if !attempting && s.nodes[x].m.attempting() {
            s.nodes[x].attempts += 1;
        }
        if let Some(q) = s.nodes[x].m.attempt_payload() {
            q.push(pid);
        }
    }

    fn deliver(&self, s: &mut State, i: usize) {
        let p = s.flight.remove(i);
        let y = p.to as usize;
        let x = other(y);
        match p.payload {
            Payload::Msg1 { round, time } => {
                let n = &s.nodes[y];
                // Accept only a newer Msg1 timestamp than previously accepted,
                // or a retry of the currently waiting session.
                if n.replay.is_some_and(|r| time < r) {
                    return;
                }
                let copy = n.replay == Some(time);
                let waiting =
                    n.m.answered()
                        .copied()
                        .filter(|&id| s.ids[id as usize].round == round);
                let order = Order {
                    time,
                    initiator: key(x),
                };
                let v = NodeView {
                    cfg: &self.cfg,
                    s,
                    x: y,
                };
                let ours_wins = !s.nodes[y].m.answers(order, &v);
                match message1(copy, waiting.is_some(), ours_wins) {
                    Message1::Replayed => return,
                    Message1::Again => {
                        let id = waiting.expect("a waiting session");
                        self.push(s, x, Payload::Msg2 { round, id });
                        return;
                    }
                    Message1::Crossed => {
                        s.nodes[y].replay = Some(time);
                        return;
                    }
                    Message1::Answer => s.nodes[y].replay = Some(time),
                }
                let id = s.ids.len() as u8;
                s.ids.push(Facts {
                    stamp: time,
                    initiator: x as u8,
                    round,
                });
                let n = &mut s.nodes[y];
                n.have.insert(
                    id,
                    Local {
                        created: s.now,
                        rx: None,
                    },
                );
                self.feed(s, y, Event::Answered(id));
                self.push(s, x, Payload::Msg2 { round, id });
            }
            Payload::Msg2 { round, id } => {
                if !s.nodes[y].pending.contains(&round) {
                    return;
                }
                s.nodes[y].have.insert(
                    id,
                    Local {
                        created: s.now,
                        rx: None,
                    },
                );
                self.feed(
                    s,
                    y,
                    Event::Completed {
                        round: round as u32,
                        answer: Answer::Peer(id),
                    },
                );
                if !s.nodes[y].m.sessions().any(|i| *i == id) {
                    s.nodes[y].have.remove(&id);
                }
            }
            Payload::Session { id, kind } => {
                if matches!(kind, Kind::Data(_)) {
                    let judge = !s.restarted && self.cfg.timely;
                    s.check.data_arrived(at(s.now), x, &id, judge);
                }
                let alive = s.nodes[y]
                    .have
                    .get(&id)
                    .is_some_and(|l| s.now < l.created + self.cfg.lifetime);
                if !alive {
                    return;
                }
                let n = &mut s.nodes[y];
                n.stamps
                    .received(timers::stamp(s.now), kind != Kind::Reply, true);
                let l = n.have.get_mut(&id).expect("alive");
                let first = l.rx.is_none();
                l.rx = Some(s.now);
                if first {
                    self.feed(s, y, Event::FirstRx(id as u32));
                }
                match kind {
                    Kind::Data(pid) => s.check.app_delivered(pid as u32),
                    // Reply on the current primary session when available.
                    Kind::Test => {
                        let on = s.nodes[y].primary.unwrap_or(id);
                        self.send_on(s, y, on, Kind::Reply)
                    }
                    Kind::Reply => {}
                }
            }
        }
    }

    /// True when the link is up, nothing is in flight, no handshake or
    /// confirmation is active, no dead-peer timer is armed, and timestamps
    /// have advanced past the last send/receive millisecond (since peer timers
    /// treat packets in the same millisecond as answering each other).
    fn settled(&self, s: &State) -> bool {
        let t = timers::stamp(s.now);
        s.flight.is_empty()
            && s.link
            && SIDES.iter().all(|&x| {
                let n = &s.nodes[x];
                !n.m.attempting()
                    && !n.m.confirming()
                    && n.stamps.dead_since().is_none()
                    && n.stamps.last_rx().is_none_or(|r| r < t)
                    && n.stamps.last_tx().is_none_or(|r| r < t)
            })
    }

    fn disturbances_left(&self, s: &State) -> bool {
        s.restarts.iter().any(|&r| r > 0)
            || s.cuts > 0
            || !s.link
            || s.rekeys.iter().any(|&r| r > 0)
    }

    fn quiet(&self, s: &State) -> bool {
        !self.disturbances_left(s)
            && SIDES
                .iter()
                .all(|&x| s.nodes[x].sends == 0 && s.nodes[x].late == 0)
            && self.settled(s)
    }

    /// True when quiet and neither machine has a wake-up due at `s.now`.
    fn ended(&self, s: &State) -> bool {
        self.quiet(s)
            && SIDES
                .iter()
                .all(|&x| s.nodes[x].m.next_wake().is_none_or(|w| since(w) > s.now))
    }

    fn calm(&self, s: &mut State) {
        s.broken = true;
        s.check.disturbed();
    }

    /// Maximum handshakes a side may complete since the last disturbance
    /// (each dropped packet may trigger one additional dead-peer rehandshake).
    fn allowed(&self, s: &State) -> Option<u32> {
        let lost = (self.cfg.losses - s.losses) as u32;
        self.cfg.timely.then_some(CALM_HANDSHAKES + lost)
    }

    fn earliest_wake(&self, s: &State) -> Option<Duration> {
        SIDES
            .iter()
            .filter_map(|&x| s.nodes[x].m.next_wake().map(since))
            .min()
    }
}

impl Model for SessionModel {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        let c = &self.cfg;
        let t = c.timing();
        vec![State {
            now: Duration::ZERO,
            nodes: [
                Node::new(t, c.sends[A], c.late[A], 0),
                Node::new(t, c.sends[B], c.late[B], 0),
            ],
            ids: Vec::new(),
            flight: Vec::new(),
            link: true,
            losses: c.losses,
            dups: c.dups,
            restarts: c.restarts,
            cuts: c.cuts,
            no_path: c.no_path,
            rekeys: c.rekeys,
            next_pid: 0,
            lost: false,
            broken: false,
            restarted: false,
            violation: None,
            check: SessionCheck::default(),
        }]
    }

    fn actions(&self, s: &State, out: &mut Vec<Step>) {
        if s.violation.is_some() || s.check.violation.is_some() {
            return;
        }
        let mut seen = Vec::new();
        for (i, p) in s.flight.iter().enumerate() {
            if seen.contains(p) {
                continue;
            }
            seen.push(*p);
            out.push(Step::Deliver(i));
            if s.losses > 0 {
                out.push(Step::Lose(i));
            }
            if s.dups > 0 {
                out.push(Step::Dup(i));
            }
        }
        let wake_due = SIDES
            .iter()
            .filter(|&&x| s.nodes[x].m.next_wake().is_some_and(|w| since(w) <= s.now))
            .copied()
            .collect::<Vec<_>>();
        for &x in &wake_due {
            out.push(Step::Wake(x));
        }
        let settled = self.settled(s);
        for x in SIDES {
            let n = &s.nodes[x];
            if n.sends > 0 {
                out.push(Step::Send(x));
            }
            if n.late > 0
                && n.sends == 0
                && s.nodes[other(x)].sends == 0
                && !self.disturbances_left(s)
                && settled
            {
                out.push(Step::Late(x));
            }
            if s.restarts[x] > 0 {
                out.push(Step::Restart(x));
            }
            if !s.link && s.no_path[x] > 0 && n.primary.is_some() {
                out.push(Step::NoPath(x));
            }
            if s.rekeys[x] > 0
                && n.primary
                    .is_some_and(|p| s.ids[p as usize].initiator as usize == x)
            {
                out.push(Step::Rekey(x));
            }
        }
        if s.cuts > 0 && s.link {
            out.push(Step::Cut);
        }
        if !s.link {
            out.push(Step::Heal);
        }
        // Only advance time once due wake-ups, due packets, and ready late
        // sends have fired, and keep initial budgets within `WINDOW`.
        let late_now = out.iter().any(|a| matches!(a, Step::Late(_)));
        let budgets = SIDES.iter().any(|&x| s.nodes[x].sends > 0) || self.disturbances_left(s);
        if wake_due.is_empty()
            && !late_now
            && !(budgets && s.now >= WINDOW)
            && s.now < self.cfg.horizon
            && !s.flight.iter().any(|p| p.due <= s.now)
        {
            out.push(Step::Advance);
        }
    }

    fn next_state(&self, last: &State, step: Step) -> Option<State> {
        let mut s = last.clone();
        match step {
            Step::Deliver(i) => self.deliver(&mut s, i),
            Step::Lose(i) => {
                s.flight.remove(i);
                s.losses -= 1;
                s.lost = true;
            }
            Step::Dup(i) => {
                let p = s.flight[i];
                s.flight.push(p);
                s.flight.sort();
                s.dups -= 1;
            }
            Step::Send(x) => {
                s.nodes[x].sends -= 1;
                self.send(&mut s, x);
            }
            Step::Late(x) => {
                s.nodes[x].late -= 1;
                self.send(&mut s, x);
            }
            Step::Restart(x) => {
                s.restarts[x] -= 1;
                s.restarted = true;
                self.calm(&mut s);
                let n = &s.nodes[x];
                let fresh = Node::new(self.cfg.timing(), n.sends, n.late, 0);
                s.nodes[x] = fresh;
                s.check.restarted(x);
            }
            Step::Cut => {
                s.cuts -= 1;
                s.link = false;
                s.flight.clear();
                self.calm(&mut s);
            }
            Step::Heal => {
                s.link = true;
                self.calm(&mut s);
            }
            Step::NoPath(x) => {
                s.no_path[x] -= 1;
                self.feed(&mut s, x, Event::NoPath);
            }
            Step::Rekey(x) => {
                s.rekeys[x] -= 1;
                self.calm(&mut s);
                if let Some(p) = s.nodes[x].primary {
                    self.feed(
                        &mut s,
                        x,
                        Event::Rekey {
                            index: p as u32,
                            why: Why::Age,
                        },
                    );
                }
            }
            Step::Wake(x) => self.feed(&mut s, x, Event::Tick),
            Step::Advance => {
                let mut t = (s.now + IDLE_STEP).min(self.cfg.horizon);
                if let Some(w) = self.earliest_wake(&s) {
                    t = t.min(w);
                }
                if let Some(d) = s.flight.iter().map(|p| p.due).min() {
                    t = t.min(d);
                }
                s.now = t.max(s.now + Duration::from_millis(1));
            }
        }
        if self.ended(&s) {
            // Idle tunnels are not kept alive; both sides may have created a
            // session up to `max_delay` apart.
            s.check.agreement(at(s.now), self.cfg.max_delay());
            // Dropped packets are not retransmitted at this layer.
            if self.cfg.timely && !s.lost {
                s.check.delivery(s.broken);
            }
            // Both sides must agree on `top` so remote roaming tracks the same session.
            if !s.restarted
                && SIDES.iter().all(|&x| s.nodes[x].top.is_some())
                && s.nodes[A].top != s.nodes[B].top
            {
                s.violation.get_or_insert("top agreement");
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("invariants", |_, s: &State| {
                s.violation != Some("invariants")
            }),
            Property::always("top agreement", |_, s: &State| {
                s.violation != Some("top agreement")
            }),
            Property::always("safe deletion", |_, s: &State| holds(s, "safe deletion")),
            Property::always("agreement", |_, s: &State| holds(s, "agreement")),
            Property::always("delivery", |_, s: &State| holds(s, "delivery")),
            Property::always("no storm", |_, s: &State| holds(s, "no storm")),
            // A side that has proven a shared session must not pick a primary
            // session that the peer does not have.
            Property::always("fresh primary", |m: &SessionModel, s: &State| {
                !m.cfg.timely
                    || !SIDES.iter().any(|&x| {
                        let (n, p) = (&s.nodes[x], &s.nodes[other(x)]);
                        n.primary.is_some_and(|q| !p.have.contains_key(&q))
                            && n.have
                                .iter()
                                .any(|(id, l)| l.rx.is_some() && p.have.contains_key(id))
                    })
            }),
            Property::always("progress", |m: &SessionModel, s: &State| {
                !m.cfg.timely || s.now < m.cfg.horizon || m.quiet(s)
            }),
            Property::always("bounded traffic", |m: &SessionModel, s: &State| {
                // Each attempt must stop after its configured retry count, even during an outage.
                let retries = u32::from(m.cfg.timing().retries());
                let tries = SIDES.iter().all(|&x| {
                    let n = &s.nodes[x];
                    n.tries as u32 <= n.attempts as u32 * retries
                });
                tries && (!m.cfg.timely || s.flight.len() <= MAX_FLIGHT)
            }),
        ]
    }

    fn within_boundary(&self, s: &State) -> bool {
        s.now <= self.cfg.horizon
    }
}

fn holds(s: &State, property: &str) -> bool {
    s.check
        .violation
        .as_ref()
        .is_none_or(|v| v.property() != property)
}

impl Checked for SessionModel {
    type Config = Config;

    fn new(cfg: Config) -> SessionModel {
        SessionModel { cfg }
    }

    fn now(s: &State) -> Duration {
        s.now
    }

    fn what(&self, s: &State, step: Step) -> String {
        match step {
            Step::Deliver(i) | Step::Lose(i) | Step::Dup(i) => {
                format!("{step:?}: {}", s.flight[i])
            }
            _ => format!("{step:?}"),
        }
    }

    fn describe(&self, s: &State) -> String {
        let mut o = String::new();
        for x in SIDES {
            let n = &s.nodes[x];
            let sess: Vec<String> = n
                .have
                .iter()
                .map(|(id, l)| {
                    let f = s.ids[*id as usize];
                    format!(
                        "s{id}({}{}{})",
                        if f.initiator as usize == x {
                            "ours"
                        } else {
                            "theirs"
                        },
                        if l.rx.is_some() { ", rx" } else { "" },
                        if n.primary == Some(*id) {
                            ", primary"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            o += &format!(
                "  {}: sessions [{}] attempt {:?} pending {:?} dead_since {:?}\n",
                ["a", "b"][x],
                sess.join(" "),
                n.m.attempt_progress().map(|(t, _, r)| (t, r)),
                n.pending,
                n.stamps.dead_since(),
            );
        }
        if !s.link {
            o += "  path cut\n";
        }
        for p in &s.flight {
            o += &format!("  in flight: {p}\n");
        }
        if let Some(v) = s.violation {
            o += &format!("  VIOLATION {v}\n");
        }
        o
    }
}

impl_cfg!(Config, SessionModel, Mutant);

const USAGE: &str = "\
usage: model session [check] [SCENARIO...] [--timely | --untimed]
                   [--dfs | --random SEED] [--seeds N] [--states N] [--depth N]
                   [--threads N]
       model session serve SCENARIO [--untimed] [--addr HOST:PORT]
       model session list

check (the default) runs the session machine of clawbula-machines (Tunnel in
machines/src/tunnel.rs) on two nodes in every scenario (or the named ones), with and
without the timing assumption, and every mutant, which it must catch.
Under the timing assumption complete depth-first searches; without it random
walks from --seeds seeds (4) and a depth-first search bounded at depth 80,
each within --states (default 2000000).";

pub fn main(args: &[String]) -> ExitCode {
    crate::cli(
        args,
        USAGE,
        80,
        2_000_000,
        crate::runs(scenarios::all(), scenarios::mutants()),
    )
}
