//! Stateright model of two endpoints and a relay for checking the stateless
//! relay rules ([`forward`], [`notice`], [`accept`], and [`pick`]).
//!
//! Nodes invoke the real relay decision functions while the model simulates
//! hop sessions with generations, endpoint relay lists and holds, per-sender
//! forwarding budgets, notice rate-limiting, and the network:
//!
//! - Relayed packets and unreachable notices on hops `a-R` and `R-b` may be
//!   reordered, dropped, or duplicated (duplicates are dropped as replays).
//!   With [`Config::timely`] enabled, packets arrive before logical time
//!   advances.
//! - Hop sessions can be torn down by relay/endpoint restarts or tunnel drops
//!   and rebuilt with a new generation, invalidating packets from old sessions.
//!   Endpoint restarts also rotate the inner `a-b` session generation.
//! - Endpoint NAT rebinds leave `R` unable to reach that endpoint until the
//!   endpoint sends to `R` and `R` follows the new mapping.
//! - A malicious endpoint can send relayed packets to arbitrary targets, flood
//!   `R`, or inject relayed packets over a direct session. A malicious relay
//!   can forge sender stamps and inject false unreachable notices.
//!
//! Checked properties (see [`RelayModel::properties`]):
//!
//! 1. Authenticity: an endpoint accepts a relayed packet only from an allowed
//!    relay and only when the stamped sender matches the inner session peer.
//! 2. No foreign effects: `R` stamps only the incoming hop's peer, forwards
//!    only to peers with a working direct hop, and initiates handshakes only
//!    to addresses inside its configured networks.
//! 3. Bounded traffic: at most one outbound packet per inbound packet, within
//!    the per-sender budget per second and one notice per gap per hop session.
//! 4. Delivery (timely, undisturbed): every relayed packet sent while both
//!    hops are healthy is delivered.
//! 5. Unreachability (timely, no loss, honest relay): unforwardable packets
//!    produce a notice (unless rate-limited), and an endpoint holding an active
//!    notice leaves the relay unless another usable relay exists.
//! 6. Progress (timely).

use std::fmt;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use clawbula_core::check::relay::RelayCheck;
use clawbula_core::node::relay::{
    Forward, ForwardView, HOLD, NOTICE_GAP, Reach, accept, forward, notice, pick,
};
use stateright::{Model, Property};

use crate::{Checked, at};

pub use clawbula_core::node::relay::Mutant;

pub mod scenarios;

const A: usize = 0;
const R: usize = 1;
const B: usize = 2;
const ENDS: [usize; 2] = [A, B];

/// Per-sender forwarding budget per second.
const BUDGET: u8 = 2;
const STEP: Duration = Duration::from_millis(250);
/// Maximum allowed packets in flight under the timing assumption.
const MAX_FLIGHT: usize = 12;

fn addr(n: usize) -> IpAddr {
    ["10.0.0.1", "10.0.0.50", "10.0.0.2"][n].parse().unwrap()
}

/// In-network peer address that `R` has no session with.
fn phantom() -> IpAddr {
    "10.0.0.66".parse().unwrap()
}

/// Address outside `R`'s configured networks.
fn outsider() -> IpAddr {
    "192.168.9.9".parse().unwrap()
}

fn node_of(a: IpAddr) -> Option<usize> {
    [A, R, B].into_iter().find(|&n| addr(n) == a)
}

fn other(x: usize) -> usize {
    if x == A { B } else { A }
}

fn k(x: usize) -> usize {
    x / 2
}

fn in_networks(a: IpAddr) -> bool {
    matches!(a, IpAddr::V4(v) if v.octets()[0] == 10)
}

#[derive(Clone, Debug)]
pub struct Config {
    pub name: &'static str,
    pub sends: [u8; 2],
    pub losses: u8,
    pub dups: u8,
    pub relay_restarts: u8,
    pub end_restarts: [u8; 2],
    /// Number of times each hop tunnel may drop and be rebuilt.
    pub drops: [u8; 2],
    pub moves: [u8; 2],
    /// Initial up/down state of each hop (`[a-R, R-b]`).
    pub hops: [bool; 2],
    pub liar: Option<usize>,
    pub lies: u8,
    /// Number of relayed packets sent at once in a liar flood (`0` disables floods).
    pub flood: u8,
    pub timely: bool,
    pub horizon: Duration,
    pub mutants: Vec<Mutant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Payload {
    /// Relayed packet carrying the address header field, the true inner sender,
    /// inner session generation, and packet sequence ID.
    Data {
        field: IpAddr,
        origin: u8,
        inner: u8,
        id: u8,
    },
    Notice {
        dest: IpAddr,
    },
}

impl Payload {
    fn data(field: IpAddr, origin: usize, inner: u8, id: u8) -> Payload {
        Payload::Data {
            field,
            origin: origin as u8,
            inner,
            id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Packet {
    pub from: u8,
    pub to: u8,
    /// Hop session generation (`u8::MAX` denotes the liar's direct session with `a`).
    pub session: u8,
    pub payload: Payload,
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = ["a", "R", "b"];
        let name = |a: IpAddr| node_of(a).map_or_else(|| a.to_string(), |i| n[i].to_string());
        match self.payload {
            Payload::Data {
                field, origin, id, ..
            } => write!(
                f,
                "Data #{id} [{}] from {} {} -> {}",
                name(field),
                n[origin as usize],
                n[self.from as usize],
                n[self.to as usize]
            ),
            Payload::Notice { dest } => write!(
                f,
                "Unreachable({}) {} -> {}",
                name(dest),
                n[self.from as usize],
                n[self.to as usize]
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct End {
    /// Deadline until which the relay is held back after an unreachable notice.
    pub held: Option<Duration>,
    /// True while this endpoint is routing through the relay (false when rehandshaking).
    pub on_relay: bool,
    pub sends: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub now: Duration,
    pub ends: [End; 2],
    /// Hop session state and generation for `[a-R, R-b]`.
    pub hop_up: [bool; 2],
    pub hop_gen: [u8; 2],
    /// Generation of the inner `a-b` session.
    pub inner_gen: u8,
    /// Whether `R` lost its direct path to each endpoint after a NAT move, and
    /// whether the endpoint has sent to `R` since so `R` can follow.
    pub stale: [bool; 2],
    pub spoke: [bool; 2],
    /// Per-sender 1-second forwarding budget `(window_start, count)` and last notice timestamp.
    pub window: [(Duration, u8); 3],
    pub noticed: [Option<Duration>; 3],
    pub flight: Vec<Packet>,
    /// Already-delivered packets, used to drop duplicates as replays.
    pub seen: Vec<Packet>,
    pub next_id: u8,
    pub losses: u8,
    pub dups: u8,
    pub relay_restarts: u8,
    pub end_restarts: [u8; 2],
    pub drops: [u8; 2],
    pub moves: [u8; 2],
    pub lies: u8,
    pub disturbed: bool,
    pub lost: bool,
    pub check: RelayCheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Deliver(usize),
    Lose(usize),
    Dup(usize),
    Send(usize),
    RestartRelay,
    RestartEnd(usize),
    Drop(usize),
    Rehop(usize),
    Move(usize),
    Follow(usize),
    Lie(Packet),
    Flood,
    Advance,
}

struct RelayView<'a> {
    cfg: &'a Config,
    s: &'a State,
    /// Whether the sender still has forwarding budget remaining in the current window.
    budget: bool,
}

impl ForwardView for RelayView<'_> {
    fn am_relay(&self) -> bool {
        true
    }
    fn is_me(&self, a: IpAddr) -> bool {
        a == addr(R)
    }
    fn in_networks(&self, a: IpAddr) -> bool {
        in_networks(a)
    }
    fn reach(&self, a: IpAddr) -> Reach {
        match node_of(a) {
            Some(x @ (A | B)) if self.s.hop_up[k(x)] => {
                if self.s.stale[k(x)] {
                    Reach::NoPath
                } else {
                    Reach::Direct
                }
            }
            _ => Reach::Missing,
        }
    }
    fn budget(&self) -> bool {
        self.budget
    }
    fn mutant(&self, m: Mutant) -> bool {
        self.cfg.mutants.contains(&m)
    }
}

fn packet(s: &State, from: usize, to: usize, payload: Payload) -> Packet {
    let session = match (from, to) {
        (R, x) | (x, R) => s.hop_gen[k(x)],
        _ => u8::MAX,
    };
    Packet {
        from: from as u8,
        to: to as u8,
        session,
        payload,
    }
}

fn healthy(s: &State) -> bool {
    s.hop_up == [true, true] && s.stale == [false, false]
}

pub struct RelayModel {
    pub cfg: Config,
}

impl RelayModel {
    fn m(&self, x: Mutant) -> bool {
        self.cfg.mutants.contains(&x)
    }

    fn push(&self, s: &mut State, from: usize, to: usize, payload: Payload) {
        // Packets from `R` to a moved endpoint hit its old NAT mapping and are lost.
        if from == R && to != R && s.stale[k(to)] {
            return;
        }
        if to == R && from != R {
            s.spoke[k(from)] = true;
        }
        s.flight.push(packet(s, from, to, payload));
        s.flight.sort();
    }

    fn usable(&self, s: &State, x: usize) -> bool {
        let e = &s.ends[k(x)];
        pick(
            &[addr(R)],
            |_| e.held.map(at),
            at(s.now),
            |_| s.hop_up[k(x)],
            |m| self.m(m),
        )
        .is_some()
    }

    fn send(&self, s: &mut State, x: usize) {
        s.ends[k(x)].sends -= 1;
        if !s.ends[k(x)].on_relay || !self.usable(s, x) {
            return;
        }
        let y = other(x);
        let id = s.next_id;
        s.next_id += 1;
        s.check.sent(id as u32, healthy(s) && !s.disturbed);
        self.push(s, x, R, Payload::data(addr(y), x, s.inner_gen, id));
    }

    fn at_relay(&self, s: &mut State, p: Packet) {
        let x = p.from as usize;
        let Payload::Data {
            field,
            origin,
            inner,
            id,
        } = p.payload
        else {
            return;
        };
        // Per-sender forwarding budget over a 1-second window.
        let (start, count) = s.window[x];
        let (start, count) = if s.now >= start + Duration::from_secs(1) {
            (s.now, 0)
        } else {
            (start, count)
        };
        let decision = {
            let view = RelayView {
                cfg: &self.cfg,
                s,
                budget: count < BUDGET,
            };
            forward(&view, &[addr(x)], field)
        };
        match decision {
            Forward::Send { stamp } => {
                s.window[x] = (start, count.saturating_add(1));
                let to = node_of(field).filter(|&y| y != R);
                let reached = to.is_some_and(|y| s.hop_up[k(y)] && !s.stale[k(y)]);
                let now = at(s.now);
                s.check
                    .forwarded(now, addr(x), stamp, field, reached, BUDGET as u32);
                let Some(y) = to.filter(|_| s.check.violation.is_none()) else {
                    return;
                };
                self.push(s, R, y, Payload::data(stamp, origin as usize, inner, id));
            }
            Forward::Drop(_) => {}
            Forward::Unreachable { connect } => {
                if connect {
                    s.check.connect(field, in_networks(field));
                }
                let gate_open = s.noticed[x].is_none_or(|t| s.now >= t + NOTICE_GAP);
                let sent = notice(gate_open, |m| self.m(m));
                let side = (x != R && Some(x) != self.cfg.liar).then_some(k(x));
                s.check
                    .unforwardable(at(s.now), addr(x), side, sent, NOTICE_GAP);
                if s.check.violation.is_some() {
                    return;
                }
                if sent {
                    s.noticed[x] = Some(s.now);
                    if x != R {
                        self.push(s, R, x, Payload::Notice { dest: field });
                    }
                }
            }
        }
    }

    fn at_end(&self, s: &mut State, p: Packet) {
        let y = p.to as usize;
        let from = p.from as usize;
        match p.payload {
            Payload::Data {
                field: stamp,
                origin,
                inner,
                id,
            } => {
                let origin = origin as usize;
                // Inner packets authenticate only on the current inner session
                // and cannot originate from the receiver itself.
                if inner != s.inner_gen || origin == y {
                    return;
                }
                let own = from == R;
                let ours_for_peer = from == R;
                let ok = accept(own, ours_for_peer, stamp, &[addr(origin)], |m| self.m(m));
                if !ok {
                    return;
                }
                s.check.accepted(k(y), from == R, stamp, addr(origin));
                s.check.delivered(id as u32);
            }
            Payload::Notice { dest } => {
                if from != R || Some(y) == self.cfg.liar || dest != addr(other(y)) {
                    return;
                }
                s.ends[k(y)].held = Some(s.now + HOLD);
                s.check.notice_heard(at(s.now), k(y));
                // Matches the path machine's `RelayDown` transition when no usable relay remains.
                if s.ends[k(y)].on_relay && !self.usable(s, y) {
                    s.ends[k(y)].on_relay = false;
                }
            }
        }
    }

    fn deliver(&self, s: &mut State, i: usize) {
        let p = s.flight.remove(i);
        if s.seen.contains(&p) {
            return;
        }
        s.seen.push(p);
        s.seen.sort();
        let to = p.to as usize;
        let alive = if p.session == u8::MAX {
            true
        } else {
            let h = if to == R { k(p.from as usize) } else { k(to) };
            s.hop_up[h] && s.hop_gen[h] == p.session
        };
        if !alive {
            return;
        }
        if to == R {
            self.at_relay(s, p);
        } else {
            self.at_end(s, p);
        }
    }

    /// Once both hops are healthy again, re-attach endpoints to the relay and
    /// clear unreachable holds.
    fn rejoin(&self, s: &mut State) {
        if healthy(s) {
            for e in &mut s.ends {
                e.on_relay = true;
                e.held = None;
            }
            s.check.reaches_again();
        }
    }

    fn quiet(&self, s: &State) -> bool {
        s.flight.is_empty()
    }

    fn lies(&self, s: &State, out: &mut Vec<Step>) {
        let Some(liar) = self.cfg.liar else { return };
        if liar != R && self.cfg.flood > 0 {
            out.push(Step::Flood);
        }
        let data =
            |field: IpAddr, origin: usize, id: u8| Payload::data(field, origin, s.inner_gen, id);
        let mut lie = |from: usize, to: usize, payload: Payload| {
            out.push(Step::Lie(packet(s, from, to, payload)));
        };
        let id = 200u8.wrapping_add(s.lies);
        if liar == R {
            // Lying relay forges sender stamps on `b`'s packets or sends false notices.
            for stamp in [addr(B), phantom(), addr(A)] {
                lie(R, A, data(stamp, B, id));
            }
            lie(R, A, Payload::Notice { dest: addr(B) });
            return;
        }
        for field in [addr(A), addr(B), addr(R), phantom(), outsider()] {
            lie(liar, R, data(field, liar, id));
        }
        lie(liar, other(liar), data(addr(liar), liar, id));
    }
}

impl Model for RelayModel {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        let c = &self.cfg;
        let end = |x: usize| End {
            held: None,
            on_relay: true,
            sends: c.sends[k(x)],
        };
        vec![State {
            now: Duration::ZERO,
            ends: [end(A), end(B)],
            hop_up: c.hops,
            hop_gen: [0, 0],
            inner_gen: 0,
            stale: [false; 2],
            spoke: [false; 2],
            window: [(Duration::ZERO, 0); 3],
            noticed: [None; 3],
            flight: Vec::new(),
            seen: Vec::new(),
            next_id: 0,
            losses: c.losses,
            dups: c.dups,
            relay_restarts: c.relay_restarts,
            end_restarts: c.end_restarts,
            drops: c.drops,
            moves: c.moves,
            lies: c.lies,
            disturbed: false,
            lost: false,
            check: RelayCheck::default(),
        }]
    }

    fn actions(&self, s: &State, out: &mut Vec<Step>) {
        if s.check.violation.is_some() {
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
        for x in ENDS {
            let i = k(x);
            if s.ends[i].sends > 0 {
                out.push(Step::Send(x));
            }
            if s.end_restarts[i] > 0 {
                out.push(Step::RestartEnd(x));
            }
            if s.drops[i] > 0 && s.hop_up[i] {
                out.push(Step::Drop(x));
            }
            if !s.hop_up[i] {
                out.push(Step::Rehop(x));
            }
            if s.moves[i] > 0 && !s.stale[i] {
                out.push(Step::Move(x));
            }
            if s.stale[i] && s.spoke[i] {
                out.push(Step::Follow(x));
            }
        }
        if s.relay_restarts > 0 {
            out.push(Step::RestartRelay);
        }
        if s.lies > 0 {
            self.lies(s, out);
        }
        if (!self.cfg.timely || s.flight.is_empty()) && s.now + STEP <= self.cfg.horizon {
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
                s.disturbed = true;
            }
            Step::Dup(i) => {
                let p = s.flight[i];
                s.flight.push(p);
                s.flight.sort();
                s.dups -= 1;
            }
            Step::Send(x) => self.send(&mut s, x),
            Step::RestartRelay => {
                s.relay_restarts -= 1;
                s.disturbed = true;
                s.hop_up = [false, false];
                s.window = [(Duration::ZERO, 0); 3];
                s.noticed = [None; 3];
            }
            Step::RestartEnd(x) => {
                s.end_restarts[k(x)] -= 1;
                s.disturbed = true;
                s.hop_up[k(x)] = false;
                s.inner_gen = s.inner_gen.wrapping_add(1);
                s.ends[k(x)].held = None;
            }
            Step::Drop(x) => {
                s.drops[k(x)] -= 1;
                s.disturbed = true;
                s.hop_up[k(x)] = false;
            }
            Step::Rehop(x) => {
                s.hop_up[k(x)] = true;
                s.hop_gen[k(x)] = s.hop_gen[k(x)].wrapping_add(1);
                self.rejoin(&mut s);
            }
            Step::Move(x) => {
                s.moves[k(x)] -= 1;
                s.disturbed = true;
                s.stale[k(x)] = true;
                s.spoke[k(x)] = false;
                s.flight
                    .retain(|p| !(p.from as usize == R && p.to as usize == x));
            }
            Step::Follow(x) => {
                s.stale[k(x)] = false;
                self.rejoin(&mut s);
            }
            Step::Lie(p) => {
                s.lies -= 1;
                s.disturbed = true;
                s.flight.push(p);
                s.flight.sort();
            }
            Step::Flood => {
                s.lies -= 1;
                s.disturbed = true;
                let liar = self.cfg.liar.expect("a liar end");
                for i in 0..self.cfg.flood {
                    let payload = Payload::data(addr(A), liar, s.inner_gen, 150u8.wrapping_add(i));
                    self.push(&mut s, liar, R, payload);
                }
            }
            Step::Advance => {
                s.now += STEP;
                s.check.tick(at(s.now), NOTICE_GAP, HOLD);
                for e in &mut s.ends {
                    if e.held.is_some_and(|t| s.now >= t) {
                        e.held = None;
                    }
                }
            }
        }
        self.judge(&mut s);
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("authenticity", |_, s: &State| holds(s, "authenticity")),
            Property::always("no foreign effects", |_, s: &State| {
                holds(s, "no foreign effects")
            }),
            Property::always("bounded traffic", |m: &RelayModel, s: &State| {
                holds(s, "bounded traffic") && (!m.cfg.timely || s.flight.len() <= MAX_FLIGHT)
            }),
            Property::always("delivery", |_, s: &State| holds(s, "delivery")),
            Property::always("unreachability", |_, s: &State| holds(s, "unreachability")),
            Property::always("progress", |m: &RelayModel, s: &State| {
                if !m.cfg.timely || s.check.violation.is_some() {
                    return true;
                }
                let mut next = Vec::new();
                m.actions(s, &mut next);
                !next.is_empty() || m.quiet(s)
            }),
        ]
    }

    fn within_boundary(&self, s: &State) -> bool {
        s.now <= self.cfg.horizon
    }
}

fn holds(s: &State, property: &str) -> bool {
    !s.check
        .violation
        .as_ref()
        .is_some_and(|v| v.property() == property)
}

impl RelayModel {
    /// Evaluates quiescent timely properties: delivery when undisturbed, and
    /// unreachability when there are no packet drops and the relay is honest.
    fn judge(&self, s: &mut State) {
        if !self.cfg.timely || !self.quiet(s) {
            return;
        }
        if !s.disturbed {
            s.check.delivery();
        }
        if !s.lost && self.cfg.liar != Some(R) {
            let on_relay = [s.ends[0].on_relay, s.ends[1].on_relay];
            let judged = [self.cfg.liar != Some(A), self.cfg.liar != Some(B)];
            s.check.unreachability(at(s.now), HOLD, on_relay, judged);
        }
    }
}

impl Checked for RelayModel {
    type Config = Config;

    fn new(cfg: Config) -> RelayModel {
        RelayModel { cfg }
    }

    fn now(s: &State) -> Duration {
        s.now
    }

    fn what(&self, s: &State, step: Step) -> String {
        match step {
            Step::Deliver(i) | Step::Lose(i) | Step::Dup(i) => {
                format!("{step:?}: {}", s.flight[i])
            }
            Step::Lie(p) => format!("Lie({p})"),
            _ => format!("{step:?}"),
        }
    }

    fn describe(&self, s: &State) -> String {
        let mut o = String::new();
        for x in ENDS {
            let e = &s.ends[k(x)];
            o += &format!(
                "  {}: {} held {:?} hop {}{}\n",
                ["a", "", "b"][x],
                if e.on_relay {
                    "on the relay"
                } else {
                    "no path"
                },
                e.held,
                if s.hop_up[k(x)] { "up" } else { "down" },
                if s.stale[k(x)] { " (moved)" } else { "" },
            );
        }
        for p in &s.flight {
            o += &format!("  in flight: {p}\n");
        }
        if let Some(v) = &s.check.violation {
            o += &format!("  VIOLATION {v:?}\n");
        }
        o
    }
}

impl_cfg!(Config, RelayModel, Mutant);

const USAGE: &str = "\
usage: model relay [check] [SCENARIO...] [--timely | --untimed]
                   [--dfs | --random SEED] [--seeds N] [--states N] [--depth N]
                   [--threads N]
       model relay serve SCENARIO [--untimed] [--addr HOST:PORT]
       model relay list

check (the default) runs the stateless relay rules of clawbula-core (forward,
notice, accept, pick in node/relay.rs) on three nodes in every scenario (or
the named ones), with and without the timing assumption, and every mutant,
which it must catch. Under the timing assumption complete depth-first
searches; without it random walks from --seeds seeds (4) and a depth-first
search bounded at depth 60, each within --states (default 2000000).";

pub fn main(args: &[String]) -> ExitCode {
    crate::cli(
        args,
        USAGE,
        60,
        2_000_000,
        crate::runs(scenarios::all(), scenarios::mutants()),
    )
}
