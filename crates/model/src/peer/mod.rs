//! Stateright model of two whole peers for checking the hand-offs between the
//! session machine and the path machine ([`Peer::handle`]).
//!
//! Each node runs the real `Peer` state machine from `clawbula-machines` while
//! the model simulates handshake round allocation, replay filtering, data-path
//! timer stamps, packet routing, data-path gates, and a small network:
//!
//! - Direct paths (one address per side) that may fail in both directions and
//!   optionally recover ([`Config::deaths`]), plus an always-available relay
//!   ([`Config::relay`]).
//! - Unseen NAT address rebinds ([`Config::rebinds`]), causing packets sent to
//!   the old address to be dropped.
//! - Handshake messages (`Msg1`, `Msg2`) and session packets (data, test
//!   request, reply/keepalive, probe, probe reply), delivered in any order or
//!   dropped within a loss budget; under [`Config::timely`], packets arrive
//!   before logical time advances.
//! - Application data sends and time-based rekey triggers.
//! - Logical time advancing to the next machine wake-up or packet arrival
//!   deadline.
//!
//! Checked properties (see [`PeerModel::properties`]):
//!
//! 1. Invariants: both machines' invariants hold, the path machine exists if
//!    and only if the peer has at least one session, and path packets are sent
//!    only on a session the peer holds.
//! 2. Agreement: at the end, both sides send on the same mutually held session.
//! 3. Delivery: at the end, without packet drops, each side's final packet
//!    arrived; without path deaths or rebinds either, every packet arrived.
//! 4. Works: at the end, each side's chosen path reaches the peer (current
//!    address on an up path, or the relay), unless its last attempt gave up.
//! 5. No storm: after the last disturbance, each side completes at most
//!    `CALM_HANDSHAKES` handshakes plus one per dropped packet.
//! 6. Progress: every timely run settles within [`Config::horizon`].
//!
//! A run reaches the end when all budgets are spent, nothing is in flight, no
//! handshake attempt or confirmation is active, no dead-peer timer is armed,
//! and no wake-up is due at the current instant.

pub mod scenarios;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use clawbula_core::check::path::{SIDES, other};
use clawbula_core::check::session::{CALM_HANDSHAKES, SessionCheck};
use clawbula_core::node::timers::{self, Plain, Stamps};
use clawbula_machines::Instant;
use clawbula_machines::node;
use clawbula_machines::path::{
    self, Candidates, Class, Clock, PROBE_TOKEN_LEN, Random, Remote, Token,
};
use clawbula_machines::peer::{self, Action, Event, Peer};
use clawbula_machines::tunnel::{self, Answer, Built, End, Message1, Order, Timing, Why, message1};
use clawbula_machines::types::Now;
use stateright::{Model, Property};

use crate::{Checked, IDLE_STEP, at, max_delay, since, stamp_at};

pub use clawbula_machines::peer::Mutant;

const A: usize = 0;
const B: usize = 1;

/// Maximum allowed packets in flight under the timing assumption.
const MAX_FLIGHT: usize = 16;
/// Logical time window within which initial sends and disturbances occur.
const WINDOW: Duration = Duration::from_secs(20);

/// Synthetic static key for side `x`, used to break crossing-handshake ties.
fn key(x: usize) -> [u8; 32] {
    [x as u8 + 1; 32]
}

/// Address of side `x` on path `q` at rebind `generation`.
fn addr(q: usize, x: usize, generation: u8) -> SocketAddr {
    SocketAddr::new(
        Ipv4Addr::new(10, q as u8 + 1, generation, x as u8 + 1).into(),
        4242,
    )
}

/// Whole-peer state machine specialized for [`crate::ModelTypes`].
pub type Machine = Peer<crate::ModelTypes>;

#[derive(Clone, Debug)]
pub struct PathCfg {
    pub class: [Class; 2],
    /// Whether each side initially knows the peer's address on this path.
    pub known: [bool; 2],
}

#[derive(Clone, Debug)]
pub struct Config {
    pub name: &'static str,
    pub paths: Vec<PathCfg>,
    pub relay: bool,
    /// Side that leads path selection.
    pub leader: usize,
    pub sends: [u8; 2],
    pub late: [u8; 2],
    pub losses: u8,
    /// Paths that may fail in both directions once each (revived later if `revive` is true).
    pub deaths: Vec<usize>,
    pub revive: bool,
    /// `(side, path)` pairs whose address may rebind once.
    pub rebinds: Vec<(usize, usize)>,
    pub rekeys: [u8; 2],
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

    /// Returns the path index for an address of side `x` across any generation.
    fn path_of(&self, x: usize, a: SocketAddr) -> Option<usize> {
        (0..self.paths.len()).find(|&q| (0..=u8::MAX).any(|g| addr(q, x, g) == a))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Application data carrying its packet ID.
    Data(u8),
    Test,
    /// Test reply (also used as keepalive).
    Reply,
    Probe(Token),
    ProbeReply(Token),
}

impl Kind {
    fn rule(self) -> node::Kind {
        match self {
            Kind::Data(_) => node::Kind::Session(node::Packet::Data),
            Kind::Test => node::Kind::Session(node::Packet::TestRequest),
            Kind::Reply => node::Kind::Session(node::Packet::TestReply),
            Kind::Probe(_) => node::Kind::Probe,
            Kind::ProbeReply(_) => node::Kind::ProbeReply,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Payload {
    Msg1 {
        round: u8,
        time: u64,
    },
    Msg2 {
        round: u8,
        id: u8,
    },
    /// Session packet `n` on session `id` with sender path clock and highest
    /// roam-eligible peer packet number acknowledged on `id` (`0` if none).
    Session {
        id: u8,
        n: u16,
        kind: Kind,
        clock: Clock,
        ack: u16,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Packet {
    /// Latest delivery time.
    pub due: Duration,
    pub to: u8,
    /// Destination and receiver-observed source addresses (`None` when relayed),
    /// plus the underlying path index.
    pub dst: Option<SocketAddr>,
    pub src: Option<SocketAddr>,
    pub path: Option<u8>,
    pub payload: Payload,
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = ["a", "b"];
        let (from, to) = (n[1 - self.to as usize], n[self.to as usize]);
        let via = self.src.map_or("relay".to_string(), |s| s.to_string());
        match self.payload {
            Payload::Msg1 { round, .. } => write!(f, "Msg1 r{round} {from} -> {to} from {via}"),
            Payload::Msg2 { round, id } => {
                write!(f, "Msg2 r{round} s{id} {from} -> {to} from {via}")
            }
            Payload::Session {
                id,
                n,
                kind,
                clock,
                ack,
            } => {
                let kind = match kind {
                    Kind::Probe(t) => format!("Probe({})", t[2]),
                    Kind::ProbeReply(t) => format!("ProbeReply({})", t[2]),
                    k => format!("{k:?}"),
                };
                write!(
                    f,
                    "{kind} #{n} on s{id} {from} -> {to} from {via} clock {}/{} ack {ack}",
                    clock.moves, clock.echo
                )
            }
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
    /// Source address its handshake arrived from (`None` for relay).
    pub from: Option<SocketAddr>,
    /// Highest roam-eligible peer packet number received on this session.
    pub newest: Option<u16>,
    /// Earliest time the data path may queue another no-path rekey request for this session.
    pub rekey_gate: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    pub m: Machine,
    pub stamps: Stamps<Plain>,
    /// Data-path session table.
    pub have: BTreeMap<u8, Local>,
    /// Peer addresses known to this node (remote list).
    pub known: BTreeSet<SocketAddr>,
    /// Highest accepted peer `Msg1` timestamp for replay filtering.
    pub replay: Option<u64>,
    /// Published tables mirrored from machine actions: pending rounds,
    /// installed sessions, primary session, and top session.
    pub pending: Vec<u8>,
    pub installed: Vec<u8>,
    pub primary: Option<u8>,
    pub top: Option<u8>,
    /// Last locally generated `Msg1` replay timestamp.
    pub hs_time: u64,
    pub sends: u8,
    pub late: u8,
    /// Counters for handshake attempts started and `Msg1` sends (excluding retries).
    pub attempts: u8,
    pub tries: u8,
    pub tokens: u16,
    pub next_n: u16,
    /// First packet number sent since data last went unanswered; an ack at or past this clears the wait.
    pub mark: u16,
    /// Pending no-path rekey requests queued by the data path for the next timer pass.
    pub rekeys: Vec<u8>,
    /// True if the last handshake attempt gave up and no session has been installed since.
    pub gave_up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub now: Duration,
    pub nodes: [Node; 2],
    /// Shared ID table for both handshake rounds and sessions.
    pub ids: Vec<Facts>,
    pub flight: Vec<Packet>,
    /// Path liveness and per-side address generation per path.
    pub up: Vec<bool>,
    pub generation: [Vec<u8>; 2],
    pub deaths: Vec<u8>,
    pub revivals: Vec<u8>,
    pub rebinds: Vec<(u8, u8)>,
    pub losses: u8,
    pub rekeys: [u8; 2],
    pub next_pid: u8,
    /// Ghost flags recording whether a packet was lost or a path failed/rebound.
    pub lost: bool,
    pub broken: bool,
    pub violation: Option<&'static str>,
    pub check: SessionCheck<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Deliver(usize),
    Lose(usize),
    Send(usize),
    Late(usize),
    Die(usize),
    Revive(usize),
    Rebind(usize),
    Rekey(usize),
    Wake(usize),
    Advance,
}

struct NodeView<'a> {
    cfg: &'a Config,
    s: &'a State,
    x: usize,
}

impl NodeView<'_> {
    fn node(&self) -> &Node {
        &self.s.nodes[self.x]
    }
    fn local(&self, s: &u8) -> Local {
        self.node().have[s]
    }
}

impl tunnel::View<crate::ModelTypes> for NodeView<'_> {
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
        stamp_at(self.node().stamps.dead_since())
    }
    fn keepalive_since(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.keepalive_since())
    }
    fn last_tx(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.last_tx())
    }
    fn last_peer_rx(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.last_rx())
    }
}

impl path::View<crate::ModelTypes> for NodeView<'_> {
    fn hub(&self) -> bool {
        false
    }
    fn leads(&self) -> bool {
        self.x == self.cfg.leader
    }
    fn class(&self, a: SocketAddr) -> Class {
        self.cfg
            .path_of(other(self.x), a)
            .map_or(Class::Public, |q| self.cfg.paths[q].class[self.x])
    }
    fn v6(&self, a: SocketAddr) -> bool {
        path::is_v6(a)
    }
    fn usable(&self, a: SocketAddr) -> bool {
        path::usable_candidate(a.ip())
    }
    fn candidates(&self) -> path::Addrs {
        path::Addrs::of(self.node().known.iter().copied())
    }
    fn allowed(&self, _a: SocketAddr) -> bool {
        true
    }
    fn relay(&self) -> bool {
        self.cfg.relay
    }
    fn dead_since(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.dead_since())
    }
    fn last_peer_data(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.last_peer_data())
    }
    fn last_tx(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.last_tx())
    }
    fn last_rx(&self) -> Option<Instant> {
        stamp_at(self.node().stamps.last_rx())
    }
}

impl peer::View<crate::ModelTypes> for NodeView<'_> {
    fn handshake_from(&self, s: &u8) -> Option<SocketAddr> {
        self.local(s).from
    }
    fn handshake_cands(&self, _s: &u8) -> Candidates {
        Candidates::default()
    }
    fn declared_dead(&self) -> bool {
        self.node().stamps.declared_dead()
    }
    fn peer_mutant(&self, m: Mutant) -> bool {
        self.cfg.mutants.contains(&m)
    }
}

/// Deterministic randomness for the model: sequential per-side tokens and no jitter.
struct NodeRandom<'a> {
    x: usize,
    tokens: &'a mut u16,
}

impl Random<crate::ModelTypes> for NodeRandom<'_> {
    fn token(&mut self, _to: SocketAddr, _challenge: bool) -> (Token, Token) {
        *self.tokens += 1;
        let mut t = [0u8; PROBE_TOKEN_LEN];
        t[0] = self.x as u8;
        t[1..3].copy_from_slice(&self.tokens.to_be_bytes());
        (t, t)
    }
    fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
        (lo + hi) / 2
    }
    fn jitter(&mut self, d: Duration, _frac: f64) -> Duration {
        d
    }
}

pub struct PeerModel {
    pub cfg: Config,
}

impl PeerModel {
    fn feed(&self, s: &mut State, x: usize, ev: Event<crate::ModelTypes>) {
        let now = at(s.now);
        let mut m = s.nodes[x].m.clone();
        let mut tokens = s.nodes[x].tokens;
        let mut out = Vec::new();
        let mut made = Vec::new();
        let mut hs_time = s.nodes[x].hs_time;
        {
            let v = NodeView {
                cfg: &self.cfg,
                s,
                x,
            };
            let mut rng = NodeRandom {
                x,
                tokens: &mut tokens,
            };
            m.handle(&mut Now(now), ev, &v, &mut rng, &mut out);
            // Build requested rounds synchronously, matching node behavior.
            let mut i = 0;
            while i < out.len() {
                if let Action::Tunnel(tunnel::Action::Build { tries }) = out[i] {
                    let id = (s.ids.len() + made.len()) as u8;
                    hs_time = (s.now.as_millis() as u64).max(hs_time + 1);
                    made.push(Facts {
                        stamp: hs_time,
                        initiator: x as u8,
                        round: id,
                    });
                    let round = Some(Built {
                        index: id as u32,
                        order: Some(Order {
                            time: hs_time,
                            initiator: key(x),
                        }),
                        payload: (),
                    });
                    let mut more = Vec::new();
                    let ev = Event::Tunnel(tunnel::Event::Built { tries, round });
                    m.handle(&mut Now(now), ev, &v, &mut rng, &mut more);
                    out.splice(i..=i, more);
                } else {
                    i += 1;
                }
            }
        }
        s.ids.extend(made);
        let n = &mut s.nodes[x];
        n.hs_time = hs_time;
        n.tokens = tokens;
        n.m = m;
        // The node ticks the path machine on its next timer pass; run it immediately here.
        let wake = out.contains(&Action::Path(path::Action::Wake));
        for a in out {
            match a {
                Action::Tunnel(a) => self.tunnel_action(s, x, a),
                Action::Path(a) => self.path_action(s, x, a),
            }
        }
        self.check_machines(s, x);
        if wake {
            self.feed(s, x, Event::Path(path::Event::Tick));
        }
    }

    fn check_machines(&self, s: &mut State, x: usize) {
        let now = at(s.now);
        let v = NodeView {
            cfg: &self.cfg,
            s,
            x,
        };
        let n = &s.nodes[x];
        let tunnel_ok = n.m.tunnel.check_invariants(&Now(now), &v).is_ok();
        let path_ok =
            n.m.path
                .as_ref()
                .is_none_or(|p| p.check_invariants().is_ok());
        let has = n.m.tunnel.sessions().next().is_some();
        let mut sessions: Vec<u8> = n.m.tunnel.sessions().copied().collect();
        sessions.sort();
        let mut installed = n.installed.clone();
        installed.sort();
        let primary = n.m.tunnel.primary(&Now(now), &v).copied();
        // Hand-off invariant: the path machine exists if and only if a session exists.
        let path_while_sessions = n.m.path.is_some() == has;
        if !tunnel_ok
            || !path_ok
            || !path_while_sessions
            || sessions != installed
            || primary != n.primary
        {
            s.violation.get_or_insert("invariants");
        }
    }

    fn tunnel_action(&self, s: &mut State, x: usize, a: tunnel::Action<crate::ModelTypes>) {
        use tunnel::Action as T;
        let n = &mut s.nodes[x];
        match a {
            // Already handled synchronously in `feed`.
            T::Build { .. } => {}
            T::Top(t) => n.top = t,
            T::Send { round, scope, .. } => {
                n.tries = n.tries.saturating_add(1);
                let time = s.ids[round as usize].stamp;
                let msg = Payload::Msg1 {
                    round: round as u8,
                    time,
                };
                // Send either to the active remote only, or to all known addresses plus the relay.
                let remote = n.m.path.as_ref().map(|p| p.remote());
                let mut to: Vec<Option<SocketAddr>> = match (scope, remote) {
                    (tunnel::Scope::Remote, Some(Remote::Direct(a))) => vec![Some(a)],
                    (tunnel::Scope::Remote, Some(Remote::Relay)) => vec![None],
                    _ => {
                        let mut v: Vec<_> = n.known.iter().map(|a| Some(*a)).collect();
                        if let Some(Remote::Direct(a)) = remote
                            && !n.known.contains(&a)
                        {
                            v.push(Some(a));
                        }
                        if self.cfg.relay {
                            v.push(None);
                        }
                        v
                    }
                };
                to.dedup();
                for t in to {
                    self.push(s, x, t, msg);
                }
            }
            T::Opened(r) => n.pending.push(r as u8),
            T::Shut(r) => n.pending.retain(|p| *p as u32 != r),
            T::Rekeying { .. } => n.attempts += 1,
            T::Done {
                payload, on, end, ..
            } => {
                n.gave_up = matches!(end, End::GaveUp { .. });
                if let (Some(id), End::Completed | End::Superseded) = (on, end) {
                    for pid in payload {
                        self.send_on(s, x, id, Kind::Data(pid), None);
                    }
                }
            }
            T::Installed(id) => {
                n.gave_up = false;
                n.installed.push(id);
                let created = n.have.get(&id).map_or(s.now, |l| l.created);
                s.check.installed(x, id, at(created + self.cfg.lifetime));
                if s.ids[id as usize].initiator as usize == x {
                    let allowed = self.allowed(s);
                    s.check.handshake(x, allowed);
                }
            }
            T::Removed { s: id, why } => {
                n.installed.retain(|i| *i != id);
                n.have.remove(&id);
                s.check.removed(x, &id, why == Why::Evicted);
            }
            T::Primary(p) => {
                n.primary = p;
                s.check.primary(x, p);
            }
            T::Test(id) => self.send_on(s, x, id, Kind::Test, None),
            T::Keepalive(id) => self.send_on(s, x, id, Kind::Reply, None),
            T::Dead { disarm } => {
                if disarm {
                    n.stamps.reset_dead();
                }
                n.stamps.mark_dead(timers::stamp(s.now));
            }
            T::Down { .. } => n.stamps.reset_dead(),
        }
    }

    fn path_action(&self, s: &mut State, x: usize, a: path::Action<crate::ModelTypes>) {
        use path::Action as P;
        // Path packets must only go out on a session the peer already holds
        // (either one we initiated, or one we have already received traffic on).
        let n = &s.nodes[x];
        let Some(id) = n.primary.or(n.m.tunnel.sessions().next().copied()) else {
            return;
        };
        let sends = matches!(a, P::Probe { .. } | P::ProbeReply { .. } | P::Keepalive);
        let ours = s.ids[id as usize].initiator as usize == x;
        if sends && !ours && n.have.get(&id).is_some_and(|l| l.rx.is_none()) {
            s.violation.get_or_insert("invariants");
        }
        match a {
            P::Probe { to, token } => self.send_on(s, x, id, Kind::Probe(token), Some(to)),
            P::ProbeReply { to, token } => {
                self.send_on(s, x, id, Kind::ProbeReply(token), Some(to))
            }
            P::Keepalive => self.send_on(s, x, id, Kind::Reply, None),
            // This model has no NAT pinholes, the relay is always up, `Wake` is
            // handled in `feed`, and `Peer` already forwards `Rehandshake`.
            P::Punch(_) | P::Wake | P::WantRelay | P::Note(_) | P::Rehandshake => {}
        }
    }

    /// Enqueues a packet from `x` to `to` (`None` for relay); returns false if
    /// dropped by a dead path or stale peer address.
    fn push(&self, s: &mut State, x: usize, to: Option<SocketAddr>, payload: Payload) -> bool {
        let y = other(x);
        let (src, path) = match to {
            None if self.cfg.relay => (None, None),
            None => return false,
            Some(a) => {
                let Some(q) = self.cfg.path_of(y, a) else {
                    return false;
                };
                if !s.up[q] || a != addr(q, y, s.generation[y][q]) {
                    return false;
                }
                (Some(addr(q, x, s.generation[x][q])), Some(q as u8))
            }
        };
        s.flight.push(Packet {
            due: s.now + self.cfg.max_delay(),
            to: y as u8,
            dst: to,
            src,
            path,
            payload,
        });
        s.flight.sort();
        true
    }

    /// Sends a session packet on `id` to `to`, or to the path machine's current
    /// remote when `to` is `None`.
    fn send_on(&self, s: &mut State, x: usize, id: u8, kind: Kind, to: Option<SocketAddr>) {
        let n = &mut s.nodes[x];
        let Some(l) = n.have.get(&id) else { return };
        if s.now >= l.created + self.cfg.lifetime {
            return;
        }
        let Some(p) = &n.m.path else { return };
        let dst = match (to, p.remote()) {
            (Some(a), _) | (None, Remote::Direct(a)) => Some(a),
            (None, Remote::Relay) => None,
            // Without a remote or relay, still record the send for the dead-peer
            // timer and rate-limit a no-path rekey request.
            (None, Remote::None) => {
                if let Some(data) = node::sent(kind.rule(), node::Dest::Relay)
                    && n.stamps.sent(timers::stamp(s.now), data)
                {
                    n.mark = n.next_n + 1;
                }
                let l = n.have.get_mut(&id).expect("live");
                if s.now >= l.rekey_gate {
                    l.rekey_gate = s.now + self.cfg.timing().timeout() + Duration::from_secs(1);
                    if !n.rekeys.contains(&id) {
                        n.rekeys.push(id);
                    }
                }
                s.lost |= matches!(kind, Kind::Data(_));
                return;
            }
        };
        let clock = p.clock();
        let dest = match (dst, p.remote()) {
            (Some(a), Remote::Direct(r)) if a == r => node::Dest::Remote,
            (Some(_), _) => node::Dest::Elsewhere,
            (None, _) => node::Dest::Relay,
        };
        if let Some(data) = node::sent(kind.rule(), dest)
            && n.stamps.sent(timers::stamp(s.now), data)
        {
            n.mark = n.next_n + 1;
        }
        n.next_n += 1;
        let ack = n.have.get(&id).and_then(|l| l.newest).unwrap_or(0);
        let payload = Payload::Session {
            id,
            n: n.next_n,
            kind,
            clock,
            ack,
        };
        if !self.push(s, x, dst, payload) && matches!(kind, Kind::Data(_)) {
            s.lost = true;
        }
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
            self.send_on(s, x, p, Kind::Data(pid), None);
            if self.check_due(s, x) {
                self.feed(s, x, Event::Path(path::Event::TrafficCheck));
            }
            return;
        }
        let attempting = s.nodes[x].m.tunnel.attempting();
        self.feed(s, x, Event::Tunnel(tunnel::Event::Want));
        if !attempting && s.nodes[x].m.tunnel.attempting() {
            s.nodes[x].attempts += 1;
        }
        if let Some(q) = s.nodes[x].m.tunnel.attempt_payload() {
            q.push(pid);
        }
    }

    fn check_due(&self, s: &State, x: usize) -> bool {
        s.nodes[x]
            .m
            .path
            .as_ref()
            .is_some_and(|p| p.gates().check_due(at(s.now)))
    }

    fn deliver(&self, s: &mut State, i: usize) {
        let p = s.flight.remove(i);
        let y = p.to as usize;
        let x = other(y);
        // Drop packets addressed to a rebound generation the receiver no longer holds.
        if let (Some(dst), Some(q)) = (p.dst, p.path)
            && dst != addr(q as usize, y, s.generation[y][q as usize])
        {
            s.broken = true;
            return;
        }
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
                    n.m.tunnel
                        .answered()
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
                let ours_wins = !s.nodes[y].m.tunnel.answers(order, &v);
                match message1(copy, waiting.is_some(), ours_wins) {
                    Message1::Replayed => return,
                    Message1::Again => {
                        let id = waiting.expect("a waiting session");
                        self.push(s, y, p.src, Payload::Msg2 { round, id });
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
                s.nodes[y].have.insert(
                    id,
                    Local {
                        created: s.now,
                        rx: None,
                        from: p.src,
                        newest: None,
                        rekey_gate: Duration::ZERO,
                    },
                );
                self.feed(s, y, Event::Tunnel(tunnel::Event::Answered(id)));
                self.push(s, y, p.src, Payload::Msg2 { round, id });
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
                        from: p.src,
                        newest: None,
                        rekey_gate: Duration::ZERO,
                    },
                );
                let answer = Answer::Peer(id);
                let ev = tunnel::Event::Completed {
                    round: round as u32,
                    answer,
                };
                self.feed(s, y, Event::Tunnel(ev));
                if !s.nodes[y].m.tunnel.sessions().any(|i| *i == id) {
                    s.nodes[y].have.remove(&id);
                }
            }
            Payload::Session {
                id,
                n,
                kind,
                clock,
                ack,
            } => {
                self.session_rx(s, y, id, n, ack, kind, clock, p.src);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn session_rx(
        &self,
        s: &mut State,
        y: usize,
        id: u8,
        n: u16,
        ack: u16,
        kind: Kind,
        clock: Clock,
        src: Option<SocketAddr>,
    ) {
        if let Kind::Data(_) = kind {
            let judge = self.cfg.timely;
            s.check.data_arrived(at(s.now), other(y), &id, judge);
        }
        let node = &s.nodes[y];
        let alive = node
            .have
            .get(&id)
            .is_some_and(|l| s.now < l.created + self.cfg.lifetime);
        if !alive {
            return;
        }
        let first = node.have[&id].rx.is_none();
        let token = match kind {
            Kind::ProbeReply(t) => Some(t),
            _ => None,
        };
        let mut rx = ModelRx {
            model: self,
            s,
            y,
            id,
            n,
            ack,
            token,
            first,
        };
        // This model does not duplicate session packets, so every packet passes replay check.
        node::receive(&mut rx, kind.rule(), src, clock, true);
        match kind {
            Kind::Data(pid) => {
                s.check.app_delivered(pid as u32);
                if self.check_due(s, y) {
                    self.feed(s, y, Event::Path(path::Event::TrafficCheck));
                }
            }
            // Reply on the current primary session when available.
            Kind::Test => {
                let on = s.nodes[y].primary.unwrap_or(id);
                self.send_on(s, y, on, Kind::Reply, None)
            }
            Kind::Reply => {}
            Kind::Probe(token) => {
                let ev = path::Event::Probe { from: src, token };
                self.feed(s, y, Event::Path(ev));
            }
            Kind::ProbeReply(token) => {
                let ev = path::Event::Reply { from: src, token };
                self.feed(s, y, Event::Path(ev));
            }
        }
    }

    fn next_wake(&self, s: &State, x: usize) -> Option<Duration> {
        let n = &s.nodes[x];
        let queued = (!n.rekeys.is_empty()).then_some(s.now);
        [
            n.m.tunnel.next_wake().map(since),
            n.m.path.as_ref().and_then(|p| p.next_wake()).map(since),
            queued,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn wake(&self, s: &mut State, x: usize) {
        for index in std::mem::take(&mut s.nodes[x].rekeys) {
            let ev = tunnel::Event::Rekey {
                index: index as u32,
                why: Why::NoPath,
            };
            self.feed(s, x, Event::Tunnel(ev));
        }
        let now = at(s.now);
        if s.nodes[x].m.tunnel.next_wake().is_some_and(|w| w <= now) {
            self.feed(s, x, Event::Tunnel(tunnel::Event::Tick));
        }
        let path_due = s.nodes[x]
            .m
            .path
            .as_ref()
            .and_then(|p| p.next_wake())
            .is_some_and(|w| w <= now);
        if path_due {
            self.feed(s, x, Event::Path(path::Event::Tick));
        }
    }

    /// True when nothing is in flight, no handshake or confirmation is active,
    /// no dead-peer timer is armed, and timestamps have advanced past the last
    /// send/receive millisecond (since peer timers treat packets in the same
    /// millisecond as answering each other).
    fn settled(&self, s: &State) -> bool {
        let t = timers::stamp(s.now);
        s.flight.is_empty()
            && SIDES.iter().all(|&x| {
                let n = &s.nodes[x];
                !n.m.tunnel.attempting()
                    && !n.m.tunnel.confirming()
                    && n.stamps.dead_since().is_none()
                    && n.stamps.last_rx().is_none_or(|r| r < t)
                    && n.stamps.last_tx().is_none_or(|r| r < t)
            })
    }

    fn disturbances_left(&self, s: &State) -> bool {
        !s.deaths.is_empty()
            || !s.revivals.is_empty()
            || !s.rebinds.is_empty()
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
                .all(|&x| self.next_wake(s, x).is_none_or(|w| w > s.now))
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

    /// Returns true if `x`'s current path reaches the peer, or if `x` has no
    /// primary session (idle tunnels expire) or gave up its last attempt
    /// (waiting for new traffic before retrying).
    fn reaches(&self, s: &State, x: usize) -> bool {
        let y = other(x);
        if s.nodes[x].primary.is_none() || s.nodes[x].gave_up {
            return true;
        }
        match s.nodes[x].m.path.as_ref().map(|p| p.remote()) {
            Some(Remote::Direct(a)) => self
                .cfg
                .path_of(y, a)
                .is_some_and(|q| s.up[q] && a == addr(q, y, s.generation[y][q])),
            Some(Remote::Relay) => self.cfg.relay,
            Some(Remote::None) | None => false,
        }
    }
}

impl Model for PeerModel {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        let c = &self.cfg;
        let node = |x: usize| {
            let known = (0..c.paths.len())
                .filter(|&q| c.paths[q].known[x])
                .map(|q| addr(q, other(x), 0))
                .collect();
            Node {
                m: Machine::new(c.timing()),
                stamps: Stamps::default(),
                have: BTreeMap::new(),
                known,
                replay: None,
                pending: Vec::new(),
                installed: Vec::new(),
                primary: None,
                top: None,
                hs_time: 0,
                sends: c.sends[x],
                late: c.late[x],
                attempts: 0,
                tries: 0,
                tokens: 0,
                next_n: 0,
                mark: 1,
                rekeys: Vec::new(),
                gave_up: false,
            }
        };
        vec![State {
            now: Duration::ZERO,
            nodes: [node(A), node(B)],
            ids: Vec::new(),
            flight: Vec::new(),
            up: vec![true; c.paths.len()],
            generation: [vec![0; c.paths.len()], vec![0; c.paths.len()]],
            deaths: c.deaths.iter().map(|&q| q as u8).collect(),
            revivals: Vec::new(),
            rebinds: c.rebinds.iter().map(|&(x, q)| (x as u8, q as u8)).collect(),
            losses: c.losses,
            rekeys: c.rekeys,
            next_pid: 0,
            lost: false,
            broken: false,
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
        }
        let wake_due: Vec<usize> = SIDES
            .iter()
            .copied()
            .filter(|&x| self.next_wake(s, x).is_some_and(|w| w <= s.now))
            .collect();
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
            if s.rekeys[x] > 0
                && n.primary
                    .is_some_and(|p| s.ids[p as usize].initiator as usize == x)
            {
                out.push(Step::Rekey(x));
            }
        }
        // Inject path deaths and rebinds only after both sides have established a session.
        if SIDES.iter().all(|&x| s.nodes[x].primary.is_some()) {
            for (i, _) in s.deaths.iter().enumerate() {
                out.push(Step::Die(i));
            }
            for (i, _) in s.rebinds.iter().enumerate() {
                out.push(Step::Rebind(i));
            }
        }
        for (i, _) in s.revivals.iter().enumerate() {
            out.push(Step::Revive(i));
        }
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
            Step::Send(x) => {
                s.nodes[x].sends -= 1;
                self.send(&mut s, x);
            }
            Step::Late(x) => {
                s.nodes[x].late -= 1;
                self.send(&mut s, x);
            }
            Step::Die(i) => {
                let q = s.deaths.remove(i);
                s.up[q as usize] = false;
                if self.cfg.revive {
                    s.revivals.push(q);
                }
                self.calm(&mut s);
            }
            Step::Revive(i) => {
                let q = s.revivals.remove(i);
                s.up[q as usize] = true;
                self.calm(&mut s);
            }
            Step::Rebind(i) => {
                let (x, q) = s.rebinds.remove(i);
                s.generation[x as usize][q as usize] += 1;
                self.calm(&mut s);
            }
            Step::Rekey(x) => {
                s.rekeys[x] -= 1;
                self.calm(&mut s);
                if let Some(p) = s.nodes[x].primary {
                    let ev = tunnel::Event::Rekey {
                        index: p as u32,
                        why: Why::Age,
                    };
                    self.feed(&mut s, x, Event::Tunnel(ev));
                }
            }
            Step::Wake(x) => self.wake(&mut s, x),
            Step::Advance => {
                let mut t = (s.now + IDLE_STEP).min(self.cfg.horizon);
                for x in SIDES {
                    if let Some(w) = self.next_wake(&s, x) {
                        t = t.min(w);
                    }
                }
                if let Some(d) = s.flight.iter().map(|p| p.due).min() {
                    t = t.min(d);
                }
                s.now = t.max(s.now + Duration::from_millis(1));
            }
        }
        if self.ended(&s) {
            s.check.agreement(at(s.now), self.cfg.max_delay());
            if self.cfg.timely && !s.lost {
                s.check.delivery(s.broken);
            }
            if self.cfg.timely && !SIDES.iter().all(|&x| self.reaches(&s, x)) {
                s.violation.get_or_insert("works");
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("invariants", |_, s: &State| {
                s.violation != Some("invariants")
            }),
            Property::always("agreement", |_, s: &State| holds(s, "agreement")),
            Property::always("delivery", |_, s: &State| holds(s, "delivery")),
            Property::always("works", |_, s: &State| s.violation != Some("works")),
            Property::always("no storm", |_, s: &State| holds(s, "no storm")),
            Property::always("progress", |m: &PeerModel, s: &State| {
                !m.cfg.timely || s.now < m.cfg.horizon || m.quiet(s)
            }),
            Property::always("bounded traffic", |m: &PeerModel, s: &State| {
                !m.cfg.timely || s.flight.len() <= MAX_FLIGHT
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

impl Checked for PeerModel {
    type Config = Config;

    fn new(cfg: Config) -> PeerModel {
        PeerModel { cfg }
    }

    fn now(s: &State) -> Duration {
        s.now
    }

    fn what(&self, s: &State, step: Step) -> String {
        match step {
            Step::Deliver(i) | Step::Lose(i) => format!("{step:?}: {}", s.flight[i]),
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
                    let whose = if f.initiator as usize == x {
                        "ours"
                    } else {
                        "theirs"
                    };
                    let rx = if l.rx.is_some() { ", rx" } else { "" };
                    let primary = if n.primary == Some(*id) {
                        ", primary"
                    } else {
                        ""
                    };
                    format!("s{id}({whose}{rx}{primary})")
                })
                .collect();
            let remote = n.m.path.as_ref().map(|p| p.remote());
            o += &format!(
                "  {}: sessions [{}] top {:?} remote {:?} attempt {:?} dead_since {:?}\n",
                ["a", "b"][x],
                sess.join(" "),
                n.top,
                remote,
                n.m.tunnel.attempt_progress().map(|(t, _, r)| (t, r)),
                n.stamps.dead_since(),
            );
        }
        for (q, up) in s.up.iter().enumerate() {
            let g = [s.generation[A][q], s.generation[B][q]];
            o += &format!(
                "  path {q}: {} generations {g:?}\n",
                if *up { "up" } else { "dead" }
            );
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

impl_cfg!(Config, PeerModel, Mutant);

const USAGE: &str = "\
usage: model peer [check] [SCENARIO...] [--timely | --untimed]
                [--dfs | --random SEED] [--seeds N] [--states N] [--depth N]
                [--threads N]
       model peer serve SCENARIO [--untimed] [--addr HOST:PORT]
       model peer list

check (the default) runs two whole peers (Peer of clawbula-machines: the
session machine and the path machine with the hand-offs between them) in
every scenario (or the named ones), with and without the timing assumption,
and every mutant of a hand-off, which it must catch. Under the timing
assumption complete depth-first searches; without it random walks from
--seeds seeds (4) and a depth-first search bounded at depth 80, each within
--states (default 2000000).";

pub fn main(args: &[String]) -> ExitCode {
    crate::cli(
        args,
        USAGE,
        80,
        2_000_000,
        crate::runs(scenarios::all(), scenarios::mutants()),
    )
}

/// Receive-path adapter passed to [`node::receive`] for packet `n` on session
/// `id` at node `y`.
struct ModelRx<'a> {
    model: &'a PeerModel,
    s: &'a mut State,
    y: usize,
    id: u8,
    n: u16,
    ack: u16,
    token: Option<Token>,
    first: bool,
}

impl node::Receive for ModelRx<'_> {
    type Addr = SocketAddr;

    fn peer_data(&mut self) {
        self.s.nodes[self.y]
            .stamps
            .peer_data(timers::stamp(self.s.now));
    }

    fn roam_newest(&mut self) -> bool {
        let n = self.n;
        let l = self.s.nodes[self.y].have.get_mut(&self.id).expect("alive");
        let newer = l.newest.is_none_or(|m| n > m);
        if newer {
            l.newest = Some(n);
        }
        newer
    }

    /// Only the top session or a newer session ID may roam through the path gates.
    fn rx_needed(&mut self, from: Option<SocketAddr>, roams: bool, clock: Clock) -> bool {
        let node = &self.s.nodes[self.y];
        let on_top = node.top.is_none_or(|t| self.id >= t);
        let gates = node.m.path.as_ref().map(|p| p.gates());
        gates.is_some_and(|g| g.rx_needed(from, roams && on_top, clock))
    }

    fn path_rx(&mut self, from: Option<SocketAddr>, clock: Clock) {
        let ev = path::Event::Rx { from, clock };
        self.model.feed(self.s, self.y, Event::Path(ev));
    }

    /// Packet numbers are monotonic across sessions, so `ack >= mark` confirms
    /// a packet sent since data last went unanswered.
    fn acked(&mut self) -> bool {
        self.ack >= self.s.nodes[self.y].mark
    }

    /// Passive keepalives are modeled directly as `Kind::Reply`, so move-echo
    /// tracking is unused here.
    fn echoed(&mut self, _echo: u16) {}

    fn probed(&mut self) -> Option<node::Probed<SocketAddr>> {
        let t = self.token?;
        let p = self.s.nodes[self.y].m.path.as_ref()?.sent(&t)?;
        Some(node::Probed {
            to: p.to,
            challenge: p.challenge,
        })
    }

    fn received(&mut self, data: bool, answer: bool) {
        let now = self.s.now;
        let node = &mut self.s.nodes[self.y];
        node.have.get_mut(&self.id).expect("alive").rx = Some(now);
        node.stamps.received(timers::stamp(now), data, answer);
    }

    fn take_first_rx(&mut self) -> bool {
        std::mem::take(&mut self.first)
    }

    fn first_rx(&mut self) {
        let ev = Event::Tunnel(tunnel::Event::FirstRx(self.id as u32));
        self.model.feed(self.s, self.y, ev);
    }
}
