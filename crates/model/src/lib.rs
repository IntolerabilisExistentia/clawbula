//! Stateright model of two peers and the network between them for checking
//! [`PeerPath`].
//!
//! Each peer runs the real `PeerPath` state machine while the model simulates
//! the rest of the node (data, keepalives, peer timers, handshakes, punch
//! requests, and data-path gates) and the network:
//!
//! - A *path* is a pair of addresses (one per peer) that reach each other. Each
//!   side assigns its own path class and each direction can be independently up
//!   or down. Packets sent to the peer's address on a path leave from the
//!   sender's address on that path.
//! - Packets in flight can be delivered in any order or dropped within a loss
//!   budget, arriving within [`Config::delay`] when timely. Duplicate copies
//!   are treated as replays and dropped once one copy is delivered.
//! - Each side and path may sit behind a filtering NAT: inbound packets are
//!   admitted only after the side has sent on that path, and an idle period
//!   past the NAT timeout closes all holes. Punch requests carry a side's
//!   candidate addresses (non-NAT paths and its lighthouse-observed address)
//!   over the session and through the lighthouse.
//! - A side can move: selected paths go down, and an optional alias redirects a
//!   logical path onto a new physical path that the peer observes as a new
//!   address. A move can be seen (network change event) or unseen (NAT rebind).
//! - An *injector* can race forged copies of packets from its own address, and
//!   a *liar* can spoof data and probes from a victim's address.
//! - Logical time advances to the next deadline. With [`Config::timely`] set,
//!   packets arrive before timers expire; without it, packets may be delayed
//!   significantly longer.
//!
//! Checked properties (see [`PathModel::properties`]):
//!
//! 1. Known remotes: tunnel data is only sent to an address that answered our
//!    probe token, sent authenticated peer packets, or completed a handshake.
//! 2. Potential: every promotion raises the path's true key, every roam follows
//!    where peer packets arrive from, other switches come from explicit events
//!    (path death, handshake, or control API), and switches are rate-bounded.
//! 3. Convergence: once settled without loss or racing, both sides use the same
//!    path, and it is the best working path either side knows.
//! 4. No black hole: once settled, if any path or relay works, each side's
//!    chosen remote delivers traffic.
//! 5. Bounded traffic: packets in flight stay within the bound, and under a
//!    liar only a small bounded number of packets go to the victim per lie.
//! 6. Gates: any packet filtered out by the data-path gates would not have
//!    changed machine state or emitted actions.
//! 7. Progress: every run settles within [`Config::horizon`].
//! 8. No false death: without loss or racing, a remote whose path delivered in
//!    both directions throughout the challenge is never declared dead.
//! 9. Invariants: `PeerPath::check_invariants` holds on every state.
//! 10. No storm: each side sends fewer than [`MAX_SENT`] packets per run.
//!
//! Convergence, no black hole, progress, and no false death require the timing
//! assumption and no liar (a liar can disrupt its own tunnel).

use std::collections::BTreeSet;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::LazyLock;
use std::time::Duration;

use clawbula_machines::Instant;
use clawbula_machines::node;
use clawbula_machines::types::Now;

use clawbula_core::check::path::{self as check, Judge, PathCheck, SIDES, other};
use clawbula_machines::path::{
    self as machine, Addrs, Candidates, Class, Key, RELAY_KEY, Random, Remote, Token, View, Why,
    is_v6, usable_candidate,
};

/// Path machine types specialized for [`ModelTypes`].
pub type PeerPath = machine::PeerPath<ModelTypes>;
pub type Event = machine::Event<ModelTypes>;
pub type Action = machine::Action<ModelTypes>;
pub type Note = machine::Note<ModelTypes>;
use clawbula_core::node::punch::IDLE_PUNCH_AFTER;
use clawbula_core::node::timers::{self, Plain, Slot, Stamps};
use clawbula_core::wire::{Clock, PROBE_TOKEN_LEN};
use clawbula_machines::tunnel::{Message1, message1};
use stateright::{Checker, Expectation, Model, Property};

pub use clawbula_core::node::path::Mutant;

/// Maximum packets a single side may send in one scenario run.
pub const MAX_SENT: u16 = 400;

/// Implements [`Cfg`] for a scenario config struct with `name`, `timely`, and
/// `mutants` fields.
macro_rules! impl_cfg {
    ($cfg:ty, $model:ty, $mutant:ty) => {
        impl $crate::Cfg for $cfg {
            type Model = $model;
            type Mutant = $mutant;

            fn name(&self) -> &'static str {
                self.name
            }
            fn timely(&self) -> bool {
                self.timely
            }
            fn timed(self, timely: bool) -> Self {
                Self { timely, ..self }
            }
            fn mutant(self, name: &'static str, m: $mutant) -> Self {
                Self {
                    name,
                    mutants: vec![m],
                    ..self
                }
            }
        }
    };
}

pub mod peer;
pub mod relay;

/// Type bindings for running the state machines inside Stateright models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ModelTypes;

impl clawbula_machines::types::Types for ModelTypes {
    type Stamp = Instant;
    type Elapsed = Duration;
    type Session = u8;
    type Index = u32;
    type Order = clawbula_machines::tunnel::Order;
    type Round = ();
    type Payload = Vec<u8>;
    type Timing = clawbula_machines::tunnel::Timing;
    type Cert = &'static str;
    type Addr = SocketAddr;
    type Set = Addrs;
    type Cands = Candidates;
    type Token = Token;
    type Tag = Token;
    type Table = machine::Paths;
    type Probes = machine::ProbeList;
    type Limits = machine::Limits;
    type Rtt = Option<Duration>;
}
pub mod scenarios;
pub mod session;

const A: usize = 0;
const B: usize = 1;
/// Sentinel direction index meaning both directions of a path.
const BOTH: usize = 2;

/// Maximum in-flight packet delay when the timing assumption is disabled.
const UNTIMED_DELAY: Duration = Duration::from_secs(20);
/// Clock increment used when no timer or packet deadline is pending.
const IDLE_STEP: Duration = Duration::from_secs(5);
/// Maximum allowed packets in flight under the timing assumption.
const MAX_FLIGHT: usize = 16;
/// Maximum packets the honest side may send to a victim address per lie
/// (a reply, a probe back, and its retry).
const PER_LIE: u8 = 4;

static BASE: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Converts logical model time into a monotonic `Instant` for the machines.
fn at(t: Duration) -> Instant {
    *BASE + t
}

fn since(i: Instant) -> Duration {
    i.saturating_duration_since(*BASE)
}

fn stamp_at(t: Option<u64>) -> Option<Instant> {
    t.and_then(timers::elapsed).map(at)
}

fn max_delay(timely: bool, delay: Duration) -> Duration {
    if timely { delay } else { UNTIMED_DELAY }
}

#[derive(Clone, Debug)]
pub struct PathCfg {
    pub class: [Class; 2],
    /// Whether each direction (`[a -> b, b -> a]`) works initially.
    pub up: [bool; 2],
    /// Whether each side initially knows the peer's address on this path.
    pub known: [bool; 2],
    /// Whether each side sits behind a filtering NAT on this path.
    pub nat: [bool; 2],
    /// Whether NAT pinholes start open.
    pub open: bool,
    /// Uses IPv6 addresses when true, IPv4 otherwise.
    pub v6: bool,
    /// Whether each side's `remote_allow_list` denies the peer's address on this path.
    pub denied: [bool; 2],
}

/// Network move event for one side: paths in `gone` fail in both directions,
/// and `alias: Some((from, to))` redirects logical path `from` onto physical
/// path `to` (which comes up) so the peer observes a new source address.
#[derive(Clone, Debug)]
pub struct Move {
    pub side: usize,
    pub gone: Vec<usize>,
    pub alias: Option<(usize, usize)>,
    /// Whether the moving side receives a network change notification.
    pub seen: bool,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub name: &'static str,
    pub paths: Vec<PathCfg>,
    /// Initial path index for each side from the handshake (`None` means relay).
    pub start: [Option<usize>; 2],
    /// Sides configured as hubs (or with promotion disabled), which do not initiate rounds.
    pub hub: [bool; 2],
    /// Side that leads path selection unless one side is a hub.
    pub leader: usize,
    /// Each side's path class for the injector/victim address (`None` disables it).
    pub injector: Option<[Class; 2]>,
    /// Number of packets the injector may copy and race.
    pub races: u8,
    /// Number of arbitrary packets the network may drop.
    pub losses: u8,
    /// Number of punch requests the network may drop.
    pub punch_losses: u8,
    /// When true, the tunnel must recover via punch requests rather than path death unless disturbed.
    pub quick: bool,
    /// Number of data packets each side sends.
    pub sends: [u8; 2],
    /// `(path, direction)` entries that may flip once; `BOTH` flips both directions together.
    pub toggles: Vec<(usize, usize)>,
    pub moves: Vec<Move>,
    pub relay: bool,
    /// Sides isolated to relay-only mode (no direct addresses allowed, no candidates shared, no direct packets accepted).
    pub isolated: [bool; 2],
    /// Path whose address each side's lighthouse observes (`None` means no lighthouse). Punch requests travel through it.
    pub public: [Option<usize>; 2],
    /// Number of idle periods past NAT timeouts that may occur.
    pub idles: u8,
    /// Number of timer passes that may observe partially applied receive stamps.
    pub torn: u8,
    /// Side acting as a malicious peer, if any, and how many lies it may inject.
    pub liar: Option<usize>,
    pub lies: u8,
    /// When true, packets arrive within [`Config::delay`] before timers expire; otherwise up to `UNTIMED_DELAY` late.
    pub timely: bool,
    /// Maximum in-flight delay under the timing assumption (zero means delivery before time advances).
    pub delay: Duration,
    pub horizon: Duration,
    pub mutants: Vec<Mutant>,
}

impl Config {
    fn addr(&self, q: usize, x: usize) -> SocketAddr {
        let ip: IpAddr = if self.paths[q].v6 {
            Ipv6Addr::new(0x2001, 0xdb8, q as u16 + 1, 0, 0, 0, 0, x as u16 + 1).into()
        } else {
            Ipv4Addr::new(10, q as u8 + 1, 0, x as u8 + 1).into()
        };
        SocketAddr::new(ip, 4242)
    }

    /// Returns the logical path index for `x` whose peer address is `a`.
    fn logical_to(&self, x: usize, a: SocketAddr) -> Option<usize> {
        (0..self.paths.len()).find(|&q| self.addr(q, other(x)) == a)
    }

    fn allowed(&self, x: usize, a: SocketAddr) -> bool {
        !self.isolated[x]
            && self
                .logical_to(x, a)
                .is_none_or(|q| !self.paths[q].denied[x])
    }

    fn usable(&self, q: usize) -> bool {
        SIDES
            .iter()
            .all(|&x| !self.isolated[x] && !self.paths[q].denied[x])
    }
}

fn injector_addr() -> SocketAddr {
    "198.51.100.66:31337".parse().unwrap()
}

/// Session ordering key `(lamport, initiator)` shared by both ends to break
/// ties between crossing handshakes.
pub type Ord = (u8, u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Data,
    Keepalive,
    Probe(Token),
    Reply(Token),
    Msg1,
    Msg2,
    /// Punch request carrying a bitmask of the sender's candidate physical paths.
    Punch(u8),
}

impl Kind {
    fn is_data(self) -> bool {
        matches!(self, Kind::Data)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Packet {
    pub to: u8,
    /// Source address as seen by the receiver (`None` when relayed).
    pub src: Option<SocketAddr>,
    /// Physical path traversed (`None` for the relay or injector).
    pub phys: Option<u8>,
    /// Sender-assigned packet number shared by a packet and its copies.
    pub id: u16,
    /// Session order (or handshake order for `Msg1`/`Msg2`).
    pub ord: Ord,
    pub kind: Kind,
    /// Sender's path clock carried in the packet header.
    pub clock: Clock,
    /// Highest roam-eligible receiver packet number accepted on this session (`0` if none).
    pub ack: u16,
    /// Latest delivery time.
    pub due: Duration,
    /// True for injector copies and liar-spoofed packets.
    pub forged: bool,
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let to = ["a", "b"][self.to as usize];
        let kind = match self.kind {
            Kind::Probe(t) => format!("Probe({})", t[1]),
            Kind::Reply(t) => format!("Reply({})", t[1]),
            k => format!("{k:?}"),
        };
        let from = self.src.map_or("relay".to_string(), |s| s.to_string());
        write!(
            f,
            "{kind} #{} s{}.{} to {to} from {from}",
            self.id, self.ord.0, self.ord.1
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Side {
    pub m: PeerPath,
    /// Peer addresses known to this side (remote list).
    pub known: BTreeSet<SocketAddr>,
    /// Mapping from logical path index to physical path index.
    pub view: Vec<u8>,
    pub timers: Stamps<Plain>,
    pub sends: u8,
    pub tokens: u16,
    pub next_id: u16,
    /// First packet number sent since data last went unanswered; an ack past this clears the wait.
    pub mark: u16,
    /// True when nothing has arrived since the last idle period.
    pub idle: bool,
    /// Abstract session state: newest proven session (`top`), highest peer
    /// packet number on `top`, active send session, in-flight handshake, and
    /// highest Lamport clock observed.
    pub top: Ord,
    pub top_id: Option<u16>,
    pub send_ord: Ord,
    pub pending: Option<Ord>,
    pub lamport: u8,
    /// Newest peer `Msg1` order accepted.
    pub accepted: Option<Ord>,
    /// Newest peer handshake answered and the source address its `Msg1` arrived from.
    pub answered: Option<(Ord, Option<SocketAddr>)>,
}

impl Side {
    /// Ack number for session `ord`: one past the newest roam-eligible peer
    /// packet on `top`, or `0` if none.
    fn ack(&self, ord: Ord) -> u16 {
        match self.top_id {
            Some(id) if ord == self.top => id + 1,
            _ => 0,
        }
    }
}

/// Model-level property violations not tracked by [`PathCheck`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Violation {
    Gate {
        side: usize,
        packet: Packet,
    },
    Isolation {
        side: usize,
        to: SocketAddr,
        kind: Kind,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    pub now: Duration,
    pub sides: [Side; 2],
    pub up: Vec<[bool; 2]>,
    pub holes: Vec<[bool; 2]>,
    pub flight: Vec<Packet>,
    pub losses: u8,
    pub punch_losses: u8,
    pub races: u8,
    pub lies: u8,
    pub idles: u8,
    pub torn: u8,
    pub toggles: Vec<(u8, u8)>,
    pub moves: Vec<u8>,
    /// True once any packet has been lost, raced, or forged.
    pub disturbed: bool,
    /// Total remote switches caused by path death.
    pub deaths: u8,
    /// Whether each side has sent its post-settlement packet.
    pub finale: [bool; 2],
    /// Ghost counter of packets sent by the honest side to the victim address.
    pub to_victim: u8,
    pub violation: Option<Violation>,
    pub check: PathCheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Deliver(usize),
    Lose(usize),
    Race(usize),
    Send(usize),
    /// Advances logical time to the next deadline.
    Advance,
    Toggle(usize),
    Move(usize),
    Idle,
    Resume(usize),
    /// Malicious peer injects spoofed data or a spoofed probe.
    Lie(u8, Lie),
    /// Runs the receiver's timer pass mid-receive for packet `.0`, applying the
    /// stamp subset in bitmask `.1` (last answer, last receive, peer data)
    /// before the tick.
    Torn(usize, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lie {
    SpoofData,
    SpoofProbe,
}

pub struct PathModel {
    pub cfg: Config,
}

struct ModelView<'a> {
    cfg: &'a Config,
    x: usize,
    side: &'a Side,
    /// Peer timers visible to the machine (possibly torn by `Step::Torn`).
    timers: &'a Stamps<Plain>,
}

impl View<ModelTypes> for ModelView<'_> {
    fn hub(&self) -> bool {
        self.cfg.hub[self.x]
    }
    fn leads(&self) -> bool {
        let x = self.x;
        !self.cfg.hub[x] && (self.cfg.hub[other(x)] || x == self.cfg.leader)
    }
    fn class(&self, a: SocketAddr) -> Class {
        if a == injector_addr() {
            return self.cfg.injector.map_or(Class::Public, |c| c[self.x]);
        }
        self.cfg
            .logical_to(self.x, a)
            .map_or(Class::Public, |q| self.cfg.paths[q].class[self.x])
    }
    fn v6(&self, a: SocketAddr) -> bool {
        is_v6(a)
    }
    fn usable(&self, a: SocketAddr) -> bool {
        usable_candidate(a.ip())
    }
    fn candidates(&self) -> Addrs {
        Addrs::of(self.side.known.iter().copied())
    }
    fn allowed(&self, a: SocketAddr) -> bool {
        self.cfg.allowed(self.x, a)
    }
    fn relay(&self) -> bool {
        self.cfg.relay
    }
    fn dead_since(&self) -> Option<Instant> {
        stamp_at(self.timers.dead_since())
    }
    fn last_peer_data(&self) -> Option<Instant> {
        stamp_at(self.timers.last_peer_data())
    }
    fn last_tx(&self) -> Option<Instant> {
        stamp_at(self.timers.last_tx())
    }
    fn last_rx(&self) -> Option<Instant> {
        stamp_at(self.timers.last_rx())
    }
    fn mutant(&self, m: Mutant) -> bool {
        self.cfg.mutants.contains(&m)
    }
}

struct ModelRandom<'a> {
    x: usize,
    tokens: &'a mut u16,
}

impl Random<ModelTypes> for ModelRandom<'_> {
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

impl PathModel {
    fn phys(&self, s: &State, x: usize, l: usize) -> usize {
        s.sides[x].view[l] as usize
    }

    /// Returns the side whose path key decides path ranking (`real_key`).
    fn leader(&self) -> usize {
        match self.cfg.hub {
            [true, _] => B,
            [_, true] => A,
            _ => self.cfg.leader,
        }
    }

    /// Returns the true key of `x`'s remote from the leader's perspective.
    fn truth(&self, s: &State, x: usize, r: Remote) -> Option<Key> {
        let l = self.leader();
        match r {
            Remote::None => None,
            Remote::Relay => Some(RELAY_KEY),
            Remote::Direct(a) if a == injector_addr() => Some(Key(
                self.cfg.injector.map_or(Class::Public, |c| c[l]),
                false,
            )),
            Remote::Direct(_) => {
                let c = &self.cfg.paths[self.path_to(s, x, r).unwrap_or(0)];
                Some(Key(c.class[l], c.v6))
            }
        }
    }

    /// Returns the physical path index for `x`'s remote (`None` for relay or none).
    fn path_to(&self, s: &State, x: usize, r: Remote) -> Option<usize> {
        let l = self.cfg.logical_to(x, r.addr()?)?;
        Some(self.phys(s, x, l))
    }

    fn delivers(&self, s: &State, q: usize, x: usize) -> bool {
        let o = other(x);
        s.up[q][x] && (!self.cfg.paths[q].nat[o] || s.holes[q][o])
    }

    fn works(&self, s: &State, q: usize) -> bool {
        s.up[q][A] && s.up[q][B]
    }

    fn step_machine(&self, s: &State, x: usize, ev: Event) -> (PeerPath, u16, Vec<Action>) {
        self.step_machine_reading(s, x, ev, &s.sides[x].timers)
    }

    fn step_machine_reading(
        &self,
        s: &State,
        x: usize,
        ev: Event,
        timers: &Stamps<Plain>,
    ) -> (PeerPath, u16, Vec<Action>) {
        let side = &s.sides[x];
        let (mut m, mut tokens, mut out) = (side.m.clone(), side.tokens, Vec::new());
        let view = ModelView {
            cfg: &self.cfg,
            x,
            side,
            timers,
        };
        let mut random = ModelRandom {
            x,
            tokens: &mut tokens,
        };
        m.handle(&mut Now(at(s.now)), ev, &view, &mut random, &mut out);
        (m, tokens, out)
    }

    fn handle(&self, s: &mut State, x: usize, ev: Event) {
        let (m, tokens, out) = self.step_machine(s, x, ev);
        s.sides[x].m = m;
        s.sides[x].tokens = tokens;
        self.run(s, x, out);
    }

    fn run(&self, s: &mut State, x: usize, out: Vec<Action>) {
        // The node ticks on its next timer pass; run it immediately in the model.
        let wake = out.contains(&Action::Wake);
        for a in out {
            match a {
                Action::Probe { to, token } => {
                    s.check.probe_sent(x, token, to);
                    self.send(s, x, Some(to), Kind::Probe(token));
                }
                Action::ProbeReply { to, token } => {
                    self.send(s, x, Some(to), Kind::Reply(token));
                }
                Action::Wake | Action::WantRelay => {}
                Action::Punch(_) => {
                    // Send both over the active direct path and through the lighthouse.
                    let c = Kind::Punch(self.own_paths(s, x));
                    if let Remote::Direct(r) = s.sides[x].m.remote() {
                        self.send(s, x, Some(r), c);
                    }
                    self.send(s, x, None, c);
                }
                Action::Rehandshake => {
                    s.sides[x].timers.mark_dead(timers::stamp(s.now));
                    self.rehandshake(s, x);
                }
                Action::Keepalive => self.send_tunnel(s, x, Kind::Keepalive),
                Action::Note(Note::Moved { from, to, why }) => self.moved(s, x, from, to, why),
                Action::Note(_) => {}
            }
        }
        if wake {
            self.handle(s, x, Event::Tick);
        }
    }

    fn moved(&self, s: &mut State, x: usize, from: Remote, to: Remote, why: Why) {
        if why == Why::Death {
            s.deaths = s.deaths.saturating_add(1);
        }
        let judge = Judge {
            potential: self.cfg.liar.is_none(),
            false_death: self.cfg.timely && !s.disturbed && self.cfg.liar.is_none(),
            // Rate checks apply to flapping links, not 20 s delayed packets
            // where successive deaths are expected.
            rate: self.cfg.timely && self.cfg.liar.is_none(),
        };
        let now = at(s.now);
        let mut c = s.check.clone();
        c.remote_changed(now, x, from, to, why, judge, &ModelWorld { m: self, s });
        s.check = c;
    }

    fn same_path(&self, s: &State, x: usize, rx: Remote, ro: Remote) -> bool {
        match (rx, ro) {
            (Remote::Relay, Remote::Relay) => true,
            (Remote::Direct(_), Remote::Direct(_)) => {
                let p = self.path_to(s, x, rx);
                p.is_some() && p == self.path_to(s, other(x), ro)
            }
            _ => false,
        }
    }

    /// Allocates a new session order strictly greater than any seen by `x`.
    fn next_ord(&self, s: &mut State, x: usize) -> Ord {
        let sd = &mut s.sides[x];
        sd.lamport = sd.lamport.saturating_add(1);
        (sd.lamport, x as u8)
    }

    /// Bitmask of physical paths `x` advertises (all up non-NAT paths plus its
    /// lighthouse-observed path).
    fn own_paths(&self, s: &State, x: usize) -> u8 {
        let mut m = 0u8;
        if let Some(l) = self.cfg.public[x] {
            m |= 1 << self.phys(s, x, l);
        }
        for (q, p) in self.cfg.paths.iter().enumerate() {
            let f = self.phys(s, x, q);
            if !p.nat[x] && s.up[f][x] {
                m |= 1 << f;
            }
        }
        m
    }

    fn cands(&self, x: usize, m: u8) -> Candidates {
        let v: Vec<SocketAddr> = (0..self.cfg.paths.len())
            .filter(|q| m & (1 << q) != 0)
            .map(|q| self.cfg.addr(q, x))
            .collect();
        Candidates::new(&v)
    }

    /// Returns candidate addresses `x` shares (empty when isolated to relay-only).
    fn own_cands(&self, s: &State, x: usize) -> Candidates {
        if self.cfg.isolated[x] {
            return Candidates::default();
        }
        self.cands(x, self.own_paths(s, x))
    }

    fn send(&self, s: &mut State, x: usize, to: Option<SocketAddr>, kind: Kind) {
        let o = s.sides[x].send_ord;
        self.send_ord(s, x, to, kind, o);
    }

    fn send_ord(&self, s: &mut State, x: usize, to: Option<SocketAddr>, kind: Kind, ord: Ord) {
        let id = s.sides[x].next_id;
        if matches!(kind, Kind::Data | Kind::Keepalive)
            && s.sides[x].timers.sent(timers::stamp(s.now), kind.is_data())
        {
            s.sides[x].mark = id;
        }
        s.sides[x].next_id += 1;
        let ack = s.sides[x].ack(ord);
        let o = other(x);
        if to == Some(injector_addr()) {
            if self.cfg.liar.is_some_and(|l| l != x) {
                s.to_victim = s.to_victim.saturating_add(1);
            }
            return;
        }
        let due = s.now + max_delay(self.cfg.timely, self.cfg.delay);
        let Some(to) = to else {
            // The lighthouse relays handshakes and punch requests; data requires a configured relay.
            let control = matches!(kind, Kind::Msg1 | Kind::Msg2 | Kind::Punch(_));
            if self.cfg.relay || (control && self.cfg.public[x].is_some()) {
                s.flight.push(Packet {
                    to: o as u8,
                    src: None,
                    phys: None,
                    id,
                    ord,
                    kind,
                    clock: s.sides[x].m.clock(),
                    ack,
                    due,
                    forged: false,
                });
            }
            return;
        };
        let Some(l) = self.cfg.logical_to(x, to) else {
            return;
        };
        // Isolated sides must never send packets to disallowed direct addresses.
        if !self.cfg.allowed(x, to) {
            s.violation
                .get_or_insert(Violation::Isolation { side: x, to, kind });
            return;
        }
        let q = self.phys(s, x, l);
        if !s.up[q][x] {
            return;
        }
        s.holes[q][x] = true;
        s.flight.push(Packet {
            to: o as u8,
            src: Some(self.src(s, x, q)),
            phys: Some(q as u8),
            id,
            ord,
            kind,
            clock: s.sides[x].m.clock(),
            ack,
            due,
            forged: false,
        });
    }

    /// Returns `x`'s source address on physical path `q`. If only the peer moved
    /// onto `q` as an alias for logical path `l`, `x` still sends from its
    /// address on `l`.
    fn src(&self, s: &State, x: usize, q: usize) -> SocketAddr {
        let o = other(x);
        (0..self.cfg.paths.len())
            .find(|&l| l != q && self.phys(s, o, l) == q && self.phys(s, x, l) == l)
            .map_or(self.cfg.addr(q, x), |l| self.cfg.addr(l, x))
    }

    /// Sends tunnel traffic to the current remote and records it for the known-remotes check.
    fn send_tunnel(&self, s: &mut State, x: usize, kind: Kind) {
        match s.sides[x].m.remote() {
            Remote::Direct(r) => {
                if self.cfg.liar != Some(x) {
                    s.check.data(x, Remote::Direct(r));
                }
                self.send(s, x, Some(r), kind);
            }
            Remote::Relay => self.send(s, x, None, kind),
            Remote::None => {
                if s.sides[x].timers.sent(timers::stamp(s.now), kind.is_data()) {
                    s.sides[x].mark = s.sides[x].next_id;
                }
            }
        }
    }

    /// Starts a new handshake by sending `Msg1` to all known direct addresses
    /// and the relay/lighthouse.
    fn rehandshake(&self, s: &mut State, x: usize) {
        let o = self.next_ord(s, x);
        s.sides[x].pending = Some(o);
        // Isolated sides send Msg1 only via the lighthouse.
        let known: Vec<SocketAddr> = s.sides[x].known.iter().copied().collect();
        for a in known.into_iter().filter(|_| !self.cfg.isolated[x]) {
            self.send_ord(s, x, Some(a), Kind::Msg1, o);
        }
        if self.cfg.relay || self.cfg.public[x].is_some() {
            self.send_ord(s, x, None, Kind::Msg1, o);
        }
    }

    /// Returns whether `pkt` passes NAT filtering and isolation checks at its destination.
    fn arrives(&self, s: &State, pkt: &Packet) -> bool {
        let x = pkt.to as usize;
        // Filtering NAT drops packets without an open pinhole (forged packets always miss).
        if let Some(q) = pkt.phys {
            let q = q as usize;
            if self.cfg.paths[q].nat[x] && (!s.holes[q][x] || pkt.forged) {
                return false;
            }
        }
        // Isolated sides drop direct packets; disallowed addresses cannot complete handshakes.
        let handshake = matches!(pkt.kind, Kind::Msg1 | Kind::Msg2);
        !(self.cfg.isolated[x] && pkt.src.is_some()
            || handshake && pkt.src.is_some_and(|a| !self.cfg.allowed(x, a)))
    }

    /// Updates the receiver's peer timer stamps for `pkt` (excluding `peer_data`,
    /// which is recorded in [`PathModel::deliver`]).
    fn received(&self, s: &State, pkt: &Packet, timers: &Stamps<Plain>) {
        let x = pkt.to as usize;
        let probed = match pkt.kind {
            Kind::Reply(t) => s.sides[x].m.sent(&t),
            _ => None,
        };
        let probed = probed.filter(|_| pkt.src.is_some()).map(|p| node::Probed {
            to: p.to,
            challenge: p.challenge,
        });
        // Packet IDs are monotonic across sessions, so `ack > mark` confirms a
        // packet sent at or after the mark (`ack` is one past the newest acked ID).
        let session = !matches!(pkt.kind, Kind::Msg1 | Kind::Msg2);
        let acked = session && pkt.ack > s.sides[x].mark;
        let answer = node::answers(pkt.src, acked, probed);
        timers.received(timers::stamp(s.now), pkt.kind.is_data(), answer);
    }

    fn deliver(&self, s: &mut State, i: usize) {
        let pkt = s.flight.remove(i);
        let x = pkt.to as usize;
        if !self.arrives(s, &pkt) {
            return;
        }
        // Drop remaining copies as replays; liar packets have distinct IDs.
        s.flight
            .retain(|p| !(p.to == pkt.to && p.id == pkt.id && p.forged == pkt.forged));
        let now = s.now;
        self.received(s, &pkt, &s.sides[x].timers);
        s.sides[x].idle = false;
        {
            let sd = &mut s.sides[x];
            sd.lamport = sd.lamport.max(pkt.ord.0);
        }
        // Abstract session tracking: any session packet makes its session usable
        // and proven, `top` tracks the newest proven session, and only the newest
        // data/keepalive packet on `top` may roam.
        let mut roams = false;
        let handshake = matches!(pkt.kind, Kind::Msg1 | Kind::Msg2);
        if !handshake {
            let sd = &mut s.sides[x];
            sd.send_ord = sd.send_ord.max(pkt.ord);
            if pkt.ord > sd.top {
                sd.top = pkt.ord;
                sd.top_id = None;
            }
            // Probes and replies intentionally traverse alternate paths and do not roam.
            if pkt.ord == sd.top
                && matches!(pkt.kind, Kind::Data | Kind::Keepalive)
                && sd.top_id.is_none_or(|m| pkt.id > m)
            {
                sd.top_id = Some(pkt.id);
                roams = true;
            }
        }
        if roams && pkt.kind.is_data() {
            s.sides[x].timers.peer_data(timers::stamp(now));
        }
        match pkt.kind {
            Kind::Data | Kind::Keepalive => {
                if let Some(src) = pkt.src {
                    s.check.authenticated(x, src);
                }
                let ev = Event::Rx {
                    from: pkt.src,
                    clock: pkt.clock,
                };
                let gates = s.sides[x].m.gates();
                if gates.rx_needed(pkt.src, roams, pkt.clock) {
                    self.handle(s, x, ev);
                } else if roams && s.violation.is_none() {
                    let (m, _, out) = self.step_machine(s, x, ev);
                    if m != s.sides[x].m || !out.is_empty() {
                        s.violation = Some(Violation::Gate {
                            side: x,
                            packet: pkt,
                        });
                    }
                }
                if pkt.kind == Kind::Data {
                    if s.sides[x].m.gates().check_due(at(s.now)) {
                        self.handle(s, x, Event::TrafficCheck);
                    }
                    self.send_tunnel(s, x, Kind::Keepalive);
                }
            }
            Kind::Probe(token) => self.handle(
                s,
                x,
                Event::Probe {
                    from: pkt.src,
                    token,
                },
            ),
            Kind::Reply(token) => {
                if let Some(src) = pkt.src
                    && !pkt.forged
                {
                    s.check.reply(x, token, src);
                }
                self.handle(
                    s,
                    x,
                    Event::Reply {
                        from: pkt.src,
                        token,
                    },
                );
            }
            Kind::Msg1 => {
                // Accept only a newer Msg1 order than previously accepted, or
                // a retry of the currently answered round.
                let sd = &mut s.sides[x];
                if sd.accepted.is_some_and(|a| pkt.ord < a) {
                    return;
                }
                let copy = sd.accepted == Some(pkt.ord);
                let waiting = sd.answered.is_some_and(|a| a.0 == pkt.ord);
                let ours_wins = sd.pending.is_some_and(|o| o > pkt.ord);
                match message1(copy, waiting, ours_wins) {
                    Message1::Replayed => return,
                    Message1::Again => {
                        self.send_ord(s, x, pkt.src, Kind::Msg2, pkt.ord);
                        return;
                    }
                    Message1::Crossed => {
                        sd.accepted = Some(pkt.ord);
                        return;
                    }
                    Message1::Answer => sd.accepted = Some(pkt.ord),
                }
                // A higher peer Msg1 supersedes our pending round.
                let sd = &mut s.sides[x];
                sd.pending = None;
                sd.answered = Some((pkt.ord, pkt.src));
                // Responder sends Msg2 back along the incoming path.
                if let Some(src) = pkt.src {
                    s.sides[x].known.insert(src);
                }
                self.send_ord(s, x, pkt.src, Kind::Msg2, pkt.ord);
                // A handshake's source address can become the remote even if
                // raced (the original becomes a replay).
                if let Some(src) = pkt.src {
                    s.check.handshake(x, src);
                }
                let cands = self.own_cands(s, other(x));
                self.handle(
                    s,
                    x,
                    Event::Handshake {
                        from: pkt.src,
                        message2: false,
                        cands,
                        dead: false,
                    },
                );
            }
            Kind::Msg2 => {
                // Answer to our pending round; begin sending on the new session immediately.
                if let Some(o) = s.sides[x].pending
                    && o == pkt.ord
                {
                    let sd = &mut s.sides[x];
                    sd.pending = None;
                    sd.send_ord = sd.send_ord.max(o);
                }
                if let Some(src) = pkt.src {
                    s.check.handshake(x, src);
                }
                let cands = self.own_cands(s, other(x));
                self.handle(
                    s,
                    x,
                    Event::Handshake {
                        from: pkt.src,
                        message2: true,
                        cands,
                        dead: false,
                    },
                );
                self.send_tunnel(s, x, Kind::Keepalive);
            }
            Kind::Punch(m) => {
                // Only add addresses permitted by the side's allow list.
                let cands = self.cands(other(x), m);
                let allowed = cands.iter().filter(|a| self.cfg.allowed(x, *a));
                s.sides[x].known.extend(allowed);
                self.handle(s, x, Event::PunchRequest { cands });
            }
        }
    }

    fn move_side(&self, s: &mut State, m: &Move) {
        let x = m.side;
        for &g in &m.gone {
            s.up[g] = [false; 2];
        }
        if let Some((from, to)) = m.alias {
            s.sides[x].view[from] = to as u8;
            s.up[to] = [true; 2];
        }
        if m.seen {
            self.handle(s, x, Event::NetworkChange);
        }
    }

    /// Earliest pending wake-up or packet delivery deadline after `s.now`.
    fn next_due(&self, s: &State) -> Option<Duration> {
        let mut w: Vec<Duration> = Vec::new();
        for sd in &s.sides {
            if let Some(t) = sd.m.next_wake() {
                w.push(since(t));
            }
        }
        w.extend(s.flight.iter().map(|p| p.due));
        w.into_iter().filter(|t| *t > s.now).min()
    }

    fn fire(&self, s: &mut State) {
        let now = s.now;
        for x in SIDES {
            if s.sides[x].m.next_wake().is_some_and(|t| at(now) >= t) {
                self.handle(s, x, Event::Tick);
            }
        }
    }

    /// True when all sends, post-settlement packets, and machine activity have finished.
    fn quiet(&self, s: &State) -> bool {
        s.finale == [true; 2] && self.settled(s)
    }

    fn settled(&self, s: &State) -> bool {
        s.flight.is_empty()
            && s.sides.iter().all(|sd| {
                sd.sends == 0
                    && sd.m.idle()
                    && !(sd.timers.dead_since().is_some()
                        && matches!(sd.m.remote(), Remote::Direct(_)))
            })
    }
}

impl Model for PathModel {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        let c = &self.cfg;
        let mut sides = SIDES.map(|x| {
            // Exclude denied addresses from the initial remote list.
            let mut known: BTreeSet<SocketAddr> = (0..c.paths.len())
                .filter(|&q| c.paths[q].known[x] && !c.paths[q].denied[x])
                .map(|q| c.addr(q, other(x)))
                .collect();
            let start = c.start[x].map(|q| c.addr(q, other(x)));
            known.extend(start);
            Side {
                m: PeerPath::new(&mut Now(at(Duration::ZERO))),
                known,
                view: (0..c.paths.len() as u8).collect(),
                timers: {
                    let t = Stamps::<Plain>::default();
                    t.last_rx.put(timers::stamp(Duration::ZERO));
                    t.last_tx.put(timers::stamp(Duration::ZERO));
                    t
                },
                sends: c.sends[x],
                tokens: 0,
                next_id: 0,
                mark: 0,
                idle: false,
                top: (0, 0),
                top_id: None,
                send_ord: (0, 0),
                pending: None,
                lamport: 0,
                accepted: None,
                answered: None,
            }
        });
        // Initialize each path machine on its starting handshake address.
        for x in SIDES {
            let start = c.start[x].map(|q| c.addr(q, other(x)));
            let side = &sides[x];
            let mut m = side.m.clone();
            let view = ModelView {
                cfg: c,
                x,
                side,
                timers: &side.timers,
            };
            m.start(&mut Now(at(Duration::ZERO)), start, &view, &mut Vec::new());
            sides[x].m = m;
        }
        let mut check = PathCheck::default();
        for x in SIDES {
            check.start(x, sides[x].m.remote());
        }
        let mut st = State {
            now: Duration::ZERO,
            sides,
            up: c.paths.iter().map(|p| p.up).collect(),
            holes: c
                .paths
                .iter()
                .map(|p| [!p.nat[0] || p.open, !p.nat[1] || p.open])
                .collect(),
            flight: Vec::new(),
            losses: c.losses,
            punch_losses: c.punch_losses,
            races: c.races,
            lies: c.lies,
            idles: c.idles,
            torn: c.torn,
            toggles: c.toggles.iter().map(|&(p, d)| (p as u8, d as u8)).collect(),
            moves: (0..c.moves.len() as u8).collect(),
            disturbed: false,
            deaths: 0,
            finale: [false; 2],
            to_victim: 0,
            violation: None,
            check,
        };
        // Deliver the initial handshake's candidate addresses to each path
        // machine; the first traffic check will wake its first probing round.
        for x in SIDES {
            let cands = self.own_cands(&st, other(x));
            let from = c.start[x].map(|q| c.addr(q, other(x)));
            let ev = Event::Handshake {
                from,
                message2: x == A,
                cands,
                dead: false,
            };
            let (m, tokens, _) = self.step_machine(&st, x, ev);
            st.sides[x].m = m;
            st.sides[x].tokens = tokens;
        }
        vec![st]
    }

    fn actions(&self, s: &State, out: &mut Vec<Step>) {
        if s.violation.is_some() || s.check.violation.is_some() {
            return;
        }
        let mut seen = BTreeSet::new();
        for (i, p) in s.flight.iter().enumerate() {
            if !seen.insert((p.to, p.src, p.kind, p.forged)) {
                continue;
            }
            out.push(Step::Deliver(i));
            if s.losses > 0 || (s.punch_losses > 0 && matches!(p.kind, Kind::Punch(_))) {
                out.push(Step::Lose(i));
            }
            if s.races > 0 && p.src.is_some() && !p.forged {
                out.push(Step::Race(i));
            }
            // Exclude masks 0 and 7 because all-before and all-after are
            // already covered by normal interleavings.
            if s.torn > 0 && self.arrives(s, p) {
                out.extend((1..7).map(|m| Step::Torn(i, m)));
            }
        }
        for x in SIDES {
            if s.sides[x].sends > 0 {
                out.push(Step::Send(x));
            }
        }
        if self.settled(s) {
            for x in SIDES {
                if !s.finale[x] {
                    out.push(Step::Resume(x));
                }
            }
        }
        // Only trigger network changes while both sides still have sends remaining.
        if SIDES.iter().all(|&x| s.sides[x].sends > 0) {
            for i in 0..s.toggles.len() {
                out.push(Step::Toggle(i));
            }
            for i in 0..s.moves.len() {
                out.push(Step::Move(i));
            }
        }
        if s.idles > 0
            && s.flight.is_empty()
            && SIDES
                .iter()
                .all(|&x| s.sides[x].sends > 0 && s.sides[x].m.idle())
        {
            out.push(Step::Idle);
        }
        if s.lies > 0 && self.cfg.liar.is_some() {
            for l in 0..self.cfg.paths.len() as u8 {
                out.push(Step::Lie(l, Lie::SpoofData));
                out.push(Step::Lie(l, Lie::SpoofProbe));
            }
        }
        // Do not advance past a packet's delivery deadline or advance purely on
        // idle observation ticks when no machine work is pending.
        let pending = !s.flight.is_empty()
            || s.sides.iter().any(|sd| {
                !sd.m.idle()
                    || (sd.timers.dead_since().is_some()
                        && matches!(sd.m.remote(), Remote::Direct(_)))
            });
        if pending
            && s.now < self.cfg.horizon
            && self.next_due(s).is_some()
            && s.flight.iter().all(|p| p.due > s.now)
        {
            out.push(Step::Advance);
        }
    }

    fn next_state(&self, last: &State, step: Step) -> Option<State> {
        let mut s = last.clone();
        match step {
            Step::Deliver(i) => self.deliver(&mut s, i),
            Step::Lose(i) => {
                let p = s.flight.remove(i);
                if matches!(p.kind, Kind::Punch(_)) && s.punch_losses > 0 {
                    s.punch_losses -= 1;
                } else {
                    s.losses -= 1;
                }
                s.disturbed = true;
                // If a winning Msg1 is lost, clear the peer's superseded pending round.
                if p.kind == Kind::Msg1 {
                    let o = p.to as usize;
                    let ignored = s.sides[o].pending.is_some_and(|ord| {
                        ord < p.ord
                            && !s
                                .flight
                                .iter()
                                .any(|q| matches!(q.kind, Kind::Msg1 | Kind::Msg2) && q.ord == ord)
                    });
                    if ignored {
                        s.sides[o].pending = None;
                    }
                }
            }
            Step::Torn(i, mask) => {
                s.torn -= 1;
                let pkt = s.flight[i];
                let x = pkt.to as usize;
                let (before, after) = (s.sides[x].timers.clone(), s.sides[x].timers.clone());
                self.received(&s, &pkt, &after);
                let torn = before;
                if mask & 1 != 0 {
                    torn.last_answer.put(after.last_answer.get());
                }
                if mask & 2 != 0 {
                    torn.last_rx.put(after.last_rx.get());
                    torn.rx_first.put(after.rx_first.get());
                }
                if mask & 4 != 0 {
                    torn.peer_data.put(after.peer_data.get());
                }
                let (m, tokens, out) = self.step_machine_reading(&s, x, Event::Tick, &torn);
                s.sides[x].m = m;
                s.sides[x].tokens = tokens;
                self.run(&mut s, x, out);
                // Finish delivering the interrupted packet.
                if let Some(i) = s.flight.iter().position(|p| *p == pkt) {
                    self.deliver(&mut s, i);
                }
            }
            Step::Race(i) => {
                let p = s.flight[i];
                s.flight.push(Packet {
                    src: Some(injector_addr()),
                    forged: true,
                    ..p
                });
                s.races -= 1;
                s.disturbed = true;
            }
            Step::Send(x) => {
                s.sides[x].sends -= 1;
                if s.sides[x].idle {
                    s.sides[x].idle = false;
                    self.handle(&mut s, x, Event::IdleResume);
                }
                if s.sides[x].m.gates().check_due(at(s.now)) {
                    self.handle(&mut s, x, Event::TrafficCheck);
                }
                self.send_tunnel(&mut s, x, Kind::Data);
                if s.sides[x].m.remote() == Remote::None {
                    self.rehandshake(&mut s, x);
                }
            }
            Step::Resume(x) => {
                s.finale[x] = true;
                self.send_tunnel(&mut s, x, Kind::Data);
            }
            Step::Advance => {
                let next = self
                    .next_due(&s)
                    .unwrap_or(s.now + IDLE_STEP)
                    .min(s.now + IDLE_STEP)
                    .min(self.cfg.horizon);
                s.now = next;
                self.fire(&mut s);
            }
            Step::Toggle(i) => {
                let (p, d) = s.toggles.remove(i);
                for x in SIDES {
                    if d as usize == x || d as usize == BOTH {
                        let u = &mut s.up[p as usize][x];
                        *u = !*u;
                    }
                }
            }
            Step::Move(i) => {
                let m = &self.cfg.moves[s.moves.remove(i) as usize];
                self.move_side(&mut s, m);
            }
            Step::Idle => {
                s.idles -= 1;
                // Jump past NAT timeouts and IDLE_PUNCH_AFTER.
                s.now += IDLE_PUNCH_AFTER;
                for (q, pc) in self.cfg.paths.iter().enumerate() {
                    for x in SIDES {
                        if pc.nat[x] {
                            s.holes[q][x] = false;
                        }
                    }
                }
                for sd in &mut s.sides {
                    sd.idle = true;
                }
                self.fire(&mut s);
            }
            Step::Lie(l, lie) => {
                s.lies -= 1;
                s.disturbed = true;
                let liar = self.cfg.liar.expect("liar");
                let honest = other(liar);
                let q = self.phys(&s, liar, l as usize);
                let mut t = [0xffu8; PROBE_TOKEN_LEN];
                t[1] = s.lies;
                let (src, kind, real) = match lie {
                    Lie::SpoofData => (injector_addr(), Kind::Data, false),
                    Lie::SpoofProbe => (injector_addr(), Kind::Probe(t), false),
                };
                let arrives = if real {
                    self.delivers(&s, q, liar)
                } else {
                    !self.cfg.paths[q].nat[honest]
                };
                if arrives {
                    let id = s.sides[liar].next_id;
                    s.sides[liar].next_id += 1;
                    let ord = s.sides[liar].send_ord;
                    s.flight.push(Packet {
                        to: honest as u8,
                        src: Some(src),
                        phys: Some(q as u8),
                        id,
                        ord,
                        kind,
                        clock: s.sides[liar].m.clock(),
                        ack: s.sides[liar].ack(ord),
                        due: s.now + max_delay(self.cfg.timely, self.cfg.delay),
                        forged: !real,
                    });
                }
            }
        }
        let challenging = SIDES.map(|x| s.sides[x].m.challenging());
        let remotes = SIDES.map(|x| s.sides[x].m.remote());
        let mut c = s.check.clone();
        c.step(challenging, remotes, &ModelWorld { m: self, s: &s });
        c.retain_tokens(|x, t| {
            s.flight.iter().any(|p| match p.kind {
                Kind::Probe(pt) => p.to as usize != x && pt == *t,
                Kind::Reply(rt) => p.to as usize == x && rt == *t,
                _ => false,
            })
        });
        s.check = c;
        let now_stamp = timers::stamp(s.now);
        for x in SIDES {
            let live_tokens = s.sides[x].m.challenging()
                || !s.sides[x].m.probes().is_empty()
                || s.flight.iter().any(|p| match p.kind {
                    Kind::Probe(t) | Kind::Reply(t) => t[0] == x as u8,
                    _ => false,
                });
            if !live_tokens {
                s.sides[x].tokens = 0;
            }
            // Zero timer slots never read by `PathModel` and dead `dead_since` state.
            let t = &s.sides[x].timers;
            t.armed_at.put(0);
            t.rx_first.put(0);
            t.declared_dead.put(0);
            if s.sides[x].m.answered().is_none() {
                t.peer_data.put(0);
            }
            let recent = t.last_rx.get().max(t.last_tx.get());
            t.last_rx.put(recent);
            t.last_tx.put(recent);
            if t.dead_since().is_none() {
                t.tx_first.put(0);
                if t.last_answer.get() < now_stamp {
                    t.last_answer.put(0);
                }
            }
            // Order-preserving compression of live packet IDs originating from `x`:
            // preserves all `<`/`==`/`>` comparisons for `mark`, `top_id`, `id`,
            // `ack`, and replay dedup while keeping `next_id` intact for `no storm`.
            let o = other(x);
            let mut ids: Vec<u16> = Vec::with_capacity(s.flight.len() + 2);
            ids.push(s.sides[x].mark);
            if let Some(tid) = s.sides[o].top_id {
                ids.push(tid);
            }
            for p in &s.flight {
                if p.to as usize == o {
                    ids.push(p.id);
                } else if p.ack > 0 {
                    ids.push(p.ack - 1);
                }
            }
            ids.sort_unstable();
            ids.dedup();
            let rank = |v: u16| ids.binary_search(&v).expect("live id") as u16;
            s.sides[x].mark = rank(s.sides[x].mark);
            if let Some(tid) = &mut s.sides[o].top_id {
                *tid = rank(*tid);
            }
            for p in &mut s.flight {
                if p.to as usize == o {
                    p.id = rank(p.id);
                } else if p.ack > 0 {
                    p.ack = rank(p.ack - 1) + 1;
                }
            }
        }
        s.flight.sort();
        Some(s)
    }

    fn format_step(&self, last: &State, step: Step) -> Option<String> {
        Some(self.what(last, step))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("invariants", |_, s: &State| {
                s.sides.iter().all(|sd| sd.m.check_invariants().is_ok())
            }),
            Property::always("known remotes", |_, s: &State| holds(s, "known remotes")),
            Property::always("potential", |_, s: &State| holds(s, "potential")),
            Property::always("convergence", |m: &PathModel, s: &State| {
                if !m.cfg.timely || s.disturbed || m.cfg.liar.is_some() || !m.quiet(s) {
                    return true;
                }
                let (ra, rb) = (s.sides[A].m.remote(), s.sides[B].m.remote());
                let best = (0..m.cfg.paths.len())
                    .filter(|&q| {
                        m.works(s, q)
                            && m.cfg.usable(q)
                            && SIDES.iter().any(|&x| {
                                (0..m.cfg.paths.len()).any(|l| {
                                    s.sides[x].view[l] as usize == q
                                        && s.sides[x].known.contains(&m.cfg.addr(l, other(x)))
                                }) || s.sides[x].known.contains(&m.cfg.addr(q, other(x)))
                            })
                    })
                    .map(|q| {
                        let p = &m.cfg.paths[q];
                        Key(p.class[m.leader()], p.v6)
                    })
                    .max()
                    .or(m.cfg.relay.then_some(RELAY_KEY));
                if best.is_none() {
                    return true;
                }
                m.same_path(s, A, ra, rb) && m.truth(s, A, ra) >= best
            }),
            Property::always("no black hole", |m: &PathModel, s: &State| {
                if !m.cfg.timely || m.cfg.liar.is_some() || !m.quiet(s) {
                    return true;
                }
                let any = m.cfg.relay || (0..m.cfg.paths.len()).any(|q| m.works(s, q));
                !any || SIDES.iter().all(|&x| match s.sides[x].m.remote() {
                    Remote::Relay => m.cfg.relay,
                    Remote::Direct(_) => m
                        .path_to(s, x, s.sides[x].m.remote())
                        .is_some_and(|q| m.delivers(s, q, x)),
                    Remote::None => false,
                })
            }),
            Property::always("bounded traffic", |m: &PathModel, s: &State| {
                (!m.cfg.timely || s.flight.len() <= MAX_FLIGHT)
                    && s.to_victim <= PER_LIE * m.cfg.lies
            }),
            Property::always("no false death", |_, s: &State| holds(s, "no false death")),
            Property::always("no storm", |_, s: &State| {
                s.sides.iter().all(|x| x.next_id < MAX_SENT)
            }),
            Property::always("gates", |_, s: &State| {
                !matches!(s.violation, Some(Violation::Gate { .. }))
            }),
            Property::always("isolation", |_, s: &State| {
                !matches!(s.violation, Some(Violation::Isolation { .. }))
            }),
            Property::always("progress", |m: &PathModel, s: &State| {
                if !m.cfg.timely
                    || m.cfg.liar.is_some()
                    || s.violation.is_some()
                    || s.check.violation.is_some()
                {
                    return true;
                }
                let mut next = Vec::new();
                m.actions(s, &mut next);
                !next.is_empty() || m.quiet(s)
            }),
            Property::always("quick", |m: &PathModel, s: &State| {
                !m.cfg.quick || !m.cfg.timely || s.disturbed || s.deaths == 0
            }),
            Property::sometimes("quiet", |m: &PathModel, s: &State| {
                m.quiet(s) && s.toggles.is_empty() && s.moves.is_empty()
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

impl Checked for PathModel {
    type Config = Config;

    fn new(cfg: Config) -> PathModel {
        PathModel { cfg }
    }

    fn now(s: &State) -> Duration {
        s.now
    }

    fn what(&self, s: &State, step: Step) -> String {
        match step {
            Step::Deliver(i) | Step::Lose(i) | Step::Race(i) => {
                format!("{step:?}: {}", s.flight[i])
            }
            _ => format!("{step:?}"),
        }
    }

    fn describe(&self, s: &State) -> String {
        let mut o = String::new();
        for x in SIDES {
            let sd = &s.sides[x];
            let v = ModelView {
                cfg: &self.cfg,
                x,
                side: sd,
                timers: &sd.timers,
            };
            o += &format!(
                "  {}{}: remote {} ({:?}){}{}\n",
                ["a", "b"][x],
                if sd.m.leads() { " (leads)" } else { "" },
                sd.m.remote(),
                sd.m.key(&v),
                if sd.m.challenging() {
                    " challenging"
                } else {
                    ""
                },
                if sd.timers.dead_since().is_some() {
                    " unanswered"
                } else {
                    ""
                },
            );
        }
        for p in &s.flight {
            o += &format!("  in flight: {p}\n");
        }
        if s.to_victim > 0 {
            o += &format!("  sent to the victim: {}\n", s.to_victim);
        }
        if let Some(v) = &s.violation {
            o += &format!("  VIOLATION {v:?}\n");
        }
        if let Some(v) = &s.check.violation {
            o += &format!("  VIOLATION {v:?}\n");
        }
        o
    }
}

impl_cfg!(Config, PathModel, Mutant);

struct ModelWorld<'a> {
    m: &'a PathModel,
    s: &'a State,
}

impl check::World for ModelWorld<'_> {
    fn key(&self, x: usize, r: Remote) -> Option<Key> {
        self.m.truth(self.s, x, r)
    }

    fn delivers(&self, x: usize, r: Remote) -> bool {
        self.m
            .path_to(self.s, x, r)
            .is_some_and(|q| self.m.delivers(self.s, q, x) && self.m.delivers(self.s, q, other(x)))
    }
}

/// Search configuration for the Stateright checker.
#[derive(Clone, Copy, Debug)]
pub struct Opts {
    pub search: Search,
    pub threads: usize,
    /// Approximate state limit (`0` for unbounded).
    pub max_states: usize,
    /// Depth limit (`0` for unbounded).
    pub max_depth: usize,
}

/// State-space exploration strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Search {
    /// Exhaustive depth-first search.
    Dfs,
    /// Randomized simulation walks starting from the given seed.
    Random(u64),
}

/// Summary returned by [`check()`].
pub struct Report {
    pub states: usize,
    pub unique: usize,
    pub depth: usize,
    /// Whether the search exhausted the state space without hitting state or depth limits.
    pub complete: bool,
    /// Violated `always` properties paired with formatted counterexample traces.
    pub violations: Vec<(&'static str, String)>,
    /// `sometimes` properties that no explored state satisfied.
    pub never: Vec<&'static str>,
}

/// Model interface used by the generic runner and CLI.
pub trait Checked:
    Model<
        State: Hash + Clone + PartialEq + fmt::Debug + Send + Sync + 'static,
        Action: Clone + PartialEq + fmt::Debug + Send + Sync,
    > + Send
    + Sync
    + 'static
{
    type Config: Cfg<Model = Self>;

    fn new(cfg: Self::Config) -> Self;
    fn now(s: &Self::State) -> Duration;
    fn describe(&self, s: &Self::State) -> String;

    /// Formats a single step for counterexample traces.
    fn what(&self, _s: &Self::State, step: Self::Action) -> String {
        format!("{step:?}")
    }

    /// Maps a violated property name to the reported requirement name.
    fn violated(_s: &Self::State, property: &'static str) -> &'static str {
        property
    }

    /// Formats a counterexample path as step-by-step state snapshots.
    fn trace(&self, path: stateright::Path<Self::State, Self::Action>) -> String {
        let steps = path.into_vec();
        let mut out = format!("initial state:\n{}", self.describe(&steps[0].0));
        for w in steps.windows(2) {
            let (s, Some(step)) = (&w[0].0, w[0].1.clone()) else {
                continue;
            };
            let next = &w[1].0;
            let what = self.what(s, step);
            out += &format!("t={:?} {what}\n{}", Self::now(next), self.describe(next));
        }
        out
    }
}

/// Scenario configuration interface for the generic runner.
pub trait Cfg: Clone {
    type Model: Checked<Config = Self>;
    type Mutant;

    fn name(&self) -> &'static str;
    fn timely(&self) -> bool;
    /// Returns a copy of this scenario with the timing assumption enabled or disabled.
    fn timed(self, timely: bool) -> Self;
    /// Returns a copy of this scenario with a single rule mutated.
    fn mutant(self, name: &'static str, m: Self::Mutant) -> Self;
}

pub fn check<C: Cfg>(cfg: C, opts: Opts) -> Report {
    let mut b = C::Model::new(cfg).checker().threads(opts.threads);
    if opts.max_states > 0 {
        b = b.target_state_count(opts.max_states);
    }
    if opts.max_depth > 0 {
        b = b.target_max_depth(opts.max_depth);
    }
    match opts.search {
        Search::Dfs => report::<C::Model>(b.spawn_dfs().join(), opts),
        Search::Random(seed) => report::<C::Model>(
            b.spawn_simulation(seed, stateright::UniformChooser).join(),
            opts,
        ),
    }
}

fn report<M: Checked>(c: impl Checker<M>, opts: Opts) -> Report {
    let m = c.model();
    let (mut violations, mut never) = (Vec::new(), Vec::new());
    for p in m.properties() {
        match (c.discovery(p.name), p.expectation) {
            (Some(path), Expectation::Always) => {
                let name = M::violated(path.last_state(), p.name);
                violations.push((name, m.trace(path)));
            }
            (None, Expectation::Sometimes) => never.push(p.name),
            _ => {}
        }
    }
    let states = c.state_count();
    Report {
        states,
        unique: c.unique_state_count(),
        depth: c.max_depth(),
        complete: !matches!(opts.search, Search::Random(_))
            && (opts.max_states == 0 || states < opts.max_states)
            && opts.max_depth == 0,
        violations,
        never,
    }
}

/// Builds the full run list: each scenario both timely and untimed, followed
/// by expected-failure mutants and accepted risks.
pub fn runs<C: Cfg>(
    scenarios: Vec<C>,
    expected: Vec<(C, &'static str)>,
) -> Vec<(C, Option<&'static str>)> {
    let mut runs = Vec::new();
    for c in scenarios {
        runs.push((c.clone().timed(true), None));
        runs.push((c.timed(false), None));
    }
    runs.extend(expected.into_iter().map(|(c, p)| (c, Some(p))));
    runs
}

/// State budget when searching for a mutant's expected counterexample.
const MUTANT_STATES: usize = 20_000_000;

/// Generic CLI driver for a model.
///
/// `depth` bounds untimed DFS runs; `cap` is the default state limit for
/// timely DFS runs (`0` means unbounded).
pub fn cli<C: Cfg>(
    args: &[String],
    usage: &str,
    depth: usize,
    cap: usize,
    mut runs: Vec<(C, Option<&'static str>)>,
) -> ExitCode {
    let mut opts = Opts {
        search: Search::Dfs,
        threads: std::thread::available_parallelism().map_or(1, |n| n.get()),
        max_states: 2_000_000,
        max_depth: 0,
    };
    let mut states: Option<usize> = None;
    let mut searches: Vec<Search> = Vec::new();
    let mut seeds = 4;
    let mut names = Vec::new();
    let mut addr = "localhost:3000".to_string();
    let mut timing: Option<bool> = None;
    let mut it = args.iter().map(String::as_str);
    let mut cmd = "check";
    while let Some(a) = it.next() {
        let num = |it: &mut dyn Iterator<Item = &str>| -> usize {
            it.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| {
                eprintln!("{a} needs a number\n{usage}");
                std::process::exit(2)
            })
        };
        match a {
            "check" | "serve" | "list" if names.is_empty() && cmd == "check" => cmd = a,
            "--dfs" => searches.push(Search::Dfs),
            "--random" => searches.push(Search::Random(num(&mut it) as u64)),
            "--seeds" => seeds = num(&mut it),
            "--threads" => opts.threads = num(&mut it),
            "--states" => states = Some(num(&mut it)),
            "--depth" => opts.max_depth = num(&mut it),
            "--addr" => addr = it.next().unwrap_or_default().to_string(),
            "--timely" => timing = Some(true),
            "--untimed" => timing = Some(false),
            "-h" | "--help" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            n if !n.starts_with('-') => names.push(n.to_string()),
            _ => {
                eprintln!("unknown option {a}\n{usage}");
                return ExitCode::from(2);
            }
        }
    }
    runs.retain(|(c, _)| timing.is_none_or(|t| t == c.timely()));
    if !names.is_empty() {
        runs.retain(|(c, _)| names.iter().any(|n| n == c.name()));
    }
    if runs.is_empty() {
        eprintln!("no such scenario or mutant; `list` shows them");
        return ExitCode::from(2);
    }
    match cmd {
        "list" => {
            for (c, expect) in &runs {
                println!(
                    "{:<36} {:<8} {}",
                    c.name(),
                    if c.timely() { "timely" } else { "untimed" },
                    expect.map_or("all properties hold".to_string(), |p| format!(
                        "counterexample expected: {p}"
                    ))
                );
            }
            ExitCode::SUCCESS
        }
        "serve" => {
            let [(cfg, _)] = runs.as_slice() else {
                eprintln!("serve takes one scenario (and --timely or --untimed)\n{usage}");
                return ExitCode::from(2);
            };
            println!("exploring {} on http://{addr}", cfg.name());
            C::Model::new(cfg.clone())
                .checker()
                .threads(opts.threads)
                .serve(addr);
            ExitCode::SUCCESS
        }
        _ => {
            let chosen = !searches.is_empty();
            if !chosen {
                searches = vec![Search::Dfs];
                searches.extend((1..=seeds as u64).map(Search::Random));
            }
            let mut ok = true;
            for (cfg, expect) in runs {
                ok &= run_one(cfg, expect, &searches, chosen, states, (depth, cap), opts);
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run_one<C: Cfg>(
    cfg: C,
    expect: Option<&'static str>,
    searches: &[Search],
    chosen: bool,
    states: Option<usize>,
    (depth, cap): (usize, usize),
    opts: Opts,
) -> bool {
    let label = format!(
        "{} ({})",
        cfg.name(),
        if cfg.timely() { "timely" } else { "untimed" }
    );
    let mut found: Vec<&str> = Vec::new();
    let mut complete = false;
    for &search in searches {
        let t = std::time::Instant::now();
        // Timely runs use exhaustive DFS only; untimed runs combine random
        // walks with a depth-bounded DFS to avoid exhausting memory.
        let mut o = Opts { search, ..opts };
        if let Some(n) = states {
            o.max_states = n;
        }
        if !chosen {
            if cfg.timely() {
                if matches!(search, Search::Random(_)) {
                    continue;
                }
                // Mutants only need to be caught, so cap their search budget.
                o.max_states = states.unwrap_or(if expect.is_some() { MUTANT_STATES } else { cap });
            } else if search == Search::Dfs && o.max_depth == 0 {
                o.max_depth = depth;
            }
        }
        let r = check(cfg.clone(), o);
        println!(
            "== {label} {search:?}: {} states ({} unique), depth {}, {}{}, {:.1}s",
            r.states,
            r.unique,
            r.depth,
            if r.complete { "complete" } else { "truncated" },
            r.never
                .iter()
                .map(|p| format!(", never {p}"))
                .collect::<String>(),
            t.elapsed().as_secs_f64(),
        );
        complete |= r.complete;
        for (p, trace) in r.violations {
            if !found.contains(&p) {
                println!("-- {label}: {p} violated ({search:?}):\n{trace}");
                found.push(p);
            }
        }
    }
    let pass = match expect {
        Some(p) => found.contains(&p),
        None => found.is_empty(),
    };
    println!(
        "== {label}: {}{}",
        if pass { "as expected" } else { "UNEXPECTED" },
        if complete || !pass {
            ""
        } else {
            " (no search was complete)"
        },
    );
    pass
}
