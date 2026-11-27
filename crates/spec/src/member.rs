//! Sans-I/O single-member protocol wrapper around the session ([`crate::tunnel`])
//! and path ([`crate::path`]) state machines.
//!
//! Mirrors the production node glue (`PeerMut::handle`, `tunnel_io`, `path_io`,
//! `timers`): accepts an [`Input`] alongside [`Ctx`] and [`Clock`] and writes
//! outgoing messages to [`Outbox`].

use crate::tunnel::Held;
use clawbula_machines::path::Clock as PathClock;
use clawbula_machines::peer::{self, PeerMut};
use clawbula_machines::tunnel::Scope;

use crate::net::{Addr, HUB, NO_ADDR};
use crate::path::{self, Kept, Now, Path, Token, View};
use crate::tunnel::{self, Answer, Facts, Id, Model, Order, Retries, Tunnel, Why};
use crate::{Set, bit};
use clawbula_machines::node::{self as rules, App, Body, Dest, Direct, Kind, Packet, Route};

pub use crate::path::Remote;

/// Violation: application data arrived for an explicitly deleted session.
pub const DATA_ON_DELETED: &str = "data on a deleted session";

/// Violation: path packet emitted on a responder session not yet confirmed by the initiator.
pub const ON_UNCONFIRMED: &str = "a path packet on an unconfirmed session";

/// Violation: a peer step emitted more actions than [`ACTS`] can hold.
pub(crate) const MORE_ACTIONS: &str = "more actions than an event may cause";

/// Maximum handshake tries per attempt.
pub const TRIES: u8 = 3;
/// Maximum outgoing packets emitted per input.
pub const OUT: usize = 16;

pub use clawbula_machines::isolation::Level;
use clawbula_machines::isolation::{shares_candidates, takes};
use clawbula_machines::tunnel::{Message1, message1};

/// End-to-end payload sent directly or forwarded via the hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Inner {
    /// Certificate request/reply keyed by open round ID.
    CertRequest {
        round: u8,
    },
    CertReply {
        round: u8,
    },
    /// Handshake message 1/2 carrying round stamp and candidate address bitset.
    Msg1 {
        stamp: u8,
        cands: Set,
    },
    Msg2 {
        stamp: u8,
        cands: Set,
    },
    /// Path probe/reply/punch on `sess`, carrying path-clock `echo` and `ack`
    /// (epoch of the newest roaming peer packet received on `sess`, or `0`).
    Probe {
        sess: u8,
        token: Token,
        echo: u16,
        ack: u8,
    },
    Reply {
        sess: u8,
        token: Token,
        echo: u16,
        ack: u8,
    },
    Punch {
        sess: u8,
        cands: Set,
        echo: u16,
        ack: u8,
    },
    /// Session packet (`Data`, `TestRequest`, `TestReply`, `Keepalive`) carrying
    /// per-member sequence number `n`, path clock, acknowledgement `ack`, and
    /// sender `epoch`.
    Data {
        sess: u8,
        n: u8,
        kind: Packet,
        moves: u16,
        echo: u16,
        follows: bool,
        ack: u8,
        epoch: u8,
    },
}

impl Inner {
    fn session(self) -> Option<u8> {
        match self {
            Inner::Probe { sess, .. }
            | Inner::Reply { sess, .. }
            | Inner::Punch { sess, .. }
            | Inner::Data { sess, .. } => Some(sess),
            _ => None,
        }
    }
}

/// Transport path on which a peer message arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Via {
    Hub,
    Direct(Addr),
}

impl Via {
    pub(crate) fn from(self) -> Option<Addr> {
        match self {
            Via::Hub => None,
            Via::Direct(a) => Some(a),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Timer {
    Session,
    Path,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Input {
    Peer(Via, Inner),
    /// Hub keepalive reply reporting our reflexive address.
    Seen(Addr),
    Timer(Timer),
    /// Local network changed; [`Ctx`] reflects the new location.
    Moved,
    /// Application resumed sending after an idle period.
    Resume,
    /// Application data send.
    Send,
    /// Sessions aged past `UNCONFIRMED_TIMEOUT`.
    Age,
    /// Periodic traffic check (`Event::TrafficCheck`).
    Traffic,
    /// Age/counter rekey request on the primary session.
    Rekey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Out {
    Direct(Addr, Inner),
    Hub(Inner),
    HubKeepalive,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Outbox {
    pub sends: [Option<Out>; OUT],
    pub len: usize,
    pub violation: Option<&'static str>,
}

impl Outbox {
    // Single-index write avoids branch blowup in Kani.
    pub(crate) fn push(&mut self, o: Out) {
        let room = self.len < OUT;
        let k = if room { self.len } else { OUT - 1 };
        self.sends[k] = if room { Some(o) } else { self.sends[OUT - 1] };
        if room {
            self.len += 1;
        } else {
            self.violation = Some("more sends than an input may cause");
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Out> + '_ {
        let mut k = 0;
        core::iter::from_fn(move || {
            while k < OUT {
                let o = self.sends[k];
                k += 1;
                if o.is_some() {
                    return o;
                }
            }
            None
        })
    }
}

/// Fault-injection mutant for validating test and scenario sensitivity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Mutant {
    Path(clawbula_machines::path::Mutant),
    Tunnel(clawbula_machines::tunnel::Mutant),
    Peer(clawbula_machines::peer::Mutant),
}

/// Static/environmental context for a member step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Ctx {
    pub local: Addr,
    pub local2: Addr,
    /// Local LAN (`0` = public internet).
    pub lan: u8,
    /// Member index (`0` or `1`) for crossing-handshake tie-breaking.
    pub me: u8,
    pub relay: bool,
    /// Whether direct certificate requests without a lighthouse are answered (`listen.public = true`).
    pub public: bool,
    /// Minimum isolation level across all configured peers (used before cert verification).
    pub lowest: Level,
    pub mutant: Option<Mutant>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Clock {
    pub path: Now,
    pub tunnel: tunnel::Clock,
}

/// All valid peer addresses (excludes `NO_ADDR` and `HUB`).
const PEER_ADDRS: Set = !(bit(NO_ADDR) | bit(HUB));
/// Bitmask of private LAN addresses (`4..=9`).
const PRIVATE: Set = 0b11_1111 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Member {
    pub level: Level,
    /// Whether this member leads path decisions (the peer follows).
    pub leads: bool,
    /// Application data queued waiting for a primary session.
    pub wants: bool,
    /// Remaining application retransmits after an attempt with payload gives up.
    pub retransmits: u8,
    /// Whether the peer's static key is known.
    pub key: bool,
    /// Whether the cached static key is doubted after a failed attempt.
    pub doubts_key: bool,
    /// Whether a handshake or cert reply confirmed the key during the current attempt.
    pub key_confirmed: bool,
    /// Statically configured peer address (`NO_ADDR` if none).
    pub configured: Addr,
    /// Reflexive address last reported by the hub.
    pub reflexive: Addr,
    /// Addresses denied by `remote_allow_list`.
    pub deny: Set,
    pub tunnel: Tunnel,
    pub facts: Facts,
    /// Sessions still within `UNCONFIRMED_TIMEOUT`.
    pub young: Set,
    /// Sessions that received traffic after young sessions aged (`Clock::heard_late`).
    pub heard_since: Set,
    /// Newest accepted message-1 stamp (`0` = none) and the candidates echoed in its message 2.
    pub accepted: u8,
    pub answered_cands: Set,
    pub path: Option<Path>,
    /// Deferred network change flag passed to `PeerMut`.
    pub held: bool,
    /// Outbound data packet counter and newest received `(sess, n, epoch)` per session.
    pub sent: u8,
    pub newest: [(Id, u8, u8); 3],
    /// Dead-peer timer armed (`unanswered`) and passive keepalive pending (`owe`).
    pub unanswered: bool,
    pub owe: bool,
    /// Non-zero epoch incremented on each dead-peer arming or dead declaration
    /// so acknowledgements distinguish replies to packets sent after arming
    /// (canonicalized to `1` by `State::settle`).
    pub epoch: u8,
    /// Whether the peer has echoed our latest path move count (`SharedPath::echoed`).
    pub move_heard: bool,
    /// Whether a challenge succeeded while `unanswered` (peer is idle, not dead).
    pub doubted: bool,
    /// Whether the peer was declared dead with no subsequent answer.
    pub dead: bool,
    /// Upward path moves counted against `MAX_MOVES`.
    pub ups: u8,
    /// Ghost state: authenticated source addresses heard, roam count, completed
    /// handshakes, and explicitly deleted sessions.
    pub heard: Set,
    pub roams: u8,
    pub handshakes: u8,
    pub deleted: Set,
}

impl Member {
    pub fn new(
        level: Level,
        leads: bool,
        wants: bool,
        key: bool,
        configured: Addr,
        reflexive: Addr,
    ) -> Member {
        Member {
            level,
            leads,
            wants,
            retransmits: 1,
            key,
            doubts_key: false,
            key_confirmed: false,
            configured,
            reflexive,
            deny: 0,
            tunnel: Tunnel::new(Retries(TRIES)),
            facts: Facts::default(),
            young: 0,
            heard_since: 0,
            accepted: 0,
            answered_cands: 0,
            path: None,
            held: false,
            sent: 0,
            newest: [(0, 0, 0); 3],
            unanswered: false,
            owe: false,
            epoch: 1,
            move_heard: true,
            doubted: false,
            dead: false,
            ups: 0,
            heard: 0,
            roams: 0,
            handshakes: 0,
            deleted: 0,
        }
    }

    pub fn remote(&self) -> Remote {
        self.path.as_ref().map_or(Remote::None, |p| p.remote())
    }

    pub fn primary(&self) -> Option<Id> {
        self.tunnel.current()
    }

    /// Returns the primary session if application data is waiting (`wants`) and
    /// no handshake attempt is running.
    pub fn ready(&self) -> Option<Id> {
        if self.wants && self.level != Level::None && self.tunnel.attempt().is_none() {
            self.primary()
        } else {
            None
        }
    }

    /// Epoch acknowledged by outbound packets on `sess` (`0` if none recorded).
    pub(crate) fn ack(&self, sess: Id) -> u8 {
        let w = &self.newest;
        if sess == 0 {
            0
        } else if w[0].0 == sess {
            w[0].2
        } else if w[1].0 == sess {
            w[1].2
        } else if w[2].0 == sess {
            w[2].2
        } else {
            0
        }
    }

    pub fn awaits_answer(&self) -> bool {
        self.unanswered || self.dead
    }

    /// Returns whether the peer is known to hold session `s` (we initiated it
    /// or received traffic on it).
    pub fn peer_has(&self, s: Id) -> bool {
        (self.facts.initiator | self.facts.proven) & bit(s) != 0
    }

    /// Session usable for path packets when no input session is active.
    pub fn any_session(&self) -> Option<Id> {
        let first = self.tunnel.first_held()?;
        rules::session(self.primary(), first, self.peer_has(first))
    }

    pub fn top(&self) -> Option<Id> {
        self.tunnel.top_at(&self.facts, &tunnel::Clock::default())
    }

    pub fn view(&self, ctx: &Ctx) -> View {
        // Two private addresses belonging to `ctx.lan` (`net::private`).
        let onlink = if ctx.lan == 0 {
            0
        } else {
            0b11 << (2 + 2 * ctx.lan)
        };
        View {
            hub: false,
            leads: self.leads,
            relay: ctx.relay,
            onlink,
            private: PRIVATE & !onlink,
            v6: 0,
            allowed: if shares_candidates(self.level) {
                PEER_ADDRS & !self.deny
            } else {
                0
            },
            usable: PEER_ADDRS,
            known: bit(self.configured) & PEER_ADDRS & !self.deny,
            mutant: match ctx.mutant {
                Some(Mutant::Path(m)) => Some(m),
                _ => None,
            },
            unanswered: self.unanswered,
        }
    }

    // ---- invariants ----------------------------------------------------

    /// Isolation invariant: no direct path state below `Level::Direct`, and no
    /// sessions or attempts at `Level::None`.
    pub fn isolated(&self) -> bool {
        let none = self.level != Level::None
            || (self.tunnel.attempt().is_none()
                && self.tunnel.first_held().is_none()
                && self.path.is_none());
        let relay = self.level == Level::Direct
            || self.path.is_none_or(|p| {
                p.paths().proofs == 0
                    && p.probes().probing == 0
                    && p.challenge().is_none()
                    && !matches!(p.remote(), Remote::Direct(_))
            });
        none && relay
    }

    /// Combined member safety invariant: isolation, known remotes, and allow list.
    pub fn safe(&self) -> bool {
        self.isolated() && self.heard_remote() && self.allowed_only()
    }

    /// Allow-list invariant: path state holds no denied addresses.
    pub fn allowed_only(&self) -> bool {
        let denied = self.deny & !bit(NO_ADDR);
        self.path.is_none_or(|p| {
            (p.paths().proofs | p.probes().probing) & denied == 0
                && !matches!(p.remote(), Remote::Direct(a) if denied & bit(a) != 0)
                && p.remembered_set() & denied == 0
        })
    }

    /// Known-remotes invariant: every proven path and active direct remote was
    /// previously heard on an authenticated peer packet.
    pub fn heard_remote(&self) -> bool {
        self.path.is_none_or(|p| {
            p.paths().proofs & !self.heard == 0
                && match p.remote() {
                    Remote::Direct(a) => self.heard & bit(a) != 0,
                    _ => true,
                }
        })
    }

    // ---- step dispatch -------------------------------------------------

    pub fn handle(
        &mut self,
        ctx: &Ctx,
        clock: &Clock,
        stamp: &mut u8,
        input: Input,
        out: &mut Outbox,
    ) {
        let ready = self.ready();
        let mut m = Machine {
            x: self,
            ctx,
            clock: *clock,
            stamp,
            out,
            hs: None,
            cands: 0,
            hi: None,
            built: false,
            stepped: false,
        };
        match input {
            Input::Peer(via, inner) => m.on_peer(via, inner),
            Input::Seen(a) => {
                if a != m.x.reflexive {
                    m.x.reflexive = a;
                    m.path(path::Event::OwnCandidates);
                }
            }
            Input::Timer(Timer::Session) => m.tunnel_at(tunnel::Event::Tick),
            Input::Timer(Timer::Path) => m.path(path::Event::Tick),
            Input::Moved => {
                m.out.push(Out::HubKeepalive);
                m.path(path::Event::NetworkChange);
            }
            Input::Resume => {
                m.path(path::Event::IdleResume);
                m.send_app();
            }
            Input::Send => m.send_app(),
            Input::Age => {
                m.x.young = 0;
                m.x.heard_since = 0;
            }
            Input::Traffic => m.path(path::Event::TrafficCheck),
            // Only the initiator of the primary session triggers age rekeys.
            Input::Rekey => {
                if let Some(p) = m.x.primary()
                    && m.x.facts.initiator & bit(p) != 0
                {
                    m.tunnel_at(tunnel::Event::Rekey {
                        index: p,
                        why: Why::Age,
                    });
                }
            }
        }
        // Flush queued application data if this step made a primary session ready.
        if let (true, None, Some(s)) = (m.stepped, ready, m.x.ready()) {
            m.x.wants = false;
            m.send_on(s, Packet::Data);
        }
    }
}

/// Per-input execution context wrapping [`Member`].
pub(crate) struct Machine<'a> {
    pub(crate) x: &'a mut Member,
    pub(crate) ctx: &'a Ctx,
    pub(crate) clock: Clock,
    pub(crate) stamp: &'a mut u8,
    pub(crate) out: &'a mut Outbox,
    /// Source transport and peer candidates for the handshake currently being handled.
    pub(crate) hs: Option<Via>,
    pub(crate) cands: Set,
    /// Session of the incoming packet or handshake, used by path actions before a primary exists.
    pub(crate) hi: Option<Id>,
    /// Guards against nested `Build` actions within a single step.
    pub(crate) built: bool,
    /// Set when the session machine stepped during this input.
    pub(crate) stepped: bool,
}

impl Machine<'_> {
    // ---- sending -------------------------------------------------------

    /// Sends directly to `dst`. Enforces `Level::Direct` (except public
    /// `CertReply` responses, since the requester does not identify itself in a
    /// direct cert request and certificates are public) and the allow list.
    fn direct(&mut self, dst: Addr, inner: Inner) {
        if self.x.level != Level::Direct
            && !(matches!(inner, Inner::CertReply { .. }) && self.ctx.public)
        {
            self.out.violation = Some("a direct packet to a peer that is not direct");
            return;
        }
        if self.x.deny & bit(dst) != 0 {
            self.out.violation = Some("a packet to an address the allow list denies");
            return;
        }
        if dst != NO_ADDR {
            self.out.push(Out::Direct(dst, inner));
        }
    }

    /// Sends via the hub. At `Level::None`, only `CertReply` is permitted.
    fn hub(&mut self, inner: Inner) {
        if self.x.level == Level::None && !matches!(inner, Inner::CertReply { .. }) {
            self.out.violation = Some("a packet to an isolated peer");
            return;
        }
        self.out.push(Out::Hub(inner));
    }

    fn reply(&mut self, via: Via, inner: Inner) {
        match via {
            Via::Hub => self.hub(inner),
            Via::Direct(a) => self.direct(a, inner),
        }
    }

    fn on_remote(&mut self, inner: Inner) {
        let remote = match self.x.remote() {
            Remote::Direct(a) => Some(a),
            Remote::Relay | Remote::None => None,
        };
        match rules::route(remote, || self.ctx.relay.then_some(())) {
            Route::To(a) => self.direct(a, inner),
            Route::Relay(()) => self.hub(inner),
            Route::Nowhere => {}
        }
    }

    fn echo(&self) -> u16 {
        self.x.path.map_or(0, |p| p.clock().echo)
    }

    pub(crate) fn send_on(&mut self, sess: Id, kind: Packet) {
        let Some(p) = self.x.path else { return };
        self.x.sent = self.x.sent.saturating_add(1);
        let n = self.x.sent;
        let dest = match self.x.remote() {
            Remote::Direct(_) => Dest::Remote,
            Remote::Relay | Remote::None => Dest::Relay,
        };
        self.stamp(rules::sent(Kind::Session(kind), dest));
        let ack = self.x.ack(sess);
        self.on_remote(Inner::Data {
            sess,
            n,
            kind,
            moves: p.clock().moves,
            echo: p.clock().echo,
            follows: p.clock().follows,
            ack,
            epoch: self.x.epoch,
        });
    }

    /// Updates `owe` and `unanswered` (advancing `epoch` on fresh arming).
    fn stamp(&mut self, sent: Option<bool>) {
        if let Some(data) = sent {
            self.x.owe = false;
            if data {
                if !self.x.unanswered {
                    self.x.epoch = next_epoch(self.x.epoch);
                }
                self.x.unanswered = true;
            }
        }
    }

    pub(crate) fn keepalive(&mut self, sess: Id) {
        self.send_on(sess, rules::keepalive(self.x.move_heard));
    }

    fn send_app(&mut self) {
        if self.x.level == Level::None {
            return;
        }
        self.x.wants = false;
        match rules::app(self.x.primary(), self.x.tunnel.attempt_payload()) {
            App::Send(s) => self.send_on(s, Packet::Data),
            App::Wait(p) => *p = true,
            App::Want => {
                self.tunnel_at(tunnel::Event::Want);
                if let Some(p) = self.x.tunnel.attempt_payload() {
                    *p = true;
                }
            }
        }
    }

    fn my_cands(&self) -> Set {
        if self.x.level != Level::Direct {
            return 0;
        }
        (bit(self.ctx.local) | bit(self.ctx.local2) | bit(self.x.reflexive)) & !bit(NO_ADDR)
    }

    pub(crate) fn punch(&mut self) {
        let Some(sess) = self.x.primary() else {
            return;
        };
        if self.x.level != Level::Direct {
            return;
        }
        let inner = Inner::Punch {
            sess,
            cands: self.my_cands(),
            echo: self.echo(),
            ack: self.x.ack(sess),
        };
        let remote = match self.x.remote() {
            Remote::Direct(a) => Some(a),
            Remote::Relay | Remote::None => None,
        };
        for to in rules::punch(remote, self.ctx.relay.then_some(())) {
            match to {
                Route::To(a) => {
                    self.stamp(rules::sent(Kind::Punch, Dest::Remote));
                    self.direct(a, inner);
                }
                Route::Relay(()) => {
                    self.stamp(rules::sent(Kind::Punch, Dest::Relay));
                    self.hub(inner);
                }
                Route::Nowhere => {}
            }
        }
    }

    // ---- machine dispatch ------------------------------------------------

    pub(crate) fn tunnel_at(&mut self, ev: tunnel::Event) {
        self.peer(peer::Event::Tunnel(ev));
    }

    pub(crate) fn path(&mut self, ev: path::Event) {
        self.peer(peer::Event::Path(ev));
    }

    /// Runs `PeerMut::handle` and executes emitted actions in order, deferring
    /// punch requests to the end (matching `node/peer_io.rs`).
    fn peer(&mut self, ev: peer::Event<Model>) {
        let acts = self.steps(ev);
        self.carry_out(&acts);
    }

    pub(crate) fn steps(&mut self, ev: peer::Event<Model>) -> Acts {
        let mut acts = Acts::default();
        let view = self.x.view(self.ctx);
        let hs = Hs {
            from: self.hs.and_then(Via::from),
            cands: if shares_candidates(self.x.level) {
                self.cands
            } else {
                0
            },
            dead: self.x.dead,
            mutant: self.ctx.mutant,
        };
        let x = &mut *self.x;
        let mut run = Run {
            facts: &x.facts,
            clock: &mut self.clock,
            view,
            hs,
            roams: &mut x.roams,
            doubted: &mut x.doubted,
            move_heard: &mut x.move_heard,
            ups: &mut x.ups,
            acts: &mut acts,
            stepped: false,
        };
        PeerMut {
            tunnel: &mut x.tunnel,
            path: &mut x.path,
            held: &mut x.held,
        }
        .handle(ev, &mut run);
        self.stepped |= run.stepped;
        if acts.overflow {
            self.out.violation = Some(MORE_ACTIONS);
        }
        acts
    }

    pub(crate) fn carry_out(&mut self, acts: &Acts) {
        self.carry_out_by(acts, |m, _, a| m.tunnel_action(a));
    }

    fn carry_out_by(&mut self, acts: &Acts, tunnel: impl Fn(&mut Self, usize, tunnel::Action)) {
        let any = self.hi.or(self.x.tunnel.first_held());
        let mut punches = 0;
        let mut k = 0;
        while k < acts.len {
            match acts.list[k] {
                Some(Act::Tunnel(a)) => tunnel(self, k, a),
                Some(Act::Path(path::Action::Punch(_))) => punches += 1,
                Some(Act::Path(a)) => {
                    let on = any
                        .and_then(|hi| rules::session(self.x.primary(), hi, self.x.peer_has(hi)));
                    if let Some(on) = on {
                        self.path_action(a, on);
                    }
                }
                None => {}
            }
            k += 1;
        }
        // Bound loop by `ACTS` explicitly for Kani unwinding.
        let mut k = 0;
        while k < punches && k < ACTS {
            self.punch();
            k += 1;
        }
    }

    pub(crate) fn tunnel_action(&mut self, a: tunnel::Action) {
        use tunnel::Action as A;
        match a {
            A::Build { tries } => self.build(tries),
            A::Send { round, scope, .. } => self.send_round(round, scope),
            A::Done { payload, on, end } => self.done(payload, on, end),
            A::Removed { s, why } => self.removed(s, why == Why::Evicted),
            A::Test(s) => self.send_on(s, Packet::TestRequest),
            A::Keepalive(s) => self.keepalive(s),
            A::Dead { disarm } => self.declared_dead(disarm),
            A::Down { .. } => self.down(),
            A::Installed(_)
            | A::Opened(_)
            | A::Shut(_)
            | A::Rekeying { .. }
            | A::Primary(_)
            | A::Top(_) => {}
        }
    }

    /// Allocates a new round stamp and feeds `Event::Built` back immediately.
    pub(crate) fn build(&mut self, tries: u8) {
        assert!(!self.built, "a built round builds another");
        *self.stamp += 1;
        let index = *self.stamp;
        let order = self.x.key.then_some(Order {
            time: index,
            initiator: self.ctx.me,
        });
        self.built = true;
        self.tunnel_at(tunnel::Event::Built {
            tries,
            round: Some(tunnel::Built {
                index,
                order,
                payload: (),
            }),
        });
        self.built = false;
    }

    pub(crate) fn done(&mut self, payload: bool, on: Option<Id>, end: tunnel::End) {
        if let (true, Some(s)) = (payload, on) {
            self.send_on(s, Packet::Data);
        }
        // Mark the cached key doubted if an attempt gave up without confirmation.
        let confirmed = core::mem::take(&mut self.x.key_confirmed);
        if let tunnel::End::GaveUp { .. } = end {
            self.x.doubts_key = self.x.key && !confirmed;
            if payload && self.x.retransmits > 0 {
                self.x.retransmits -= 1;
                self.x.wants = true;
            }
        }
    }

    pub(crate) fn removed(&mut self, s: Id, evicted: bool) {
        if !evicted {
            self.x.deleted |= bit(s);
        }
        let w = &mut self.x.newest;
        for e in w.iter_mut() {
            if e.0 == s {
                *e = (0, 0, 0);
            }
        }
        order(w);
        self.x.facts.initiator &= !bit(s);
        self.x.facts.proven &= !bit(s);
        self.x.young &= !bit(s);
    }

    pub(crate) fn declared_dead(&mut self, disarm: bool) {
        // Advance epoch when transitioning into awaiting an answer from idle.
        if !self.x.awaits_answer() {
            self.x.epoch = next_epoch(self.x.epoch);
        }
        self.x.dead = true;
        if disarm {
            self.x.unanswered = false;
            self.x.doubted = false;
        }
    }

    pub(crate) fn down(&mut self) {
        self.x.unanswered = false;
        self.x.doubted = false;
        self.x.dead = false;
        self.x.move_heard = true;
        self.x.owe = false;
    }

    pub(crate) fn send_round(&mut self, round: Id, scope: Scope) {
        let Some(r) = self.x.tunnel.attempt().and_then(|a| a.round) else {
            return;
        };
        if r.index != round {
            return;
        }
        let inner = match r.order {
            Some(o) => Inner::Msg1 {
                stamp: o.time,
                cands: self.my_cands(),
            },
            None => Inner::CertRequest { round },
        };
        let level = rules::round_level(r.order.map(|_| self.x.level), self.ctx.lowest);
        let remote = match self.x.remote() {
            Remote::Direct(a) => Some(a),
            _ => None,
        };
        let sending = self.x.primary().is_some();
        let to = match rules::round_direct(level, scope, sending, remote) {
            Direct::Nowhere => 0,
            Direct::To(a) => bit(a),
            Direct::Known { remembered } => {
                let mut to = self.x.view(self.ctx).known;
                if let (true, Some(p)) = (remembered, &self.x.path) {
                    to |= p.remembered_set();
                }
                to
            }
        };
        // Send a cert request alongside Msg1 when the cached key is doubted.
        let ask = r.order.is_some() && self.x.doubts_key;
        for a in crate::bits(to & !bit(NO_ADDR)) {
            self.direct(a, inner);
            if ask {
                self.direct(a, Inner::CertRequest { round });
            }
        }
        self.hub(inner);
        if ask {
            self.hub(Inner::CertRequest { round });
        }
    }

    // ---- path actions -----------------------------------------------------

    pub(crate) fn path_action(&mut self, a: path::Action, primary: Id) {
        let sends = matches!(
            a,
            path::Action::Probe { .. } | path::Action::ProbeReply { .. } | path::Action::Keepalive
        );
        if sends && !self.x.peer_has(primary) {
            self.out.violation = Some(ON_UNCONFIRMED);
        }
        match a {
            path::Action::Probe { to, token } => {
                let (echo, ack) = (self.echo(), self.x.ack(primary));
                self.direct(
                    to,
                    Inner::Probe {
                        sess: primary,
                        token,
                        echo,
                        ack,
                    },
                );
            }
            path::Action::ProbeReply { to, token } => {
                let (echo, ack) = (self.echo(), self.x.ack(primary));
                self.direct(
                    to,
                    Inner::Reply {
                        sess: primary,
                        token,
                        echo,
                        ack,
                    },
                );
            }
            path::Action::Punch(_) => self.punch(),
            // Handled via PeerMut hand-off.
            path::Action::Rehandshake => {}
            path::Action::Keepalive => self.keepalive(primary),
            path::Action::WantRelay => {}
        }
    }

    // ---- handshakes ----------------------------------------------------

    fn on_msg1(&mut self, via: Via, stamp: u8, cands: Set) {
        let level = self.x.level;
        let newest = (self.x.accepted != 0).then_some(self.x.accepted);
        let Some(copy) = rules::replay(newest, stamp) else {
            return;
        };
        if stamp == 0 || !takes(level, via == Via::Hub) {
            return;
        }
        let waiting = self.x.tunnel.next() == Some(stamp);
        let theirs = Order {
            time: stamp,
            initiator: 1 - self.ctx.me,
        };
        let v = tunnel::View::new(&self.x.facts, &self.clock.tunnel);
        let ours_wins = !self.x.tunnel.answers(theirs, &v);
        match message1(copy, waiting, ours_wins) {
            Message1::Replayed => return,
            Message1::Again => {
                let cands = self.x.answered_cands;
                self.reply(via, Inner::Msg2 { stamp, cands });
                return;
            }
            Message1::Crossed => {
                self.x.accepted = stamp;
                return;
            }
            Message1::Answer => self.x.accepted = stamp,
        }
        self.x.key = true;
        self.x.doubts_key = false;
        self.x.key_confirmed |= self.x.tunnel.attempt().is_some();
        let b = bit(stamp);
        self.x.facts.initiator &= !b;
        self.x.facts.proven &= !b;
        self.x.young |= b;
        if let Via::Direct(a) = via {
            self.x.heard |= bit(a);
        }
        self.x.handshakes = self.x.handshakes.saturating_add(1);
        (self.hs, self.cands, self.hi) = (Some(via), cands, Some(stamp));
        self.tunnel_at(tunnel::Event::Answered(stamp));
        let ours = self.my_cands();
        self.x.answered_cands = ours;
        self.reply(via, Inner::Msg2 { stamp, cands: ours });
    }

    fn on_msg2(&mut self, via: Via, stamp: u8, cands: Set) {
        if self.x.tunnel.open_round() != Some(stamp) || !takes(self.x.level, via == Via::Hub) {
            return;
        }
        let b = bit(stamp);
        self.x.facts.initiator |= b;
        self.x.facts.proven &= !b;
        self.x.young |= b;
        if let Via::Direct(d) = via {
            self.x.heard |= bit(d);
        }
        self.x.handshakes = self.x.handshakes.saturating_add(1);
        self.x.doubts_key = false;
        (self.hs, self.cands, self.hi) = (Some(via), cands, Some(stamp));
        self.tunnel_at(tunnel::Event::Completed {
            round: stamp,
            answer: Answer::Peer(stamp),
        });
    }

    // ---- receiving -----------------------------------------------------

    fn on_peer(&mut self, via: Via, inner: Inner) {
        // Drop direct handshake and certificate messages from denied addresses.
        if let (
            Via::Direct(a),
            Inner::Msg1 { .. }
            | Inner::Msg2 { .. }
            | Inner::CertRequest { .. }
            | Inner::CertReply { .. },
        ) = (via, inner)
            && self.x.deny & bit(a) != 0
        {
            return;
        }
        match inner {
            Inner::CertRequest { round } => {
                if rules::answers_cert_request(self.ctx.public, via == Via::Hub) {
                    self.reply(via, Inner::CertReply { round });
                }
            }
            Inner::CertReply { round } if self.x.tunnel.open_round() == Some(round) => {
                if !self.x.key {
                    self.x.key = true;
                    self.tunnel_at(tunnel::Event::Retry);
                }
                self.x.doubts_key = false;
                self.x.key_confirmed = true;
            }
            Inner::CertReply { .. } => {}
            Inner::Msg1 { stamp, cands } => self.on_msg1(via, stamp, cands),
            Inner::Msg2 { stamp, cands } => self.on_msg2(via, stamp, cands),
            _ if !takes(self.x.level, via == Via::Hub) => {}
            _ => self.on_session(via, inner),
        }
    }

    /// Records `(sess, n, epoch)` if `n` is strictly newer than the last
    /// recorded packet on `sess`, returning whether it was newer.
    fn newest(&mut self, sess: Id, n: u8, epoch: u8) -> bool {
        let w = &mut self.x.newest;
        let i = if w[0].0 == sess {
            0
        } else if w[1].0 == sess {
            1
        } else if w[2].0 == sess {
            2
        } else if w[0].0 == 0 {
            0
        } else if w[1].0 == 0 {
            1
        } else if w[2].0 == 0 {
            2
        } else {
            return true;
        };
        let newer = w[i].0 != sess || n > w[i].1;
        if newer {
            w[i] = (sess, n, epoch);
            order(w);
        }
        newer
    }

    fn on_session(&mut self, via: Via, inner: Inner) {
        let Some(sess) = inner.session() else { return };
        if !self.x.tunnel.has(sess) {
            // Safe deletion: data must not arrive for an explicitly deleted session.
            if matches!(
                inner,
                Inner::Data {
                    kind: Packet::Data,
                    ..
                }
            ) && self.x.deleted & bit(sess) != 0
            {
                self.out.violation = Some(DATA_ON_DELETED);
            }
            return;
        }
        if let Via::Direct(a) = via {
            self.x.heard |= bit(a);
        }
        self.x.heard_since |= bit(sess);
        self.hi = Some(sess);
        let from = via.from();
        let (kind, clock, n, epoch, ack, body) = match inner {
            Inner::Data {
                n,
                kind,
                moves,
                echo,
                follows,
                ack,
                epoch,
                ..
            } => (
                Kind::Session(kind),
                PathClock {
                    moves,
                    echo,
                    follows,
                },
                n,
                epoch,
                ack,
                Body::Session(kind),
            ),
            Inner::Probe {
                echo, token, ack, ..
            } => (
                Kind::Probe,
                PathClock {
                    echo,
                    ..PathClock::default()
                },
                0,
                0,
                ack,
                Body::Probe(token),
            ),
            Inner::Reply {
                echo, token, ack, ..
            } => (
                Kind::ProbeReply,
                PathClock {
                    echo,
                    ..PathClock::default()
                },
                0,
                0,
                ack,
                Body::ProbeReply(token),
            ),
            Inner::Punch {
                echo, cands, ack, ..
            } => (
                Kind::Punch,
                PathClock {
                    echo,
                    ..PathClock::default()
                },
                0,
                0,
                ack,
                Body::Punch(cands),
            ),
            _ => return,
        };
        let token = match body {
            Body::ProbeReply(t) => Some(t),
            _ => None,
        };
        let acked = ack == self.x.epoch;
        let rx = &mut Rx {
            m: self,
            sess,
            n,
            epoch,
            acked,
            token,
        };
        rules::receive(rx, kind, from, clock, true);
        let then = rules::then(body, from, self.x.level, self.x.move_heard, false);
        if let Some(p) = then.answer
            && let Some(on) = rules::session(self.x.primary(), sess, self.x.peer_has(sess))
        {
            self.send_on(on, p);
        }
        if let Some(ev) = then.path {
            self.path(ev);
        }
    }
}

pub(crate) const ACTS: usize = tunnel::ACTIONS + path::ACTIONS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum Act {
    Tunnel(tunnel::Action),
    Path(path::Action),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Acts {
    pub(crate) list: [Option<Act>; ACTS],
    pub(crate) len: usize,
    pub(crate) overflow: bool,
}

impl Default for Acts {
    fn default() -> Acts {
        Acts {
            list: [None; ACTS],
            len: 0,
            overflow: false,
        }
    }
}

impl Acts {
    // Single-index write avoids branch blowup in Kani.
    fn push(&mut self, a: Act) {
        let room = self.len < ACTS;
        let k = if room { self.len } else { ACTS - 1 };
        self.list[k] = if room { Some(a) } else { self.list[ACTS - 1] };
        if room {
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }
}

struct Hs {
    from: Option<Addr>,
    cands: Set,
    dead: bool,
    mutant: Option<Mutant>,
}

impl peer::View<Model> for Hs {
    fn handshake_from(&self, _s: &Id) -> Option<Addr> {
        self.from
    }
    fn handshake_cands(&self, _s: &Id) -> Set {
        self.cands
    }
    fn declared_dead(&self) -> bool {
        self.dead
    }
    fn peer_mutant(&self, m: peer::Mutant) -> bool {
        self.mutant == Some(Mutant::Peer(m))
    }
}

struct Run<'a> {
    facts: &'a Facts,
    clock: &'a mut Clock,
    view: View,
    hs: Hs,
    roams: &'a mut u8,
    doubted: &'a mut bool,
    move_heard: &'a mut bool,
    ups: &'a mut u8,
    acts: &'a mut Acts,
    stepped: bool,
}

impl peer::Steps<Model> for Run<'_> {
    type Tunnel = tunnel::Actions;
    type Path = path::Actions;
    type PathAction = path::Action;
    type View = Hs;

    fn view(&self) -> &Hs {
        &self.hs
    }

    fn tunnel(&mut self, t: &mut Tunnel, ev: tunnel::Event, out: &mut tunnel::Actions) {
        self.stepped = true;
        tunnel::handle(t, ev, self.facts, &mut self.clock.tunnel, out);
    }

    fn path(&mut self, p: &mut Path, ev: path::Event, out: &mut path::Actions) {
        let before = *p;
        self.clock.path.up = false;
        path::handle(p, ev, &self.view, &mut self.clock.path, out);
        if matches!(ev, path::Event::Rx { .. }) && p.remote() != before.remote() {
            *self.roams = self.roams.saturating_add(1);
        }
        if before.challenge().is_some() && p.challenge().is_none() && p.answered().is_some() {
            *self.doubted = self.view.unanswered;
        }
        if p.clock().moves != before.clock().moves {
            *self.move_heard = false;
        }
        if self.clock.path.up {
            *self.ups = self.ups.saturating_add(1);
        }
    }

    fn start(&mut self, from: Option<Addr>, out: &mut path::Actions) -> Path {
        let mut p = path::new(&mut self.clock.path);
        path::start(&mut p, from, &self.view, &mut self.clock.path, out);
        p
    }

    fn sends(&self, t: &Tunnel) -> bool {
        sends(t)
    }

    fn push_tunnel(&mut self, a: tunnel::Action) {
        self.acts.push(Act::Tunnel(a));
    }

    fn push_path(&mut self, a: path::Action) {
        self.acts.push(Act::Path(a));
    }
}

pub(crate) fn sends(t: &Tunnel) -> bool {
    t.current().is_some()
}

/// Canonicalizes the 3-slot `newest` array for Stateright state deduplication.
pub(crate) fn order(w: &mut [(Id, u8, u8); 3]) {
    #[cfg(not(kani))]
    {
        let swap = |w: &mut [(Id, u8, u8); 3], i: usize, j: usize| {
            if w[i] > w[j] {
                w.swap(i, j);
            }
        };
        swap(w, 0, 1);
        swap(w, 1, 2);
        swap(w, 0, 1);
    }
    #[cfg(kani)]
    let _ = w;
}

/// Advances epoch counter, skipping `0` (which means no acknowledgement).
pub(crate) fn next_epoch(e: u8) -> u8 {
    if e == u8::MAX { 1 } else { e + 1 }
}

struct Rx<'m, 'a> {
    m: &'m mut Machine<'a>,
    sess: Id,
    n: u8,
    epoch: u8,
    acked: bool,
    token: Option<Token>,
}

impl rules::Receive for Rx<'_, '_> {
    type Addr = Addr;

    fn peer_data(&mut self) {}

    fn roam_newest(&mut self) -> bool {
        self.m.newest(self.sess, self.n, self.epoch)
    }

    fn rx_needed(&mut self, _from: Option<Addr>, roams: bool, _clock: PathClock) -> bool {
        roams && self.m.x.tunnel.roams_on(self.sess)
    }

    fn path_rx(&mut self, from: Option<Addr>, clock: PathClock) {
        self.m.path(path::Event::Rx { from, clock });
    }

    fn acked(&mut self) -> bool {
        self.acked
    }

    fn echoed(&mut self, echo: u16) {
        if self.m.x.path.is_some_and(|p| echo == p.clock().moves) {
            self.m.x.move_heard = true;
        }
    }

    fn probed(&mut self) -> Option<rules::Probed<Addr>> {
        let t = self.token?;
        let p = self.m.x.path.as_ref()?.sent(&t)?;
        Some(rules::Probed {
            to: p.to,
            challenge: p.challenge,
        })
    }

    fn received(&mut self, data: bool, answer: bool) {
        if answer {
            self.m.x.unanswered = false;
            self.m.x.doubted = false;
            self.m.x.dead = false;
        }
        if data {
            self.m.x.owe = true;
        }
    }

    fn take_first_rx(&mut self) -> bool {
        let b = bit(self.sess);
        let first = self.m.x.facts.proven & b == 0;
        self.m.x.facts.proven |= b;
        first
    }

    fn first_rx(&mut self) {
        self.m.tunnel_at(tunnel::Event::FirstRx(self.sess));
    }
}

/// Kani modular-verification stubs replacing `tunnel_at`, `path`, and
/// `path_action` with precondition assertions plus safe havoc states.
#[cfg(kani)]
impl Machine<'_> {
    /// Fields unmodified by stubbed machine calls.
    fn frame(&self) -> (Level, Set, Set, Addr, Addr, bool) {
        let x = &self.x;
        (x.level, x.deny, x.heard, x.configured, x.reflexive, x.leads)
    }

    /// Replaces `*self.x` with an arbitrary safe member preserving `frame` and `kept`.
    fn havoc(&mut self) {
        let frame = self.frame();
        *self.x = kani::any();
        kani::assume(crate::proofs::kept(self.x) && self.frame() == frame && self.x.safe());
    }

    /// Precondition for direct handshake source: level is `Direct`, address was
    /// heard, and address is not denied.
    pub(crate) fn hs_owed(&self) -> bool {
        match self.hs {
            Some(Via::Direct(a)) => self.start_owed(a),
            _ => true,
        }
    }

    fn start_owed(&self, a: Addr) -> bool {
        self.x.level == Level::Direct && self.x.heard & bit(a) != 0 && self.x.deny & bit(a) == 0
    }

    /// Safety stub for `Machine::tunnel_at`.
    pub(crate) fn tunnel_stub(&mut self, ev: tunnel::Event) {
        use tunnel::Event as E;
        let makes = matches!(ev, E::Want | E::Answered(_) | E::Install(_));
        assert!(self.x.level != Level::None || !makes, "a tunnel at None");
        assert!(self.hs_owed(), "a path from an address not heard");
        self.havoc();
    }

    /// Calmness stub for `Machine::tunnel_at` (`calm` proofs): allows only
    /// nested `Built` (budget non-increasing) or `NoPath` (budget above
    /// `unanswered` non-increasing).
    pub(crate) fn tunnel_calm_stub(&mut self, ev: tunnel::Event) {
        use tunnel::Event as E;
        let built = matches!(ev, E::Built { .. });
        assert!(built || ev == E::NoPath, "a calm step nests no other event");
        let before = crate::calm::member_budget(self.x, self.ctx);
        let frame = self.frame();
        *self.x = kani::any();
        kani::assume(crate::proofs::kept(self.x) && self.frame() == frame);
        let after = crate::calm::member_budget(self.x, self.ctx);
        if built {
            kani::assume(after <= before);
        } else {
            kani::assume(crate::calm::above_dead(&after) <= crate::calm::above_dead(&before));
        }
    }

    /// Safety stub for `Machine::path`.
    pub(crate) fn path_stub(&mut self, ev: path::Event) {
        use path::Event as E;
        let src = match ev {
            E::Rx { from, .. } | E::Probe { from, .. } | E::Reply { from, .. } => from,
            E::Handshake { from, .. } => from,
            _ => None,
        };
        if let E::Handshake { from: Some(a), .. } = ev {
            assert!(
                self.x.deny & bit(a) == 0,
                "a handshake from a denied address"
            );
        }
        if let Some(a) = src {
            assert!(
                self.x.heard & bit(a) != 0,
                "a path from an address not heard"
            );
            assert!(
                self.x.level == Level::Direct,
                "a direct packet below Direct"
            );
        }
        self.havoc();
    }

    /// Safety stub for `Machine::path_action`.
    pub(crate) fn path_action_stub(&mut self, a: path::Action, _primary: Id) {
        assert!(self.probe_owed(a), "a probe the view does not allow");
        self.havoc();
    }

    /// Precondition for emitted probe actions under `path::contract`.
    pub(crate) fn probe_owed(&self, a: path::Action) -> bool {
        match a {
            path::Action::Probe { to, .. } | path::Action::ProbeReply { to, .. } => {
                self.x.level == Level::Direct && self.x.deny & bit(to) == 0
            }
            _ => true,
        }
    }
}
