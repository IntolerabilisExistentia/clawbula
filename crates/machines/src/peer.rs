//! Combined per-peer state machine pairing [`Tunnel`] (sessions and handshakes)
//! with [`PeerPath`] (underlay path selection and liveness).

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::time::Duration;

use crate::path::{self, PeerPath, Random};
use crate::tunnel::{self, Tunnel, TunnelClock};
use crate::types::{Out, Types};

/// Combined tunnel and path state for one peer.
///
/// `path` is created when the first session is installed and cleared when the
/// last session is removed.
#[derive(Debug)]
pub struct Peer<T: Types> {
    pub tunnel: Tunnel<T>,
    pub path: Option<PeerPath<T>>,
    /// Deferred `NetworkChange` received while no sendable session existed
    /// (see [`PeerMut::handle`]).
    held: bool,
}

/// Mutable borrow of a peer's state fields, allowing callers to store them
/// inside their own structs.
pub struct PeerMut<'a, T: Types> {
    pub tunnel: &'a mut Tunnel<T>,
    pub path: &'a mut Option<PeerPath<T>>,
    pub held: &'a mut bool,
}

// Path events store candidates inline to avoid allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Event<T: Types> {
    Tunnel(tunnel::Event<T>),
    /// Ignored while the peer has no active session.
    Path(path::Event<T>),
}

#[derive(Debug)]
pub enum Action<T: Types> {
    Tunnel(tunnel::Action<T>),
    Path(path::Action<T>),
}

/// External peer facts needed for hand-offs between [`Tunnel`] and [`PeerPath`].
pub trait View<T: Types> {
    /// Source address of the handshake that created session `s` (`None` if relayed).
    fn handshake_from(&self, s: &T::Session) -> Option<T::Addr>;
    /// Address candidates advertised by the peer in session `s`'s handshake.
    fn handshake_cands(&self, s: &T::Session) -> T::Cands;
    /// Whether the peer was declared dead (dead-peer timeout or no path left)
    /// with no answer received since.
    fn declared_dead(&self) -> bool;
    /// Model-checking hook to enable known-bad hand-off mutations.
    fn peer_mutant(&self, _m: Mutant) -> bool {
        false
    }
}

/// Inspects a path action to see if it triggers a tunnel rehandshake.
pub trait PathAction {
    fn rehandshake(&self) -> bool;
}

impl<T: Types> PathAction for path::Action<T> {
    fn rehandshake(&self) -> bool {
        matches!(self, path::Action::Rehandshake)
    }
}

/// Driver for executing individual tunnel and path steps and collecting their
/// actions in order.
///
/// Production uses [`Node`]; `crates/spec` provides its own implementation that
/// keeps symbolic clock answers consistent across hand-off steps and drops
/// non-semantic wakeups and log notes.
pub trait Steps<T: Types> {
    type Tunnel: Out<tunnel::Action<T>> + Default + IntoIterator<Item = tunnel::Action<T>>;
    type Path: Out<path::Action<T>> + Default + IntoIterator<Item = Self::PathAction>;
    type PathAction: PathAction;
    type View: View<T>;
    fn view(&self) -> &Self::View;
    fn tunnel(&mut self, t: &mut Tunnel<T>, ev: tunnel::Event<T>, out: &mut Self::Tunnel);
    fn path(&mut self, p: &mut PeerPath<T>, ev: path::Event<T>, out: &mut Self::Path);
    /// Initializes a new [`PeerPath`] starting from `from`.
    fn start(&mut self, from: Option<T::Addr>, out: &mut Self::Path) -> PeerPath<T>;
    /// Returns whether `t` currently has a sendable primary session.
    fn sends(&self, t: &Tunnel<T>) -> bool;
    fn push_tunnel(&mut self, a: tunnel::Action<T>);
    fn push_path(&mut self, a: Self::PathAction);
}

/// Production [`Steps`] implementation running both machines against one clock,
/// view, and RNG into a flat action list.
pub struct Node<'a, C, V, R, T: Types> {
    pub c: &'a mut C,
    pub v: &'a V,
    pub rng: &'a mut R,
    pub out: &'a mut Vec<Action<T>>,
}

impl<T, C, V, R> Steps<T> for Node<'_, C, V, R, T>
where
    T: Types,
    C: TunnelClock<T> + path::Time<T>,
    V: View<T> + tunnel::View<T> + path::View<T>,
    R: Random<T>,
{
    type Tunnel = tunnel::Actions<T>;
    type Path = path::Actions<T>;
    type PathAction = path::Action<T>;
    type View = V;

    fn view(&self) -> &V {
        self.v
    }

    fn tunnel(&mut self, t: &mut Tunnel<T>, ev: tunnel::Event<T>, out: &mut Self::Tunnel) {
        t.handle(self.c, ev, self.v, &mut Jitter(self.rng, PhantomData), out);
    }

    fn path(&mut self, p: &mut PeerPath<T>, ev: path::Event<T>, out: &mut Self::Path) {
        p.handle(self.c, ev, self.v, self.rng, out);
    }

    fn start(&mut self, from: Option<T::Addr>, out: &mut Self::Path) -> PeerPath<T> {
        let mut p = PeerPath::new(self.c);
        p.start(self.c, from, self.v, out);
        p
    }

    fn sends(&self, t: &Tunnel<T>) -> bool {
        t.primary(self.c, self.v).is_some()
    }

    fn push_tunnel(&mut self, a: tunnel::Action<T>) {
        self.out.push(Action::Tunnel(a));
    }

    fn push_path(&mut self, a: path::Action<T>) {
        self.out.push(Action::Path(a));
    }
}

mod plain {
    use super::*;
    use crate::types::plain;

    plain! {
        struct Peer { tunnel, path, held }
    }
    plain! {
        enum Event { Tunnel(e), Path(e) }
        enum Action { Tunnel(a), Path(a) }
    }
}

/// Known-bad hand-off mutations used only by model-checker tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Mutant {
    /// Suppress feeding `path::Action::Rehandshake` into `tunnel::Event::NoPath`.
    NoRehandshake,
    /// Suppress forwarding handshake events to the path machine.
    NoHandshakeNews,
    /// Trigger the first probe round immediately on path creation, before a
    /// responder session is confirmed by the initiator's first packet.
    EarlyFirstRound,
}

/// Adapts [`path::Random`] to [`tunnel::Env`].
struct Jitter<'a, T, G>(&'a mut G, PhantomData<T>);

impl<T: Types, G: Random<T>> tunnel::Env for Jitter<'_, T, G> {
    fn jitter(&mut self, d: Duration, frac: f64) -> Duration {
        self.0.jitter(d, frac)
    }
}

impl<T: Types> Peer<T> {
    pub fn new(timing: T::Timing) -> Peer<T> {
        Peer {
            tunnel: Tunnel::new(timing),
            path: None,
            held: false,
        }
    }

    pub fn as_mut(&mut self) -> PeerMut<'_, T> {
        PeerMut {
            tunnel: &mut self.tunnel,
            path: &mut self.path,
            held: &mut self.held,
        }
    }

    pub fn handle(
        &mut self,
        c: &mut (impl TunnelClock<T> + path::Time<T>),
        ev: Event<T>,
        v: &(impl View<T> + tunnel::View<T> + path::View<T>),
        rng: &mut impl Random<T>,
        out: &mut Vec<Action<T>>,
    ) {
        self.as_mut().handle(ev, &mut Node { c, v, rng, out });
    }
}

impl<T: Types> PeerMut<'_, T> {
    /// Processes one event and runs any resulting hand-offs between the tunnel
    /// and path machines. Actions are emitted in causal order (hand-off actions
    /// follow the step or action that triggered them):
    ///
    /// - Installing the first session creates the path machine on the
    ///   handshake's source address; removing the last session destroys it.
    /// - Every session produced by a handshake notifies the path machine of its
    ///   source address, peer candidates, and whether the peer was dead.
    /// - Transitioning from no sendable session to having one triggers a
    ///   `TrafficCheck` (starting the first probe round). For a responder
    ///   session this waits until the initiator's first packet confirms it,
    ///   since nothing may be sent on an unconfirmed session
    ///   ([`crate::node::session`]).
    /// - A `NetworkChange` arriving while no sendable session exists is held
    ///   and replayed right before that initial `TrafficCheck`.
    /// - `path::Action::Rehandshake` feeds `tunnel::Event::NoPath` back into
    ///   the tunnel machine.
    pub fn handle(&mut self, ev: Event<T>, s: &mut impl Steps<T>) {
        match ev {
            Event::Tunnel(e) => {
                // Track sessions created by a handshake (ours via message 2, or the peer's).
                let news = match &e {
                    tunnel::Event::Answered(s) => Some((s.clone(), false)),
                    tunnel::Event::Install(s)
                    | tunnel::Event::Completed {
                        answer: tunnel::Answer::Peer(s),
                        ..
                    } => Some((s.clone(), true)),
                    _ => None,
                };
                let none = !s.sends(self.tunnel);
                self.tunnel_step(e, s);
                if let Some((h, message2)) = news
                    && !s.view().peer_mutant(Mutant::NoHandshakeNews)
                {
                    let v = s.view();
                    let ev = path::Event::Handshake {
                        from: v.handshake_from(&h),
                        message2,
                        cands: v.handshake_cands(&h),
                        dead: v.declared_dead(),
                    };
                    self.path_step(ev, s);
                }
                if none && s.sends(self.tunnel) {
                    if core::mem::take(self.held) {
                        self.path_step(path::Event::NetworkChange, s);
                    }
                    self.path_step(path::Event::TrafficCheck, s);
                }
            }
            Event::Path(path::Event::NetworkChange)
                if self.path.is_some() && !s.sends(self.tunnel) =>
            {
                *self.held = true;
            }
            Event::Path(e) => self.path_step(e, s),
        }
    }

    /// Runs one tunnel step and initializes the path machine after the tunnel's
    /// actions are emitted (unless the step also tore down the last session).
    fn tunnel_step(&mut self, ev: tunnel::Event<T>, s: &mut impl Steps<T>) {
        let mut acts = Default::default();
        s.tunnel(self.tunnel, ev, &mut acts);
        let mut start = None;
        for a in acts {
            match &a {
                tunnel::Action::Installed(h) if self.path.is_none() && start.is_none() => {
                    start = Some(s.view().handshake_from(h));
                }
                tunnel::Action::Down { .. } => {
                    *self.path = None;
                    *self.held = false;
                    start = None;
                }
                _ => {}
            }
            s.push_tunnel(a);
        }
        if let Some(from) = start {
            let mut started = Default::default();
            *self.path = Some(s.start(from, &mut started));
            for p in started {
                s.push_path(p);
            }
            if s.view().peer_mutant(Mutant::EarlyFirstRound) {
                self.path_step(path::Event::TrafficCheck, s);
            }
        }
    }

    fn path_step(&mut self, ev: path::Event<T>, s: &mut impl Steps<T>) {
        let Some(p) = self.path.as_mut() else { return };
        let mut acts = Default::default();
        s.path(p, ev, &mut acts);
        for a in acts {
            let none_left = a.rehandshake() && !s.view().peer_mutant(Mutant::NoRehandshake);
            s.push_path(a);
            if none_left {
                self.tunnel_step(tunnel::Event::NoPath, s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::Instant;
    use crate::path::{
        Addrs, Candidates, Class, PROBE_TOKEN_LEN, PunchReason, Token, is_v6, usable_candidate,
    };
    use crate::types::{Now, Test};

    const FROM: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 4242);
    const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 4242);

    struct V {
        t0: Instant,
        rx: Cell<Option<Instant>>,
    }

    impl tunnel::View<Test> for V {
        fn index(&self, s: &u32) -> u32 {
            *s
        }
        fn initiator(&self, _: &u32) -> bool {
            false
        }
        fn created(&self, _: &u32) -> Instant {
            self.t0
        }
        fn last_rx(&self, _: &u32) -> Option<Instant> {
            self.rx.get()
        }
        fn expires(&self, _: &u32) -> Option<Instant> {
            None
        }
        fn spent(&self, _: &u32) -> bool {
            false
        }
        fn invalid(&self, _: &u32) -> Option<&'static str> {
            None
        }
        fn counter_rekey(&self, _: &u32) -> bool {
            false
        }
        fn dead_since(&self) -> Option<Instant> {
            None
        }
        fn keepalive_since(&self) -> Option<Instant> {
            None
        }
        fn last_tx(&self) -> Option<Instant> {
            Some(self.t0)
        }
        fn last_peer_rx(&self) -> Option<Instant> {
            self.rx.get()
        }
    }

    impl path::View<Test> for V {
        fn hub(&self) -> bool {
            false
        }
        fn leads(&self) -> bool {
            false
        }
        fn class(&self, _: SocketAddr) -> Class {
            Class::Public
        }
        fn v6(&self, a: SocketAddr) -> bool {
            is_v6(a)
        }
        fn usable(&self, a: SocketAddr) -> bool {
            usable_candidate(a.ip())
        }
        fn candidates(&self) -> Addrs {
            Addrs::of([OTHER])
        }
        fn allowed(&self, _: SocketAddr) -> bool {
            true
        }
        fn relay(&self) -> bool {
            false
        }
        fn dead_since(&self) -> Option<Instant> {
            None
        }
        fn last_peer_data(&self) -> Option<Instant> {
            None
        }
        fn last_tx(&self) -> Option<Instant> {
            Some(self.t0)
        }
        fn last_rx(&self) -> Option<Instant> {
            self.rx.get()
        }
    }

    impl View<Test> for V {
        fn handshake_from(&self, s: &u32) -> Option<SocketAddr> {
            (*s == 1).then_some(FROM)
        }
        fn handshake_cands(&self, _: &u32) -> Candidates {
            Candidates::default()
        }
        fn declared_dead(&self) -> bool {
            false
        }
    }

    struct R;

    impl Random<Test> for R {
        fn token(&mut self, _: SocketAddr, _: bool) -> (Token, Token) {
            ([1; PROBE_TOKEN_LEN], [1; PROBE_TOKEN_LEN])
        }
        fn between(&mut self, lo: Duration, _: Duration) -> Duration {
            lo
        }
        fn jitter(&mut self, d: Duration, _: f64) -> Duration {
            d
        }
    }

    fn sends(out: &[Action<Test>]) -> (usize, bool) {
        let probes = out
            .iter()
            .filter(|a| matches!(a, Action::Path(path::Action::Probe { .. })))
            .count();
        let punch = out.contains(&Action::Path(path::Action::Punch(
            PunchReason::NetworkChange,
        )));
        (probes, punch)
    }

    #[test]
    fn a_responders_network_change_waits_for_the_first_packet() {
        let t0 = Instant::from_nanos(1 << 40);
        let v = V {
            t0,
            rx: Cell::new(None),
        };
        let mut p: Peer<Test> = Peer::new(tunnel::Timing::new(Duration::from_millis(100), 10));
        let mut out = Vec::new();
        p.handle(
            &mut Now(t0),
            Event::Tunnel(tunnel::Event::Answered(1)),
            &v,
            &mut R,
            &mut out,
        );
        assert!(p.path.is_some() && p.tunnel.primary(&Now(t0), &v).is_none());
        out.clear();
        let t = t0 + Duration::from_millis(10);
        p.handle(
            &mut Now(t),
            Event::Path(path::Event::NetworkChange),
            &v,
            &mut R,
            &mut out,
        );
        assert_eq!(sends(&out), (0, false), "held: {out:?}");
        let t = t + Duration::from_millis(10);
        v.rx.set(Some(t));
        p.handle(
            &mut Now(t),
            Event::Tunnel(tunnel::Event::FirstRx(1)),
            &v,
            &mut R,
            &mut out,
        );
        assert_eq!(sends(&out), (2, true), "its round: {out:?}");
    }

    /// When a responder answers a direct handshake (session 1) and later a
    /// relayed handshake (session 2) before receiving data on either, the
    /// challenge's initial probe cannot be sent yet because neither session is
    /// confirmed (`node::session` returns `None`). Once the initiator confirms
    /// session 2, the challenge's next retry goes out.
    #[test]
    fn a_responders_challenge_before_the_first_packet() {
        let t0 = Instant::from_nanos(1 << 40);
        let v = V {
            t0,
            rx: Cell::new(None),
        };
        let mut p: Peer<Test> = Peer::new(tunnel::Timing::new(Duration::from_millis(100), 10));
        let mut out = Vec::new();
        p.handle(
            &mut Now(t0),
            Event::Tunnel(tunnel::Event::Answered(1)),
            &v,
            &mut R,
            &mut out,
        );
        out.clear();
        // Past `UNCONFIRMED_TIMEOUT`, so session 2 displaces session 1 into
        // `previous` rather than replacing it as a retry.
        let t = t0 + tunnel::UNCONFIRMED_TIMEOUT + Duration::from_millis(10);
        p.handle(
            &mut Now(t),
            Event::Tunnel(tunnel::Event::Answered(2)),
            &v,
            &mut R,
            &mut out,
        );
        assert_eq!(sends(&out).0, 1, "the challenge's first try: {out:?}");
        let primary = p.tunnel.primary(&Now(t), &v).copied();
        let peer_has = tunnel::View::initiator(&v, &2) || tunnel::View::last_rx(&v, &2).is_some();
        assert_eq!(crate::node::session(primary, 2, peer_has), None, "not sent");
        let t = t + Duration::from_millis(10);
        v.rx.set(Some(t));
        p.handle(
            &mut Now(t),
            Event::Tunnel(tunnel::Event::FirstRx(2)),
            &v,
            &mut R,
            &mut out,
        );
        assert_eq!(p.tunnel.primary(&Now(t), &v), Some(&2), "confirmed");
        out.clear();
        let t = t + path::DEATH.1 / 3;
        p.handle(
            &mut Now(t),
            Event::Path(path::Event::Tick),
            &v,
            &mut R,
            &mut out,
        );
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::Path(path::Action::Probe { to: FROM, .. }))),
            "its next try: {out:?}"
        );
    }
}
