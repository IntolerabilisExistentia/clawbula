//! Per-peer underlay path state machine ([`PeerPath`]) and lock-free fast-path
//! filter ([`Gates`]).
//!
//! [`PeerPath`] is deterministic and generic over [`Types`]: time arrives
//! through [`Time`], randomness through [`Random`], and storage through
//! [`store`] (sorted lists and [`Instant`](crate::Instant) in production;
//! bitsets in `crates/spec`).

use alloc::format;
use alloc::string::String;
use core::time::Duration;

use crate::types::{Out, Types};

mod addrs;
mod api;
#[cfg(all(kani, feature = "proofs"))]
pub mod arbitrary;
mod body;
mod discovery;
mod gates;
mod keys;
mod list;
mod liveness;
mod paths;
mod probes;
#[cfg(all(kani, feature = "proofs"))]
mod proofs;
mod recent;
mod route;
pub mod store;

pub use addrs::{Address, Addrs};
pub use api::*;
pub use body::*;
pub use discovery::{
    BACKOFF, BACKOFF_MAX, CHECK_INTERVAL, CLIMB_BACK, Change, IDLE_PUNCH_AFTER, MAX_CANDIDATES,
    MAX_PATHS, MAX_PUNCHES, PROBE_TRIES, PROOF_TTL, PUNCH_WINDOW, Sent, sort_addrs,
};
pub use gates::Gates;
pub use keys::{Class, Key, RELAY_KEY, class_of, is_v6, usable_candidate};
pub use liveness::{Challenge, DEATH, QUIET, SUSPECT};
pub use paths::{PathInfo, Paths};
pub use probes::{Probe, ProbeList};
pub use recent::Limits;
pub use route::{Clock, MAX_MOVES, MOVE_WINDOW};
pub use store::{Cands, Limit, Probes, Rtt, Set, Table, Tag, Time, Timer};

use discovery::*;
pub use list::{Items, List};
use liveness::*;
use route::*;

/// Per-peer underlay path state machine (shared across all sessions of a peer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerPath<T: Types> {
    route: RouteState<T>,
    life: Liveness<T>,
    discovery: Discovery<T>,
    limits: T::Limits,
}

/// Marker trait for instantiations whose path state is `Copy` (used by models).
pub trait Small:
    Types<Set: Copy, Table: Copy, Probes: Copy, Limits: Copy, Rtt: Copy, Tag: Copy>
{
}

impl<T> Small for T where
    T: Types<Set: Copy, Table: Copy, Probes: Copy, Limits: Copy, Rtt: Copy, Tag: Copy>
{
}

impl<T: Small> Copy for PeerPath<T> {}
impl<T: Small> Copy for RouteState<T> {}
impl<T: Small> Copy for Liveness<T> {}
impl<T: Small> Copy for Challenge<T> {}
impl<T: Small> Copy for Discovery<T> {}

pub(super) fn clamp(d: Duration, (lo, hi): (Duration, Duration)) -> Duration {
    d.clamp(lo, hi)
}

/// Mutable view into [`PeerPath`] fields for proofs and model checkers ([`PeerPath::parts_mut`]).
#[cfg(feature = "parts")]
pub struct Parts<'a, T: Types> {
    pub remote: &'a mut Remote<T::Addr>,
    pub leads: &'a mut bool,
    pub class: &'a mut Option<Class>,
    pub clock: &'a mut Clock,
    pub followed: &'a mut Option<(Clock, Remote<T::Addr>)>,
    pub remembered: &'a mut [Option<T::Addr>; 2],
    pub challenge: &'a mut Option<Challenge<T>>,
    pub answered: &'a mut Option<T::Stamp>,
    pub rtt: &'a mut T::Rtt,
    pub suspicion_at: &'a mut T::Stamp,
    pub paths: &'a mut T::Table,
    pub probes: &'a mut T::Probes,
    pub round_at: &'a mut Option<T::Stamp>,
    pub want_round: &'a mut bool,
    pub seen: &'a mut T::Set,
    pub peer: &'a mut T::Cands,
    pub punched: &'a mut bool,
    pub next_check: &'a mut T::Stamp,
    pub moved: &'a mut bool,
    pub change: &'a mut Change,
    pub resumed: &'a mut bool,
    pub limits: &'a mut T::Limits,
}

/// Individual sub-steps of [`PeerPath::handle`], exposed for compositional Kani proofs.
#[cfg(feature = "parts")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part<A> {
    /// Apply deferred network change and idle-resume challenge (first stage of a tick).
    Use,
    Round,
    ProbeRound,
    ProbeTimers,
    ChallengeTimers,
    Check,
    Death,
    Recover,
    Climb,
    Probe(A),
}

impl<T: Types> PeerPath<T> {
    pub fn new(c: &mut impl Time<T>) -> PeerPath<T> {
        PeerPath {
            route: RouteState {
                remote: Remote::None,
                leads: false,
                class: None,
                clock: Clock::default(),
                // Peer starts at default clock with no observed source yet.
                followed: Some((Clock::default(), Remote::None)),
                remembered: [None, None],
            },
            life: Liveness {
                challenge: None,
                answered: None,
                rtt: T::Rtt::default(),
                resumed: false,
                suspicion_at: c.now(Timer::Look),
            },
            discovery: Discovery {
                paths: T::Table::default(),
                probes: T::Probes::default(),
                round_at: None,
                want_round: false,
                seen: T::Set::default(),
                peer: T::Cands::default(),
                punched: false,
                next_check: c.now(Timer::Check),
                moved: false,
                change: Change::No,
            },
            limits: T::Limits::default(),
        }
    }

    /// Checks structural state invariants that must hold after every event.
    pub fn check_invariants(&self) -> Result<(), String> {
        match self.broken_invariant() {
            None => Ok(()),
            Some((what, None)) => Err(what.into()),
            Some((what, Some(a))) => Err(format!("{what} for {a:?}")),
        }
    }

    /// Returns the first violated invariant without allocating (used by Kani proofs).
    /// Covers `route.remote`, `life.challenge`, and `discovery.probes`.
    pub fn broken_invariant(&self) -> Option<(&'static str, Option<T::Addr>)> {
        let tries =
            |n: u8, sent: T::Stamp, next: T::Stamp| n == 0 || n > PROBE_TRIES || sent > next;
        if let Some(c) = &self.life.challenge {
            let Some(r) = self.route.remote.addr() else {
                return Some(("challenge requires a direct remote", None));
            };
            if c.started > c.deadline {
                return Some(("challenge deadline precedes its start", None));
            }
            if tries(c.tries, c.sent_at, c.next_at) {
                return Some(("invalid probe attempts or deadline", Some(r)));
            }
            if c.tries >= PROBE_TRIES && c.next_at < c.deadline {
                return Some(("challenge's last try waits for the deadline", None));
            }
        }
        let probes = &self.discovery.probes;
        if let Some(a) = probes.twice() {
            return Some(("multiple probes of one address", Some(a)));
        }
        if let Some(a) = probes.find_bad(tries) {
            return Some(("invalid probe attempts or deadline", Some(a)));
        }
        None
    }

    // ---- state accessors ----------------------------------------------

    pub fn remote(&self) -> Remote<T::Addr> {
        self.route.remote
    }

    pub fn last_class(&self) -> Option<Class> {
        self.route.class
    }

    pub fn clock(&self) -> Clock {
        self.route.clock
    }

    pub fn leads(&self) -> bool {
        self.route.leads
    }

    pub fn followed(&self) -> Option<(Clock, Remote<T::Addr>)> {
        self.route.followed
    }

    /// Most recent direct remote per address family (`[IPv4, IPv6]`).
    pub fn remembered(&self) -> [Option<T::Addr>; 2] {
        self.route.remembered
    }

    pub fn challenge(&self) -> Option<&Challenge<T>> {
        self.life.challenge.as_ref()
    }

    /// Start timestamp of the last answered challenge.
    pub fn answered(&self) -> Option<T::Stamp> {
        self.life.answered
    }

    pub fn paths(&self) -> &T::Table {
        &self.discovery.paths
    }

    pub fn probes(&self) -> &T::Probes {
        &self.discovery.probes
    }

    pub fn round_at(&self) -> Option<T::Stamp> {
        self.discovery.round_at
    }

    pub fn want_round(&self) -> bool {
        self.discovery.want_round
    }

    pub fn seen(&self) -> T::Set {
        self.discovery.seen.clone()
    }

    pub fn peer(&self) -> T::Cands {
        self.discovery.peer
    }

    pub fn punched(&self) -> bool {
        self.discovery.punched
    }

    pub fn moved(&self) -> bool {
        self.discovery.moved
    }

    pub fn change(&self) -> Change {
        self.discovery.change
    }

    pub fn resumed(&self) -> bool {
        self.life.resumed
    }

    pub fn limits(&self) -> &T::Limits {
        &self.limits
    }

    #[cfg(feature = "parts")]
    pub fn parts_mut(&mut self) -> Parts<'_, T> {
        Parts {
            remote: &mut self.route.remote,
            leads: &mut self.route.leads,
            class: &mut self.route.class,
            clock: &mut self.route.clock,
            followed: &mut self.route.followed,
            remembered: &mut self.route.remembered,
            challenge: &mut self.life.challenge,
            answered: &mut self.life.answered,
            rtt: &mut self.life.rtt,
            suspicion_at: &mut self.life.suspicion_at,
            paths: &mut self.discovery.paths,
            probes: &mut self.discovery.probes,
            round_at: &mut self.discovery.round_at,
            want_round: &mut self.discovery.want_round,
            seen: &mut self.discovery.seen,
            peer: &mut self.discovery.peer,
            punched: &mut self.discovery.punched,
            next_check: &mut self.discovery.next_check,
            moved: &mut self.discovery.moved,
            change: &mut self.discovery.change,
            resumed: &mut self.life.resumed,
            limits: &mut self.limits,
        }
    }

    #[cfg(feature = "parts")]
    pub fn part(
        &mut self,
        c: &mut impl Time<T>,
        part: Part<T::Addr>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        match part {
            Part::Use => self.use_due(c, v, rng, out),
            Part::Round => self.round(c, v, rng, out),
            Part::ProbeRound => self.probe_round(c, v, rng, out),
            Part::ProbeTimers => self.probe_timers(c, rng, out),
            Part::ChallengeTimers => self.challenge_timers(c, v, rng, out),
            Part::Check => self.check(c, v, rng, out),
            Part::Death => self.death(c, v, out),
            Part::Recover => self.recover(c, v, rng, out),
            Part::Climb => self.climb(c, v, out),
            Part::Probe(to) => self.probe(c, to, v, rng, out),
        }
    }

    /// Sets the initial remote from the first handshake (`None` means relay).
    /// The first discovery round is triggered once a sendable session exists
    /// (`PeerMut::handle`).
    pub fn start(
        &mut self,
        c: &mut impl Time<T>,
        from: Option<T::Addr>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let to = from.map_or(Remote::Relay, Remote::Direct);
        self.set_remote(c, to, Why::Handshake, v, out);
    }

    pub fn gates(&self) -> Gates<T::Addr, T::Stamp> {
        Gates {
            remote: self.route.remote,
            clock: self.route.clock,
            followed: self.route.followed,
            next_check: self.discovery.next_check,
        }
    }

    pub fn challenging(&self) -> bool {
        self.life.challenge.is_some()
    }

    pub fn idle(&self) -> bool {
        self.discovery.probes.is_empty()
            && self.life.challenge.is_none()
            && self.discovery.round_at.is_none()
            && !self.discovery.want_round
            && !self.life.resumed
            && self.discovery.change != Change::Due
    }

    /// Returns the earliest deadline at which [`Event::Tick`] is needed.
    pub fn next_wake(&self) -> Option<T::Stamp> {
        let look = matches!(self.route.remote, Remote::Direct(_)).then_some(self.life.suspicion_at);
        self.next_work().into_iter().chain(look).min()
    }

    /// Earliest non-polling work deadline (round, probe retry, or challenge).
    fn next_work(&self) -> Option<T::Stamp> {
        let challenge = self
            .life
            .challenge
            .as_ref()
            .map(|c| c.next_at.min(c.deadline));
        let probes = &self.discovery.probes;
        let tries = probes.out();
        (self.discovery.round_at.into_iter())
            .chain(tries.iter().filter_map(|a| probes.next_at(a)))
            .chain(challenge)
            .min()
    }

    /// Returns true if a tick has active work beyond the periodic suspicion check.
    pub fn works(&self, c: &impl Time<T>) -> bool {
        self.discovery.want_round || self.work_due(c)
    }

    fn work_due(&self, c: &impl Time<T>) -> bool {
        if self.round_due(c) {
            return true;
        }
        let out = self.discovery.probes.out();
        for a in out.iter() {
            if self.probe_due(c, a) {
                return true;
            }
        }
        (self.life.challenge.as_ref())
            .is_some_and(|ch| Self::try_due(ch, c) || Self::deadline(ch, c))
    }

    // ---- timer queries ------------------------------------------------
    //
    // Each `Timer` variant is queried in exactly one helper below against its
    // corresponding stored timestamp (see `types::Clock`).

    fn proven(&self, c: &impl Time<T>, a: T::Addr) -> bool {
        (self.discovery.paths.proof(a)).is_some_and(|t| Self::fresh(c, a, t))
    }

    fn fresh(c: &impl Time<T>, a: T::Addr, at: T::Stamp) -> bool {
        !c.passed(Timer::Proof(a), at)
    }

    fn backed_off(&self, c: &impl Time<T>, a: T::Addr) -> bool {
        (self.discovery.paths.retry(a)).is_some_and(|t| !c.passed(Timer::Retry(a), t))
    }

    fn probe_due(&self, c: &impl Time<T>, a: T::Addr) -> bool {
        (self.discovery.probes.next_at(a)).is_some_and(|t| c.passed(Timer::Probe(a), t))
    }

    fn try_due(ch: &Challenge<T>, c: &impl Time<T>) -> bool {
        c.passed(Timer::Challenge, ch.next_at)
    }

    fn deadline(ch: &Challenge<T>, c: &impl Time<T>) -> bool {
        c.passed(Timer::Deadline, ch.deadline)
    }

    fn round_due(&self, c: &impl Time<T>) -> bool {
        (self.discovery.round_at).is_some_and(|t| c.passed(Timer::Round, t))
    }

    fn check_due(&self, c: &impl Time<T>) -> bool {
        c.passed(Timer::Check, self.discovery.next_check)
    }

    /// Returns true if traffic passed in either direction within [`IDLE_PUNCH_AFTER`].
    fn in_use(c: &impl Time<T>, v: &impl View<T>) -> bool {
        c.recent(Timer::Idle, [v.last_rx(), v.last_tx()])
    }

    fn suspected(c: &impl Time<T>, window: Duration, since: T::Stamp) -> bool {
        c.passed(Timer::Suspect(window), since)
    }

    /// Returns true if the remote answered a challenge and no peer data has
    /// arrived since that challenge started (quiet-peer grace applies).
    fn quiet(&self, c: &impl Time<T>, v: &impl View<T>) -> bool {
        self.life.answered.is_some_and(|a| {
            v.last_peer_data()
                .is_none_or(|d| !c.reached(Timer::Quiet, d, a))
        })
    }

    // ---- events -------------------------------------------------------

    pub fn handle(
        &mut self,
        c: &mut impl Time<T>,
        ev: Event<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        self.route.leads = v.leads();
        let remote = self.route.remote;
        match ev {
            Event::Rx { from, clock } => self.roam(c, from, clock, v, out),
            Event::Handshake {
                from,
                message2,
                cands,
                dead,
            } => {
                self.discovery.peer = cands;
                self.on_handshake(c, from, message2, dead, v, rng, out)
            }
            Event::RelayDown => self.on_relay_down(c, v, out),
            Event::Probe { from, token } => self.on_probe(c, from, token, v, rng, out),
            Event::Reply { from, token } => self.on_reply(c, from, token, v, out),
            Event::PunchRequest { cands } => self.on_punch_request(c, cands, v, rng, out),
            Event::NetworkChange => self.on_network_change(c, v, rng, out),
            Event::OwnCandidates => self.on_own_candidates(c, v, out),
            Event::IdleResume => self.on_idle_resume(v, out),
            Event::TrafficCheck => {
                self.used(out);
                self.on_traffic_check(c, v, rng, out)
            }
            Event::Tick => self.tick(c, v, rng, out),
        }
        if self.discovery.change == Change::No || self.route.remote != remote {
            self.route.class = self.class(v);
        }
        if self.discovery.paths.crowded() {
            self.prune(c, v);
        }
    }

    fn tick(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        self.use_due(c, v, rng, out);
        // If only the periodic suspicion poll is due, skip round/timer work.
        if !self.discovery.want_round && !self.work_due(c) {
            self.check(c, v, rng, out);
            return;
        }
        self.round(c, v, rng, out);
        self.probe_timers(c, rng, out);
        self.challenge_timers(c, v, rng, out);
        self.check(c, v, rng, out);
    }

    /// Applies deferred work queued from the data path: a held network change
    /// and/or an idle-resume remote challenge.
    fn use_due(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let resumed = core::mem::take(&mut self.life.resumed);
        if self.change_due(c, v) {
            self.network_changed(c, resumed, v, rng, out);
        }
        if resumed {
            self.challenge_remote(c, v, rng, out);
        }
    }
}

impl<T: Types<Limits = Limits>> PeerPath<T> {
    pub fn punches_taken(&self, now: crate::Instant) -> usize {
        self.limits.punches_taken(now)
    }
}

// Manual `kani::Arbitrary` impls because bounds depend on `T`'s associated types.
#[cfg(kani)]
mod any {
    use super::*;
    use kani::Arbitrary;

    impl<T: Types> Arbitrary for Challenge<T>
    where
        T::Stamp: Arbitrary,
        T::Tag: Arbitrary,
    {
        fn any() -> Self {
            Challenge {
                started: kani::any(),
                deadline: kani::any(),
                tag: kani::any(),
                tries: kani::any(),
                sent_at: kani::any(),
                next_at: kani::any(),
                after_move: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for PeerPath<T>
    where
        T::Addr: Arbitrary,
        T::Stamp: Arbitrary,
        T::Tag: Arbitrary,
        T::Rtt: Arbitrary,
        T::Table: Arbitrary,
        T::Probes: Arbitrary,
        T::Set: Arbitrary,
        T::Cands: Arbitrary,
        T::Limits: Arbitrary,
    {
        fn any() -> Self {
            PeerPath {
                route: RouteState {
                    remote: kani::any(),
                    leads: kani::any(),
                    class: kani::any(),
                    clock: kani::any(),
                    followed: kani::any(),
                    remembered: kani::any(),
                },
                life: Liveness {
                    challenge: kani::any(),
                    answered: kani::any(),
                    rtt: kani::any(),
                    resumed: kani::any(),
                    suspicion_at: kani::any(),
                },
                discovery: Discovery {
                    paths: kani::any(),
                    probes: kani::any(),
                    round_at: kani::any(),
                    want_round: kani::any(),
                    seen: kani::any(),
                    peer: kani::any(),
                    punched: kani::any(),
                    next_check: kani::any(),
                    moved: kani::any(),
                    change: kani::any(),
                },
                limits: kani::any(),
            }
        }
    }

    impl<T: Types> Arbitrary for Note<T>
    where
        T::Addr: Arbitrary,
        T::Set: Arbitrary,
    {
        fn any() -> Self {
            match kani::any::<u8>() {
                0 => Note::Probing {
                    candidates: kani::any(),
                },
                1 => Note::Moved {
                    from: kani::any(),
                    to: kani::any(),
                    why: kani::any(),
                },
                2 => Note::Challenging {
                    remote: kani::any(),
                },
                3 => Note::Ignored,
                _ => Note::ReplyWrongAddr {
                    from: kani::any(),
                    probed: kani::any(),
                },
            }
        }
    }

    impl<T: Types> Arbitrary for Action<T>
    where
        T::Addr: Arbitrary,
        T::Token: Arbitrary,
        T::Set: Arbitrary,
    {
        fn any() -> Self {
            match kani::any::<u8>() {
                0 => Action::Probe {
                    to: kani::any(),
                    token: kani::any(),
                },
                1 => Action::ProbeReply {
                    to: kani::any(),
                    token: kani::any(),
                },
                2 => Action::Punch(kani::any()),
                3 => Action::Rehandshake,
                4 => Action::Keepalive,
                5 => Action::WantRelay,
                6 => Action::Wake,
                _ => Action::Note(kani::any()),
            }
        }
    }

    impl<T: Types> Arbitrary for Event<T>
    where
        T::Addr: Arbitrary,
        T::Token: Arbitrary,
        T::Cands: Arbitrary,
    {
        fn any() -> Self {
            match kani::any::<u8>() {
                0 => Event::Rx {
                    from: kani::any(),
                    clock: kani::any(),
                },
                1 => Event::Probe {
                    from: kani::any(),
                    token: kani::any(),
                },
                2 => Event::Reply {
                    from: kani::any(),
                    token: kani::any(),
                },
                3 => Event::Handshake {
                    from: kani::any(),
                    message2: kani::any(),
                    cands: kani::any(),
                    dead: kani::any(),
                },
                4 => Event::PunchRequest { cands: kani::any() },
                5 => Event::NetworkChange,
                6 => Event::OwnCandidates,
                7 => Event::IdleResume,
                8 => Event::TrafficCheck,
                9 => Event::RelayDown,
                _ => Event::Tick,
            }
        }
    }
}

#[cfg(test)]
mod rules_tests;

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::net::SocketAddr;

    use ipnet::IpNet;

    use super::*;
    use crate::Instant;
    use crate::types::{Now, Test};

    type PeerPath = super::PeerPath<Test>;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    struct TestView {
        since: Option<Instant>,
    }
    impl View<Test> for TestView {
        fn hub(&self) -> bool {
            true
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
            Addrs::default()
        }
        fn allowed(&self, _: SocketAddr) -> bool {
            true
        }
        fn relay(&self) -> bool {
            false
        }
        fn dead_since(&self) -> Option<Instant> {
            self.since
        }
        fn last_peer_data(&self) -> Option<Instant> {
            None
        }
        fn last_tx(&self) -> Option<Instant> {
            self.since
        }
        fn last_rx(&self) -> Option<Instant> {
            None
        }
    }
    #[derive(Default)]
    struct TestRandom(u8);
    impl Random<Test> for TestRandom {
        fn token(&mut self, _to: SocketAddr, _challenge: bool) -> (Token, Token) {
            self.0 += 1;
            ([self.0; PROBE_TOKEN_LEN], [self.0; PROBE_TOKEN_LEN])
        }
        fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
            (lo + hi) / 2
        }
        fn jitter(&mut self, d: Duration, _: f64) -> Duration {
            d
        }
    }

    #[test]
    fn next_wake_covers_idle_observation_and_suspicion() {
        let now = Instant::now();
        let remote = sa("192.0.2.1:4242");
        let mut m = PeerPath::new(&mut Now(now));
        let mut v = TestView { since: None };
        let mut rng = TestRandom::default();
        let mut out = Vec::new();
        m.start(&mut Now(now), Some(remote), &v, &mut out);
        m.handle(&mut Now(now), Event::Tick, &v, &mut rng, &mut out);
        assert_eq!(m.next_wake(), Some(now + CHECK_INTERVAL));
        // Outbound data updates `dead_since` outside the path machine; the
        // next poll observes it and schedules the exact suspicion deadline.
        let sent = now + CHECK_INTERVAL - Duration::from_millis(100);
        v.since = Some(sent);
        let observe = m.next_wake().unwrap();
        m.handle(&mut Now(observe), Event::Tick, &v, &mut rng, &mut out);
        let due = sent + SUSPECT.0;
        assert_eq!(m.next_wake(), Some(due));
        assert!(!m.challenging());
        m.handle(&mut Now(due), Event::Tick, &v, &mut rng, &mut out);
        assert!(m.challenging());
        assert_eq!(m.next_wake(), Some(due + clamp(m.rtt() * 10, DEATH) / 3));
        assert!(m.check_invariants().is_ok());
    }

    #[test]
    fn broken_invariants_are_detected() {
        let now = Instant::now();
        let mut m = PeerPath::new(&mut Now(now));
        assert!(m.check_invariants().is_ok());
        m.life.challenge = Some(Challenge {
            started: now,
            deadline: now,
            tag: [0; PROBE_TOKEN_LEN],
            tries: 1,
            sent_at: now,
            next_at: now,
            after_move: false,
        });
        assert!(
            m.check_invariants()
                .unwrap_err()
                .contains("challenge requires a direct remote")
        );
        m.life.challenge = None;
        let p = Probe {
            token: [0; PROBE_TOKEN_LEN],
            to: sa("192.0.2.1:4242"),
            tries: 1,
            sent_at: now,
            next_at: now,
            after_move: false,
            renewed: false,
        };
        m.discovery.probes.put(p);
        assert!(m.check_invariants().is_ok());
        m.discovery.probes.put(p);
        assert!(
            m.check_invariants()
                .unwrap_err()
                .contains("multiple probes")
        );
    }

    #[test]
    fn classes() {
        let local = [net("192.168.1.0/24")];
        assert_eq!(class_of(sa("192.168.1.7:4242"), &local), Class::OnLink);
        assert_eq!(class_of(sa("10.2.0.1:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("100.64.3.1:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("[fd00::1]:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("203.0.113.5:4242"), &local), Class::Public);
        assert_eq!(class_of(sa("[2001:db8::1]:4242"), &local), Class::Public);
        assert_eq!(
            class_of(sa("[::ffff:192.168.1.7]:4242"), &local),
            Class::OnLink
        );
    }

    #[test]
    fn keys() {
        assert!(Key(Class::Private, false) > Key(Class::Public, true));
        assert!(Key(Class::Public, true) > Key(Class::Public, false));
        assert!(RELAY_KEY < Key(Class::Public, false));
    }

    #[test]
    fn bodies() {
        let t = [7u8; PROBE_TOKEN_LEN];
        assert_eq!(parse_probe(&t), Some(t));
        assert_eq!(parse_probe(&[t.as_slice(), &[9]].concat()), None);
    }

    #[test]
    fn gates() {
        let t = Instant::now();
        let r = sa("198.51.100.2:4242");
        let x = sa("203.0.113.9:4242");
        let c = |moves, echo| Clock {
            moves,
            echo,
            follows: false,
        };
        let g = Gates {
            remote: Remote::Direct(r),
            clock: c(7, 3),
            followed: Some((c(3, 6), Remote::Direct(r))),
            next_check: t,
        };
        assert!(!g.rx_needed(Some(r), true, c(3, 6)));
        assert!(g.rx_needed(Some(r), true, c(3, 7)), "another clock");
        assert!(g.rx_needed(Some(r), true, c(4, 6)), "new moves");
        assert!(g.rx_needed(Some(x), true, c(3, 6)), "from elsewhere");
        assert!(
            !g.rx_needed(Some(x), false, c(3, 6)),
            "not the newest on the top"
        );
        assert!(g.rx_needed(None, true, c(3, 6)), "relayed while direct");
        // Reflection accepted from a source other than the active remote.
        let g = Gates {
            followed: Some((c(3, 6), Remote::Direct(x))),
            ..g
        };
        assert!(!g.rx_needed(Some(x), true, c(3, 6)));
        assert!(g.rx_needed(Some(r), true, c(3, 6)));
        let g = Gates {
            followed: None,
            ..g
        };
        assert!(g.rx_needed(Some(r), true, c(3, 6)), "nothing taken");
        let g = Gates {
            remote: Remote::Relay,
            followed: Some((c(3, 6), Remote::Relay)),
            ..g
        };
        assert!(!g.rx_needed(None, true, c(3, 6)));
        assert!(g.rx_needed(Some(x), true, c(3, 6)));
        let g = Gates {
            remote: Remote::None,
            ..g
        };
        assert!(g.rx_needed(None, true, c(3, 6)), "no remote: any");
    }
}
