//! Candidate discovery, path probing, and NAT hole punching.
//!
//! Probe rounds test peer candidates; a reply carrying our token from the
//! probed address proves reachability and lets the leader promote to a
//! strictly higher-ranked path. Probes also open NAT mappings after local
//! network changes and in response to peer punch requests.

use core::net::IpAddr;
use core::net::SocketAddr;
use core::time::Duration;

use crate::types::{Out, Types};

use super::*;

pub const PROBE_TRIES: u8 = 3;

pub const MAX_CANDIDATES: usize = 8;

/// Maximum path table entries retained after [`PeerPath::prune`].
pub const MAX_PATHS: usize = 4 * MAX_CANDIDATES;

/// Mean interval between promotion checks while a tunnel carries traffic.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

pub const BACKOFF: Duration = Duration::from_secs(5);

pub const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Delay before running a recovery probe round after a path death move.
/// Also serves as the retry timer after falling back to `Remote::None`, when
/// no traffic flows to trigger `TrafficCheck`.
pub const CLIMB_BACK: Duration = Duration::from_secs(5);

pub const PROOF_TTL: Duration = Duration::from_secs(10);

/// Rate limit on incoming peer punch requests per [`PUNCH_WINDOW`].
/// A single peer network change produces up to two requests (immediately, and
/// once a lighthouse reports the new reflexive address).
pub const MAX_PUNCHES: usize = 4;
pub const PUNCH_WINDOW: Duration = Duration::from_secs(2);

/// Clamp range for 2-RTT probe retry spacing.
pub(super) const SPACING: (Duration, Duration) =
    (Duration::from_millis(250), Duration::from_secs(1));

/// Discovery and probing state. At most one candidate probe is in flight per
/// address (separate from any active remote challenge).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Discovery<T: Types> {
    pub(super) paths: T::Table,
    pub(super) probes: T::Probes,
    pub(super) round_at: Option<T::Stamp>,
    /// Requests a probe round to be scheduled on the next tick.
    pub(super) want_round: bool,
    /// Candidate set observed on the last round, used to detect additions/removals.
    pub(super) seen: T::Set,
    /// Candidates advertised in the peer's latest handshake or punch request.
    pub(super) peer: T::Cands,
    /// True once a promotion round has sent a punch request for the current remote.
    pub(super) punched: bool,
    pub(super) next_check: T::Stamp,
    /// Set on a local network change until the remote answers a post-change
    /// probe. Because probes do not roam the peer's remote, incoming remote
    /// probes and the first post-change reply emit a keepalive to move the
    /// peer to our new source address once its NAT opens.
    pub(super) moved: bool,
    /// Deferred local network change recorded while the tunnel was idle.
    pub(super) change: Change,
}

/// State of a deferred network change waiting for tunnel traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Change {
    No,
    /// Deferred while the tunnel is idle.
    Kept,
    /// Tunnel saw traffic; apply on the next tick.
    Due,
}

pub(super) fn backoff<T: Types>(failures: u32, rng: &mut impl Random<T>) -> Duration {
    let d = BACKOFF
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(BACKOFF_MAX);
    rng.jitter(d, 0.2)
}

/// Silence threshold after which an outbound packet triggers a punch request.
/// Chosen at 25 s to sit just under common 30-60 s NAT UDP timeouts while
/// staying above the 10 s passive keepalive interval on active tunnels.
pub const IDLE_PUNCH_AFTER: Duration = Duration::from_secs(25);

/// Sorts and deduplicates addresses: IPv6 first, then public IPv4, then
/// private IPv4, then IP and port.
pub fn sort_addrs(addrs: &mut List<SocketAddr>) {
    if addrs.len() < 2 {
        return;
    }
    addrs.sort_unstable_by(addr_order);
    addrs.dedup();
}

pub(super) fn addr_order(a: &SocketAddr, b: &SocketAddr) -> core::cmp::Ordering {
    use core::cmp::Ordering::*;
    match (a.ip(), b.ip()) {
        (IpAddr::V6(_), IpAddr::V4(_)) => return Less,
        (IpAddr::V4(_), IpAddr::V6(_)) => return Greater,
        (IpAddr::V4(a4), IpAddr::V4(b4)) => match (a4.is_private(), b4.is_private()) {
            (false, true) => return Less,
            (true, false) => return Greater,
            _ => {}
        },
        _ => {}
    }
    // Fall back to full SocketAddr ordering (including IPv6 flowinfo/scope_id)
    // so `addr_order` is a strict total order matching `Eq`.
    (a.ip().cmp(&b.ip()).then(a.port().cmp(&b.port()))).then_with(|| a.cmp(b))
}

/// Metadata for an in-flight probe matched by a reply token (only the latest
/// attempt's token matches).
#[derive(Debug, Clone, Copy)]
pub struct Sent<A, S> {
    pub to: A,
    /// True if a reply to this probe resolves the active remote challenge
    /// (either the challenge's own probe or a post-challenge probe to the same
    /// remote sent by a network change).
    pub challenge: bool,
    pub at: S,
    pub after_move: bool,
}

impl<T: Types> PeerPath<T> {
    /// Known peer candidates: view candidates, peer-advertised candidates, and
    /// remembered direct remotes.
    pub fn candidates(&self, v: &impl View<T>) -> T::Set {
        let mut c = v.candidates();
        c.union(&self.discovery.peer.set());
        let mut k = 0;
        while k < 2 {
            if let Some(a) = self.route.remembered[k] {
                c.insert(a);
            }
            k += 1;
        }
        c
    }

    /// [`Self::candidates`] unioned with reflexive addresses that have probed us.
    pub fn reachable(&self, v: &impl View<T>) -> T::Set {
        let mut c = self.candidates(v);
        c.union(&self.discovery.paths.reflexives());
        c
    }

    pub(super) fn probe(
        &mut self,
        c: &mut impl Time<T>,
        to: T::Addr,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let allowed = v.allowed(to) || v.mutant(Mutant::ProbeDenied);
        if !allowed || !v.usable(to) {
            return;
        }
        let (tag, token) = rng.token(to, false);
        let sent = c.now(Timer::Sent(to));
        let next = c.after(Timer::Probe(to), self.spacing());
        let after = self.discovery.moved;
        self.discovery.probes.start(to, tag, sent, next, after);
        out.push(Action::Probe { to, token });
        out.note(|| Action::Wake);
    }

    pub(super) fn spacing(&self) -> Duration {
        clamp(self.rtt() * 2, SPACING)
    }

    /// Returns true if a candidate probe or remote challenge is in flight for `to`.
    pub(super) fn probing(&self, to: T::Addr) -> bool {
        self.discovery.probes.has(to)
            || self.life.challenge.is_some() && self.route.remote == Remote::Direct(to)
    }

    /// Looks up the in-flight probe or challenge whose latest attempt carried `token`.
    pub fn sent(&self, token: &T::Token) -> Option<Sent<T::Addr, T::Stamp>> {
        let challenged = match (&self.life.challenge, self.route.remote) {
            (Some(c), Remote::Direct(r)) => Some((c, r)),
            _ => None,
        };
        if let Some((c, r)) = challenged
            && c.tag.matches(token, r, true)
        {
            return Some(Sent {
                to: r,
                challenge: true,
                at: c.sent_at,
                after_move: c.after_move,
            });
        }
        let probes = &self.discovery.probes;
        let to = probes.find(token)?;
        Some(Sent {
            to,
            challenge: challenged.is_some_and(|(_, r)| r == to),
            at: probes.sent_at(to)?,
            after_move: probes.after_move(to),
        })
    }

    /// Emits a punch request. Promotion punches are sent at most once per
    /// remote because active traffic keeps the NAT mapping open afterward.
    pub(super) fn punch(
        &mut self,
        reason: PunchReason,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if v.mutant(Mutant::NoPunch) {
            return;
        }
        if reason == PunchReason::Promotion {
            if self.discovery.punched {
                return;
            }
            self.discovery.punched = true;
        }
        out.push(Action::Punch(reason));
    }

    /// Returns the highest-ranked address proven within [`PROOF_TTL`] matching
    /// `keep`, breaking ties by address set order.
    pub(super) fn best(
        &self,
        c: &impl Time<T>,
        v: &impl View<T>,
        keep: impl Fn(T::Addr) -> bool,
    ) -> Option<(Key, T::Addr)> {
        let mut best: Option<(Key, T::Addr)> = None;
        self.discovery.paths.for_each_proof(|a, t| {
            if !keep(a) || !Self::fresh(c, a, t) {
                return;
            }
            let k = self.key_of(Remote::Direct(a), v).expect("key");
            if best.is_none_or(|(bk, _)| k > bk) {
                best = Some((k, a));
            }
        });
        best
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_probe(
        &mut self,
        c: &mut impl Time<T>,
        from: Option<T::Addr>,
        token: T::Token,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(s) = from else {
            // Relayed probes cannot verify direct reachability.
            out.note(|| Action::Note(Note::Ignored));
            return;
        };
        if !v.allowed(s) {
            out.note(|| Action::Note(Note::Ignored));
            return;
        }
        out.push(Action::ProbeReply { to: s, token });
        // Do not clear `moved`: the probe may have targeted our old source address.
        if self.route.remote == Remote::Direct(s) && self.discovery.moved {
            out.push(Action::Keepalive);
        }
        let at = c.now(Timer::Reflected(s));
        self.discovery.paths.reflect(s, at);
        // Triggered check: probe back if the source outranks our current path.
        // An existing in-flight probe gets its retry budget reset at most once
        // (the peer's NAT just opened, while capping renewals prevents probe
        // storms under asymmetric replies). Backed-off addresses are skipped
        // unless we have no remote at all.
        let backed_off = self.backed_off(c, s) && self.route.remote != Remote::None;
        if !backed_off && !self.proven(c, s) && self.key_of(Remote::Direct(s), v) > self.key(v) {
            if self.discovery.probes.has(s) {
                if !self.discovery.probes.renewed(s) {
                    self.discovery.probes.renew(s);
                }
            } else if !self.probing(s) {
                self.probe(c, s, v, rng, out);
            }
        }
        self.climb(c, v, out);
    }

    pub(super) fn on_reply(
        &mut self,
        c: &mut impl Time<T>,
        from: Option<T::Addr>,
        token: T::Token,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(from) = from else {
            out.note(|| Action::Note(Note::Ignored));
            return;
        };
        let Some(probe) = self.sent(&token) else {
            return;
        };
        // Receiving a matching token proves the remote reached the peer even
        // if the reply returned from a different address.
        if probe.challenge {
            self.challenge_answered();
        }
        let genuine = from == probe.to;
        if !genuine && !v.mutant(Mutant::ReplyProvesSource) {
            out.note(|| {
                Action::Note(Note::ReplyWrongAddr {
                    from,
                    probed: probe.to,
                })
            });
            return;
        }
        if genuine {
            self.life.rtt.sample(c.since(probe.at));
            // Send a keepalive over the now-verified bidirectional path after a local network change.
            if self.route.remote == Remote::Direct(from) && self.discovery.moved && probe.after_move
            {
                self.discovery.moved = false;
                out.push(Action::Keepalive);
            }
        }
        let was_failing = self.discovery.paths.failing(from);
        let at = c.now(Timer::Proof(from));
        self.discovery.paths.prove(from, at);
        self.discovery.paths.clear_failures(Some(from));
        self.discovery.probes.drop(from);
        // A previously failing path succeeding signals an unobserved network
        // change; clear all backoffs and trigger a fresh round now rather than
        // climbing gradually as individual backoffs expire.
        if was_failing {
            self.discovery.paths.clear_failures(None);
            self.discovery.want_round = true;
            out.note(|| Action::Wake);
        }
        self.climb(c, v, out);
    }

    pub(super) fn on_network_change(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        // Previous proofs were measured from our old network location.
        self.discovery.paths.forget_proofs(None);
        self.discovery.paths.clear_failures(None);
        // Idle tunnels stay silent, but defer the change until next traffic so
        // resumed traffic does not stall waiting for suspicion timeout.
        if !Self::in_use(c, v) {
            if self.discovery.change == Change::No {
                self.discovery.change = Change::Kept;
            }
            return;
        }
        self.network_changed(c, false, v, rng, out);
    }

    /// Marks a deferred network change as due on tunnel traffic (`TrafficCheck`
    /// or `IdleResume`) and schedules a tick to apply it (the data path does
    /// not transmit path-machine probes directly).
    pub(super) fn used(&mut self, out: &mut impl Out<Action<T>>) {
        if self.discovery.change == Change::Kept {
            self.discovery.change = Change::Due;
            out.push(Action::Wake);
        }
    }

    /// Returns whether a tick should apply a deferred network change (either
    /// triggered by traffic or because the tunnel is currently in use).
    pub(super) fn change_due(&self, c: &impl Time<T>, v: &impl View<T>) -> bool {
        match self.discovery.change {
            Change::No => false,
            Change::Kept => Self::in_use(c, v),
            Change::Due => true,
        }
    }

    /// Applies a local network change to an active tunnel.
    /// When `challenged` is true, a remote challenge immediately follows and
    /// handles probing the current direct remote itself.
    pub(super) fn network_changed(
        &mut self,
        c: &mut impl Time<T>,
        challenged: bool,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        self.discovery.change = Change::No;
        // An on-link remote whose local subnet disappeared is immediately dead.
        if let Remote::Direct(r) = self.route.remote
            && self.route.class == Some(Class::OnLink)
            && v.class(r) != Class::OnLink
        {
            self.death(c, v, out);
        }
        // Only our source address changed, not our remote; keep `moved` set so
        // a keepalive updates the peer once NAT opens. Hubs skip this because
        // interface events rarely change their public address and peers follow
        // normal traffic.
        if !v.hub() {
            self.discovery.moved = true;
            self.discovery.probes.clear_after_move();
            if let Some(ch) = &mut self.life.challenge {
                ch.after_move = false;
            }
            let targets = self.capped(self.reachable(v), v);
            targets.for_each(|a| {
                if !challenged || self.route.remote != Remote::Direct(a) {
                    self.probe(c, a, v, rng, out);
                }
            });
        }
        self.punch(PunchReason::NetworkChange, v, out);
        self.discovery.round_at = Some(c.now(Timer::Round));
        out.note(|| Action::Wake);
    }

    /// Notifies the peer when local candidates change on an active non-hub tunnel.
    pub(super) fn on_own_candidates(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if !v.hub() && Self::in_use(c, v) {
            self.punch(PunchReason::NetworkChange, v, out);
        }
    }

    /// Returns the candidates a promotion round will probe, in address order.
    pub fn round_targets(&self, c: &impl Time<T>, v: &impl View<T>) -> T::Set {
        let current = self.key(v);
        let mut out = T::Set::default();
        let reachable = self.reachable(v);
        reachable.for_each(|a| {
            let allowed = v.allowed(a) || v.mutant(Mutant::ProbeDenied);
            if !allowed || !v.usable(a) || self.probing(a) {
                return;
            }
            // Bypass backoff when we have no path at all.
            if self.route.remote != Remote::None && self.backed_off(c, a) {
                return;
            }
            if !self.proven(c, a) && self.key_of(Remote::Direct(a), v) > current {
                out.insert(a);
            }
        });
        self.capped(out, v)
    }

    /// Caps `addrs` to at most [`MAX_CANDIDATES`] highest-ranked entries.
    pub(super) fn capped(&self, addrs: T::Set, v: &impl View<T>) -> T::Set {
        addrs.best(MAX_CANDIDATES, |a| self.key_of(Remote::Direct(a), v))
    }

    pub(super) fn round(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let cands = self.candidates(v);
        if cands != self.discovery.seen {
            self.discovery.seen = cands;
            if !v.hub() {
                self.discovery.want_round = true;
            }
        }
        // Hubs only run rounds explicitly scheduled by network change or death.
        if self.discovery.want_round && self.discovery.round_at.is_none() && !v.hub() {
            self.discovery.round_at = Some(c.now(Timer::Round));
        }
        self.discovery.want_round = false;
        if self.round_due(c) {
            self.discovery.round_at = None;
            // Re-check climb in case an already-proven path outranks a recent downgrade.
            self.climb(c, v, out);
            self.probe_round(c, v, rng, out);
        }
    }

    pub(super) fn probe_round(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let targets = self.round_targets(c, v);
        if !targets.is_empty() {
            out.note(|| {
                Action::Note(Note::Probing {
                    candidates: targets.clone(),
                })
            });
        }
        // Public candidates may sit behind the peer's NAT and need a punch to open.
        let mut public = false;
        targets.for_each(|a| {
            if v.class(a) == Class::Public && self.route.remote != Remote::Direct(a) {
                public = true;
            }
            self.probe(c, a, v, rng, out);
        });
        if public {
            self.punch(PunchReason::Promotion, v, out);
        }
    }

    pub(super) fn probe_timers(
        &mut self,
        c: &mut impl Time<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let spacing = self.spacing();
        let moved = self.discovery.moved;
        let probing = self.discovery.probes.out();
        probing.for_each(|a| {
            if !self.probe_due(c, a) {
                return;
            }
            if self.discovery.probes.tries(a) >= PROBE_TRIES {
                // Drop reflexive status on failure so spoofed source probes do
                // not keep an arbitrary victim address in future rounds.
                let paths = &mut self.discovery.paths;
                paths.unreflect(a);
                let f = paths.fail(a);
                let at = c.after(Timer::Retry(a), backoff(f, rng));
                paths.back_off(a, at);
                self.discovery.probes.drop(a);
                return;
            }
            let (tag, token) = rng.token(a, false);
            let sent = c.now(Timer::Sent(a));
            let next = c.after(Timer::Probe(a), spacing);
            self.discovery.probes.again(a, tag, sent, next, moved);
            out.push(Action::Probe { to: a, token });
        });
    }

    pub(super) fn on_traffic_check(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if !self.check_due(c) {
            return;
        }
        self.discovery.next_check = c.after(Timer::Check, rng.jitter(CHECK_INTERVAL, 0.5));
        if !v.hub() {
            self.discovery.want_round = true;
            out.note(|| Action::Wake);
        }
    }

    /// Handles an incoming punch request by probing each allowed candidate
    /// (even if already proven, to open our NAT). Rate-limited to
    /// [`MAX_PUNCHES`] per [`PUNCH_WINDOW`].
    pub(super) fn on_punch_request(
        &mut self,
        c: &mut impl Time<T>,
        cands: T::Cands,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if !c.room(Limit::Punches, &mut self.limits) {
            out.note(|| Action::Note(Note::Ignored));
            return;
        }
        c.take(Limit::Punches, &mut self.limits);
        self.discovery.peer = cands;
        let named = cands.set();
        named.for_each(|a| {
            if v.allowed(a) && !self.probing(a) {
                self.probe(c, a, v, rng, out);
            }
        });
    }

    /// Retains at most `max` most-recent reflexive entries.
    pub(super) fn trim_reflexives(&mut self, max: usize) {
        let paths = &self.discovery.paths;
        let mut probed_us: List<(T::Stamp, T::Addr), 2> = List::new();
        for a in paths.reflexives().iter() {
            if let Some(t) = paths.reflexive(a) {
                probed_us.push((t, a));
            }
        }
        if probed_us.len() > max {
            probed_us.sort_unstable_by(|x, y| y.cmp(x));
            for (i, (_, a)) in probed_us.items().enumerate() {
                if i >= max {
                    self.discovery.paths.unreflect(a);
                }
            }
        }
    }

    /// Bounds the path table against spoofed probes and rotating candidates.
    /// Retains the active remote, fresh proofs, in-flight probes, current
    /// candidates, and the [`MAX_CANDIDATES`] most recent reflexive sources;
    /// evicts stale backoff entries for addresses no longer in those sets.
    pub(super) fn prune(&mut self, c: &impl Time<T>, v: &impl View<T>) {
        self.trim_reflexives(MAX_CANDIDATES);
        let mut keep = self.candidates(v);
        if let Some(r) = self.route.remote.addr() {
            keep.insert(r);
        }
        keep.union(&self.discovery.probes.out());
        for a in self.discovery.paths.addrs().iter() {
            let kept = keep.contains(a)
                || self.discovery.paths.reflexive(a).is_some()
                || self.proven(c, a);
            if !kept {
                self.discovery.paths.remove(a);
            }
        }
    }
}
