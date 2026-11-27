//! Active remote selection, roaming, and path-clock synchronization.
//!
//! Every session packet carries a [`Clock`] with three fields:
//! - `moves`: the sender's 15-bit path-change counter (incremented on every
//!   non-`None` remote change, whether initiated locally or by following the
//!   peer; moving to `Remote::None` does not advance it).
//! - `follows`: whether the sender's last move was a follow of a peer move.
//! - `echo`: the `moves` value from the newest peer packet accepted.
//!
//! Because only the newest packets (by session counter) are processed, equality
//! comparisons on `Clock` suffice even across counter wraparound.
//!
//! When the newest roaming packet arrives from source `S` with clock `c` while
//! we have an active remote (if `remote == Remote::None`, any packet is
//! followed immediately):
//!
//! - If `c` equals the last accepted peer clock: ignore if from the same
//!   source; otherwise follow (the peer's source address changed, as in
//!   WireGuard).
//! - If the peer is the leader: follow unconditionally (a crossing move by the
//!   leader wins).
//! - Otherwise (we are the leader):
//!   - Ignore if `c.echo != self.clock.moves`: the packet predates our latest
//!     move and following it would oscillate between paths.
//!   - If `c.follows && self.clock.follows`: this is a reflection of our own
//!     follow behind a loose per-destination NAT (a router that maps per
//!     destination while still accepting inbound packets from any source, so
//!     each side's follow creates a new mapping). Record `(c, S)` and stay on
//!     the current remote to prevent chasing.
//!   - Otherwise: the follower made a new move after hearing ours (or followed
//!     our decision once); follow it.
//!
//! Liveness is tracked independently via packet acknowledgements
//! (`node::answers`), not via the path clock. Until the peer echoes our latest
//! move, keepalives are sent as `TestRequest` (`node::keepalive`). Local moves
//! always emit a keepalive on the new path; roaming follows emit one only when
//! outbound data is unanswered.

use core::time::Duration;

use crate::types::{Out, Types};

use super::*;

/// Path clock carried in session packet headers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Clock {
    pub moves: u16,
    pub echo: u16,
    pub follows: bool,
}

impl Clock {
    /// 15-bit mask for `moves`; the high wire bit carries `follows`.
    pub const MOVES: u16 = 0x7fff;

    /// Returns the clock advanced by one move (`follows` indicates whether the
    /// move followed a peer move rather than a local decision).
    pub fn moved(self, follows: bool) -> Clock {
        Clock {
            moves: self.moves.wrapping_add(1) & Clock::MOVES,
            follows,
            ..self
        }
    }
}

/// Maximum upward path moves by the leader per [`MOVE_WINDOW`].
/// Failover moves and roaming follows are never rate-limited.
pub const MAX_MOVES: usize = 6;

pub const MOVE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RouteState<T: Types> {
    pub(super) remote: Remote<T::Addr>,
    /// Cached [`View::leads`] from the last event.
    pub(super) leads: bool,
    /// Cached path class of `remote` (frozen while a deferred network change
    /// is pending, unless `remote` changes) to detect when an on-link remote
    /// loses its local subnet.
    pub(super) class: Option<Class>,
    /// Outgoing path clock carried in our packet headers.
    pub(super) clock: Clock,
    /// Last accepted peer clock and the source remote it arrived from.
    pub(super) followed: Option<(Clock, Remote<T::Addr>)>,
    /// Most recent direct remote per address family (`[IPv4, IPv6]`), retained
    /// as future candidates.
    pub(super) remembered: [Option<T::Addr>; 2],
}

impl<T: Types> PeerPath<T> {
    pub(super) fn set_remote(
        &mut self,
        c: &mut impl Time<T>,
        to: Remote<T::Addr>,
        why: Why,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if self.route.remote == to {
            return;
        }
        let from = self.route.remote;
        self.route.remote = to;
        self.life.suspicion_at = c.now(Timer::Look);
        // Failures recorded while we had no path do not reflect current reachability.
        if from == Remote::None {
            self.discovery.paths.clear_failures(None);
        }
        self.discovery.paths.forget_proofs(to.addr());
        self.life.challenge = None;
        self.life.answered = None;
        self.discovery.punched = false;
        if why == Why::Up {
            c.take(Limit::Moves, &mut self.limits);
        }
        out.note(|| Action::Note(Note::Moved { from, to, why }));
        if let Remote::Direct(r) = to {
            self.route.remembered[usize::from(v.v6(r))] = Some(r);
        }
        out.note(|| Action::Wake);
    }

    /// Switches to `to` on a local decision, advances the path clock, and
    /// sends a keepalive on the new path so the peer follows and echoes.
    pub(super) fn move_to(
        &mut self,
        c: &mut impl Time<T>,
        to: Remote<T::Addr>,
        why: Why,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if to == self.route.remote {
            return;
        }
        if to == Remote::None {
            self.set_remote(c, Remote::None, why, v, out);
            out.push(Action::Rehandshake);
            return;
        }
        self.set_remote(c, to, why, v, out);
        self.route.clock = self.route.clock.moved(false);
        self.route.followed = None;
        out.push(Action::Keepalive);
    }

    pub(super) fn may_move(&mut self, c: &mut impl Time<T>) -> bool {
        c.room(Limit::Moves, &mut self.limits)
    }

    /// Promotes to the best freshly proven path if it strictly outranks the
    /// current remote. Only the leader climbs from an existing path; a
    /// follower also promotes out of `Remote::None` because any path beats none.
    pub(super) fn climb(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if !v.leads() && self.route.remote != Remote::None {
            return;
        }
        let best = self.best(c, v, |_| true);
        let current = self.key(v);
        if let Some((k, a)) = best
            && Some(k) > current
            && self.route.remote != Remote::Direct(a)
            && (self.route.remote == Remote::None || self.may_move(c))
        {
            let why = if self.route.remote == Remote::None {
                Why::Death
            } else {
                Why::Up
            };
            self.move_to(c, Remote::Direct(a), why, v, out);
        }
    }

    /// Processes the newest roaming packet on the top session (see module docs).
    pub(super) fn roam(
        &mut self,
        c: &mut impl Time<T>,
        from: Option<T::Addr>,
        peer: Clock,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let to = from.map_or(Remote::Relay, Remote::Direct);
        self.route.clock.echo = peer.moves;
        let taken = self.route.followed.map(|(c, _)| c);
        if self.route.remote != Remote::None {
            if taken == Some(peer) {
                if self.route.followed == Some((peer, to)) {
                    return;
                }
            } else if v.leads() {
                let heard = peer.echo == self.route.clock.moves || v.mutant(Mutant::NoEcho);
                if !heard {
                    return;
                }
                let reflection = peer.follows && self.route.clock.follows;
                if reflection && !v.mutant(Mutant::FollowReflection) {
                    self.route.followed = Some((peer, to));
                    return;
                }
            }
        }
        if v.mutant(Mutant::RoamWaits)
            && v.leads()
            && self.route.remote != Remote::None
            && !self.may_move(c)
        {
            return;
        }
        // Distinguish following a peer path move from a pure source-address change.
        let new_moves = taken.map(|c| c.moves) != Some(peer.moves);
        self.route.followed = Some((peer, to));
        if to == self.route.remote || !Self::followable(to, v) {
            return;
        }
        let before = self.key(v);
        self.set_remote(c, to, Why::Roam, v, out);
        self.route.clock = self.route.clock.moved(new_moves);
        // Send a keepalive on the new path if data is unanswered so the peer's
        // reply clears dead-peer detection.
        if v.dead_since().is_some() {
            out.push(Action::Keepalive);
        }
        // When pulled down to a lower-ranked path, re-probe candidates (old
        // proofs were cleared) and send our addresses in case ours changed.
        if self.key_of(to, v) < before {
            if !v.hub() {
                self.discovery.want_round = true;
                out.note(|| Action::Wake);
            }
            self.punch(PunchReason::Recovery, v, out);
        }
    }

    fn followable(to: Remote<T::Addr>, v: &impl View<T>) -> bool {
        match to {
            Remote::Direct(a) => v.allowed(a) && v.usable(a),
            Remote::Relay => true,
            Remote::None => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_handshake(
        &mut self,
        c: &mut impl Time<T>,
        from: Option<T::Addr>,
        message2: bool,
        dead: bool,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        // When a dead peer returns, reset candidate backoffs so direct paths
        // are retried immediately. Normal rekeys keep backoffs so relay-only
        // tunnels stay quiet.
        if dead && self.discovery.paths.any_failing() {
            self.discovery.paths.clear_failures(None);
            self.discovery.want_round = true;
        }
        match from {
            // Only adopt the handshake source directly when we have no path;
            // otherwise wait for roaming packets on the new top session.
            Some(a) if self.route.remote == Remote::None => {
                self.set_remote(c, Remote::Direct(a), Why::Handshake, v, out);
                self.discovery.want_round = true;
            }
            None if self.route.remote == Remote::None && v.relay() => {
                self.set_remote(c, Remote::Relay, Why::Handshake, v, out);
                self.discovery.want_round = true;
            }
            // A message 2 from a higher-ranked address hints that it may work;
            // probe it without immediately moving.
            Some(a)
                if message2
                    && self.route.remote != Remote::Direct(a)
                    && v.allowed(a)
                    && !self.proven(c, a)
                    && !self.probing(a)
                    && self.key_of(Remote::Direct(a), v) > self.key(v) =>
            {
                self.probe(c, a, v, rng, out);
            }
            _ => {}
        }
        // A handshake arriving from elsewhere than our direct remote suggests
        // the peer may no longer receive packets there; challenge immediately
        // instead of waiting for outbound data to time out.
        if let Remote::Direct(r) = self.route.remote
            && from != Some(r)
        {
            self.challenge_remote(c, v, rng, out);
        }
        out.note(|| Action::Wake);
    }

    pub(super) fn on_relay_down(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        if self.route.remote == Remote::Relay && !v.relay() {
            self.set_remote(c, Remote::None, Why::Death, v, out);
            out.push(Action::Rehandshake);
            self.discovery.want_round = true;
            self.discovery.round_at = Some(c.after(Timer::Round, CLIMB_BACK));
        }
    }
}
