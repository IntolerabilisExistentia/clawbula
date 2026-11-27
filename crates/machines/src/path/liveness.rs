//! Direct remote liveness detection and failover.
//!
//! Unanswered outbound data (`node::answers`) makes the direct remote suspect.
//! A challenge probes the remote; if it goes unanswered past its deadline, the
//! remote is declared dead and the tunnel fails over to the best path proven
//! during the challenge, a relay, or `Remote::None` (triggering a rehandshake).

use core::time::Duration;

use crate::types::{Out, Types};

use super::*;
use crate::tunnel::{DEAD_PEER_TIMEOUT, KEEPALIVE_EARLIEST, KEEPALIVE_JITTER, KEEPALIVE_TIMEOUT};

/// Extra suspicion grace for a quiet peer (one that answered a challenge but
/// sent no application data since, so it only replies via passive keepalive).
/// Sized to the maximum jittered keepalive delay.
pub const QUIET: Duration =
    Duration::from_millis((KEEPALIVE_TIMEOUT.as_millis() as f64 * (1.0 + KEEPALIVE_JITTER)) as u64);

/// Clamp range for the 3-RTT unanswered-data suspicion threshold.
pub const SUSPECT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(3));

/// Clamp range for the 10-RTT challenge death deadline.
pub const DEATH: (Duration, Duration) = (Duration::from_secs(3), Duration::from_secs(8));

// Timer ordering invariant: suspicion and candidate probe retries complete
// before the earliest passive keepalive, and suspicion + death complete before
// the dead-peer timeout.
const _: () = assert!(SUSPECT.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(PROBE_TRIES as u128 * SPACING.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(SUSPECT.1.as_millis() + DEATH.1.as_millis() < DEAD_PEER_TIMEOUT.as_millis());
const _: () = assert!(DEATH.1.as_millis() < QUIET.as_millis());

/// Active liveness challenge for the current direct remote.
/// Only the latest attempt's token is retained.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Challenge<T: Types> {
    pub started: T::Stamp,
    pub deadline: T::Stamp,
    /// Token matcher for the most recent challenge probe attempt.
    pub tag: T::Tag,
    pub tries: u8,
    pub sent_at: T::Stamp,
    /// Next retry time, or `deadline` after the final attempt.
    pub next_at: T::Stamp,
    /// True if the most recent attempt was sent after a local network change.
    pub after_move: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Liveness<T: Types> {
    /// Active challenge (present only when `route.remote` is `Remote::Direct`).
    pub(super) challenge: Option<Challenge<T>>,
    /// Start time of the last answered challenge; enables [`QUIET`] grace until
    /// peer data arrives after this timestamp.
    pub(super) answered: Option<T::Stamp>,
    /// Most recent RTT sample from a genuine probe reply; sets probe spacing
    /// and challenge deadlines.
    pub(super) rtt: T::Rtt,
    /// Deferred remote challenge requested by [`PeerPath::on_idle_resume`].
    pub(super) resumed: bool,
    /// Next time to poll `dead_since`: the exact suspicion deadline when armed,
    /// otherwise within [`CHECK_INTERVAL`].
    pub(super) suspicion_at: T::Stamp,
}

impl<T: Types> PeerPath<T> {
    pub fn rtt(&self) -> Duration {
        self.life.rtt.get()
    }

    pub(super) fn check(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        // Outbound sends bypass the path machine, so poll `dead_since` on the
        // regular check cadence instead of maintaining a separate timer.
        self.life.suspicion_at = c.after(Timer::Look, rng.jitter(CHECK_INTERVAL, 0.2));
        let Remote::Direct(_) = self.route.remote else {
            return;
        };
        let quiet = if self.quiet(c, v) {
            QUIET
        } else {
            Duration::ZERO
        };
        let window = clamp(self.rtt() * 3, SUSPECT) + quiet;
        let Some(since) = v.dead_since() else {
            return;
        };
        if self.life.challenge.is_some() {
            return;
        }
        if Self::suspected(c, window, since) {
            self.challenge_remote(c, v, rng, out);
        } else {
            self.life.suspicion_at = c.until(Timer::Look, c.add(since, window));
        }
    }

    /// Handles the first outbound packet after [`IDLE_PUNCH_AFTER`] of silence.
    ///
    /// NAT mappings have likely expired, so we request a punch (unless a
    /// deferred network change will send its own) and schedule a direct remote
    /// challenge on the next tick (the data path cannot send probes directly).
    /// Challenging immediately avoids waiting for `SUSPECT + QUIET + DEATH`.
    pub(super) fn on_idle_resume(&mut self, v: &impl View<T>, out: &mut impl Out<Action<T>>) {
        if self.discovery.change == Change::No {
            self.punch(PunchReason::IdleResume, v, out);
        }
        self.used(out);
        if matches!(self.route.remote, Remote::Direct(_)) {
            self.life.resumed = true;
            out.push(Action::Wake);
        }
    }

    pub(super) fn challenge_remote(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Remote::Direct(r) = self.route.remote else {
            return;
        };
        if self.life.challenge.is_some() {
            return;
        }
        let d = clamp(self.rtt() * 10, DEATH);
        let (tag, token) = rng.token(r, true);
        self.life.challenge = Some(Challenge {
            started: c.now(Timer::Started),
            deadline: c.after(Timer::Deadline, d),
            tag,
            tries: 1,
            sent_at: c.now(Timer::Tried),
            next_at: c.after(Timer::Challenge, d / 3),
            after_move: self.discovery.moved,
        });
        out.note(|| Action::Note(Note::Challenging { remote: r }));
        if !v.hub() {
            out.push(Action::WantRelay);
        }
        // Failover on death must only use paths proven after the challenge started.
        self.discovery.paths.forget_proofs(None);
        self.discovery.probes.drop(r);
        out.push(Action::Probe { to: r, token });
        out.note(|| Action::Wake);
    }

    pub(super) fn challenge_answered(&mut self) {
        if let Some(c) = self.life.challenge.take() {
            self.life.answered = Some(c.started);
        }
    }

    /// Declares the current remote dead (unanswered challenge or lost on-link
    /// network) and fails over to the best freshly proven path, else relay,
    /// else `Remote::None` (with a rehandshake).
    pub(super) fn death(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let current = self.route.remote;
        let best = self.best(c, v, |a| Remote::Direct(a) != current);
        // Clear prior backoffs because an unobserved network change may have
        // made previously failed candidates reachable; mark only the dead
        // remote as failed so its recovery later triggers a fresh round.
        self.discovery.paths.clear_failures(None);
        if let Remote::Direct(r) = current {
            self.discovery.paths.fail_once(r);
        }
        let to = match best {
            Some((_, a)) => Remote::Direct(a),
            None if v.relay() => Remote::Relay,
            None => Remote::None,
        };
        if to == Remote::None {
            self.set_remote(c, to, Why::Death, v, out);
            out.push(Action::Rehandshake);
        } else {
            self.move_to(c, to, Why::Death, v, out);
        }
        self.discovery.want_round = true;
        self.discovery.round_at = Some(c.after(Timer::Round, CLIMB_BACK));
    }

    pub(super) fn challenge_timers(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let Some(ch) = self.life.challenge.clone() else {
            return;
        };
        if Self::deadline(&ch, c) {
            self.death(c, v, out);
            return;
        }
        let Remote::Direct(r) = self.route.remote else {
            return;
        };
        if !Self::try_due(&ch, c) {
            return;
        }
        // Start probing alternative candidates once the first challenge attempt goes unanswered.
        let first = ch.tries == 1;
        // Clamp to `DEATH.0` so `d / 3` is always positive even under abstract clocks.
        let d = c.span(ch.started, ch.deadline).max(DEATH.0);
        let tries = ch.tries + 1;
        let (tag, token) = rng.token(r, true);
        let sent_at = c.now(Timer::Tried);
        let next_at = if tries >= PROBE_TRIES {
            c.until(Timer::Challenge, ch.deadline)
        } else {
            c.after(Timer::Challenge, d / 3)
        };
        self.life.challenge = Some(Challenge {
            tag,
            tries,
            sent_at,
            next_at,
            after_move: self.discovery.moved,
            ..ch
        });
        out.push(Action::Probe { to: r, token });
        if first {
            self.recover(c, v, rng, out);
        }
    }

    /// Probes all reachable candidates regardless of rank and requests a punch.
    pub(super) fn recover(
        &mut self,
        c: &mut impl Time<T>,
        v: &impl View<T>,
        rng: &mut impl Random<T>,
        out: &mut impl Out<Action<T>>,
    ) {
        let targets = self.capped(self.reachable(v), v);
        targets.for_each(|a| {
            if self.route.remote != Remote::Direct(a) && !self.probing(a) {
                self.probe(c, a, v, rng, out);
            }
        });
        self.punch(PunchReason::Recovery, v, out);
    }
}
