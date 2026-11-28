//! Kani proofs for the machine-level halves of the no-permanent-outage lemmas
//! (`crate::outage`). Each harness checks one session or path machine event
//! from any state satisfying its structural invariants; the surrounding
//! `Member` glue is checked by `check::outage::lemma_search`.
//!
//! Harnesses record actions in lightweight flag/bitset structs (`Did`, `Asked`)
//! rather than fixed-capacity action lists so no actions are dropped and solver
//! cost stays low.

use clawbula_machines::path::{self as pcode, Change};
use clawbula_machines::types::Out;

use super::{any_tunnel, timely, tunnel_event};
use crate::model::Model;
use crate::net::Addr;
use crate::path::{Kept, Now, Part, Path, Remote, Tokens, View as PathView};
use crate::tunnel::{
    Action, Answer, Built, Clock, End, Event, Facts, Fixed, Held, Id, Tunnel, View,
};
use crate::{Set, bit};

// ---- the session machine ------------------------------------------------

/// Compact action recorder for session machine outage lemmas.
#[derive(Default)]
struct Did {
    builds: u8,
    build: u8,
    dead: bool,
    dead_kept: bool,
    rekeying: bool,
    gave_up: bool,
    completed: bool,
    down: bool,
    shut: Set,
    opened: Set,
    sent: Set,
    test: Set,
    keepalive: Set,
}

impl Out<Action> for Did {
    fn push(&mut self, a: Action) {
        match a {
            Action::Build { tries } => {
                self.builds += 1;
                self.build = tries;
            }
            Action::Dead { disarm: true } => self.dead = true,
            Action::Dead { disarm: false } => self.dead_kept = true,
            Action::Rekeying { .. } => self.rekeying = true,
            Action::Done { end, .. } => match end {
                End::GaveUp { .. } => self.gave_up = true,
                End::Completed => self.completed = true,
                _ => {}
            },
            Action::Down { .. } => self.down = true,
            Action::Shut(i) => self.shut |= bit(i),
            Action::Opened(i) => self.opened |= bit(i),
            Action::Send { round, .. } => self.sent |= bit(round),
            Action::Test(s) => self.test |= bit(s),
            Action::Keepalive(s) => self.keepalive |= bit(s),
            _ => {}
        }
    }
}

fn run(t: &mut Tunnel, ev: Event, f: &Facts, c: &mut Clock) -> Did {
    let v = View::new(f, c);
    let mut d = Did::default();
    t.handle(c, ev, &v, &mut Fixed, &mut d);
    d
}

fn id() -> Id {
    let i: Id = kani::any();
    kani::assume(i < 32);
    i
}

/// Checks that no active attempt would be superseded by a proven primary
/// session (`Tunnel::supersede_attempt`, proved invariant by `tunnel_any_*`).
fn settled(t: &Tunnel, f: &Facts, c: &Clock) -> bool {
    t.attempt().is_none_or(|a| {
        t.primary_at(c)
            .is_none_or(|p| f.proven & bit(p) == 0 || a.from == Some(p))
    })
}

/// Checks whether the next attempt round must wait for a young unproven session.
fn waits(t: &Tunnel, f: &Facts, c: &Clock) -> bool {
    t.any_held(|s| f.proven & bit(s) == 0 && c.young & bit(s) != 0)
}

/// World clock assumption: no session certificate becomes invalid or exhausts
/// its message counter during a run (`State::clock`).
fn lasting(c: &Clock) -> bool {
    c.invalid == 0 && c.spent == 0
}

fn tries(t: &Tunnel) -> Option<u8> {
    t.attempt().map(|a| a.tries)
}

/// Invariants preserved by every session event (`stays_armed`,
/// `cleared_by_answer`, `epoch_kept`): `Dead { disarm: true }` fires only on a
/// due dead-peer check, `Dead { disarm: false }` only on `NoPath`, `Down` only
/// when all previously held sessions are gone, and `settled` holds afterwards.
fn tunnel_any(k: u8) {
    let (mut t, f, mut c) = any_tunnel();
    let before = t;
    let c0 = c;
    let ev = tunnel_event(k, &before);
    let d = run(&mut t, ev, &f, &mut c);
    assert!(
        !d.dead || (c0.check_due && c0.dead_due),
        "dead only at its timer"
    );
    assert!(
        !d.dead_kept || matches!(ev, Event::NoPath),
        "dead, kept, only for no path"
    );
    assert!(
        !d.down || before.held() & t.held() == 0,
        "down with a session left"
    );
    assert!(settled(&t, &f, &c0), "an attempt left to supersede");
    kani::cover!(true, "an event");
}

macro_rules! tunnel_any {
    ($($k:literal => $name:ident;)*) => {$(
        #[kani::proof]
        #[kani::unwind(9)]
        fn $name() {
            tunnel_any($k);
        }
    )*};
}

tunnel_any! {
    0 => tunnel_any_want;
    1 => tunnel_any_answered;
    2 => tunnel_any_install;
    3 => tunnel_any_completed;
    4 => tunnel_any_first_rx;
    5 => tunnel_any_rekey;
    6 => tunnel_any_no_path;
    7 => tunnel_any_retry;
    8 => tunnel_any_built;
    9 => tunnel_any_close;
    10 => tunnel_any_tick;
}

/// Machine half of `fires_dead`: with a primary session, a due dead-peer check
/// declares the peer dead and leaves an active attempt (unless the session was
/// dropped as an orphan). Assumes `settled`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_fires_dead() {
    let (mut t, f, mut c) = any_tunnel();
    kani::assume(t.primary_at(&c).is_some() && c.check_due && c.dead_due);
    kani::assume(settled(&t, &f, &c));
    let d = run(&mut t, Event::Tick, &f, &mut c);
    assert!(
        t.current().is_none() || (d.dead && t.attempt().is_some()),
        "fires into an attempt"
    );
    kani::cover!(t.current().is_some(), "the session kept");
}

/// Machine half of `r6_keepalive`: with a primary session, a due keepalive
/// check emits `Action::Keepalive` on that session (unless `current` was
/// removed as an orphan, spent, or invalid with `remove_all`, which
/// `lemma_search` rules out). Assumes `settled`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_keepalive() {
    let (mut t, f, mut c) = any_tunnel();
    let p = id();
    kani::assume(t.primary_at(&c) == Some(p) && c.check_due && c.keepalive_due);
    kani::assume(settled(&t, &f, &c));
    let d = run(&mut t, Event::Tick, &f, &mut c);
    assert!(
        t.current().is_none() || d.keepalive & bit(p) != 0,
        "emits keepalive on primary"
    );
    kani::cover!(t.current().is_some(), "the session kept");
}

/// Machine half of `fires_send` and `after_giving_up`: `Want` with no primary
/// session and no active attempt starts an attempt (assuming retry cap >= 1).
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_starts() {
    let (mut t, f, mut c) = any_tunnel();
    kani::assume(t.attempt().is_none() && t.primary_at(&c).is_none());
    kani::assume(t.timing().0 >= 1);
    run(&mut t, Event::Want, &f, &mut c);
    assert!(t.attempt().is_some(), "no attempt");
    kani::cover!(true, "a want");
}

/// Machine half of `try_progress`, `r1_builds`, and `r1c_request`: on a due
/// attempt tick, waits if an unproven session is young, gives up if tries are
/// spent, or requests and sends a fresh round on the next try. Assumes `settled`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_try() {
    let (mut t, f, mut c) = any_tunnel();
    kani::assume(t.attempt().is_some() && c.attempt_due && settled(&t, &f, &c));
    let n = tries(&t).unwrap_or(0);
    let wait = waits(&t, &f, &c);
    let spent = n >= t.timing().0;
    let d = run(&mut t, Event::Tick, &f, &mut c);
    if wait {
        assert!(d.builds == 0 && tries(&t) == Some(n), "did not wait");
    } else if spent {
        assert!(
            d.gave_up && (t.attempt().is_none() || d.rekeying),
            "did not give up"
        );
    } else {
        assert!(d.builds == 1 && d.build == n + 1, "no round asked for");
        assert!(tries(&t) == Some(n + 1), "the try not counted");
        let i = id();
        kani::assume(!t.has(i) && t.open_round() != Some(i));
        let round = Some(Built {
            index: i,
            order: kani::any(),
            payload: (),
        });
        let d = run(
            &mut t,
            Event::Built {
                tries: n + 1,
                round,
            },
            &f,
            &mut c,
        );
        assert!(t.open_round() == Some(i), "its round not open");
        assert!(d.opened & d.sent & bit(i) != 0, "its round not sent");
    }
    kani::cover!(!wait && !spent, "a round");
}

/// Machine half of `r1c_reply`: `Event::Retry` reclaims one try if at the cap
/// and triggers the next round immediately (unless waiting on a young unproven
/// session). Assumes retry cap >= 1 and `settled`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_retry() {
    let (mut t, f, mut c) = any_tunnel();
    kani::assume(t.attempt().is_some() && t.timing().0 >= 1 && settled(&t, &f, &c));
    let n = tries(&t).unwrap_or(0).min(t.timing().0 - 1);
    let wait = waits(&t, &f, &c);
    let d = run(&mut t, Event::Retry, &f, &mut c);
    if wait {
        assert!(d.builds == 0 && tries(&t) == Some(n), "did not wait");
    } else {
        assert!(d.builds == 1 && d.build == n + 1, "no round asked for");
        assert!(tries(&t) == Some(n + 1), "the try not counted");
    }
    kani::cover!(!wait, "a round");
}

/// Machine half of `r2_answers`: answering a peer's message 1 installs the
/// fresh session in `next` and shuts any previously open round. Assumes the new
/// session is young, unexpired, and `lasting`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_answers() {
    let (mut t, f, mut c) = any_tunnel();
    let s = id();
    kani::assume(!t.has(s) && t.open_round() != Some(s));
    kani::assume(c.young & bit(s) != 0 && c.expired & bit(s) == 0 && lasting(&c));
    let open = t.open_round();
    let d = run(&mut t, Event::Answered(s), &f, &mut c);
    assert!(t.next() == Some(s), "not pending");
    assert!(t.open_round().is_none(), "a round open");
    assert!(
        open.is_none_or(|r| d.shut & bit(r) != 0),
        "the round not shut"
    );
    kani::cover!(open.is_some(), "a round shut");
}

/// Machine half of `r3_completes`: completing the open round promotes it to
/// primary, emits a `Test` action, and ends the attempt (unless a check rekey
/// immediately starts). Assumes initiator-owned, unproven, unexpired, `lasting`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_completes() {
    let (mut t, mut f, mut c) = any_tunnel();
    let r = id();
    kani::assume(t.open_round() == Some(r));
    f.initiator |= bit(r);
    f.proven &= !bit(r);
    kani::assume(c.expired & bit(r) == 0 && lasting(&c));
    let c0 = c;
    let ev = Event::Completed {
        round: r,
        answer: Answer::Peer(r),
    };
    let d = run(&mut t, ev, &f, &mut c);
    assert!(t.primary_at(&c0) == Some(r), "does not send on it");
    assert!(d.test & bit(r) != 0, "no test request");
    assert!(
        d.completed && (t.attempt().is_none() || d.rekeying),
        "attempt not over"
    );
    kani::cover!(true, "a completion");
}

/// Machine half of `r4_takes_up`: receiving the first packet on `next` promotes
/// it to primary. Assumes `proven` is recorded first, unexpired, and `lasting`.
#[kani::proof]
#[kani::unwind(9)]
fn tunnel_takes_up() {
    let (mut t, mut f, mut c) = any_tunnel();
    let s = id();
    kani::assume(t.next() == Some(s));
    f.proven |= bit(s);
    kani::assume(c.expired & bit(s) == 0 && lasting(&c));
    let c0 = c;
    run(&mut t, Event::FirstRx(s), &f, &mut c);
    assert!(t.primary_at(&c0) == Some(s), "does not send on it");
    kani::cover!(true, "a first packet");
}

// ---- the path machine ---------------------------------------------------

/// Compact action recorder for path machine outage lemmas.
#[derive(Default)]
struct Asked {
    challenged: Set,
    probed: Set,
}

impl Out<pcode::Action<Model>> for Asked {
    fn note(&mut self, _a: impl FnOnce() -> pcode::Action<Model>) {}

    fn push(&mut self, a: pcode::Action<Model>) {
        if let pcode::Action::Probe { to, token } = a {
            if token.challenge && token.to == to {
                self.challenged |= bit(to);
            } else {
                self.probed |= bit(to);
            }
        }
    }
}

fn any_path() -> (Path, PathView, Now) {
    let p: Path = kani::any();
    kani::assume(p.kept());
    let v: PathView = kani::any();
    kani::assume(v.mutant.is_none());
    let now: Now = kani::any();
    kani::assume(timely(&p, &now));
    (p, v, now)
}

fn direct(p: &Path) -> Addr {
    let a: Addr = kani::any();
    kani::assume(p.remote() == Remote::Direct(a));
    a
}

fn step(p: &mut Path, ev: crate::path::Event, v: &PathView, now: &mut Now) -> Asked {
    let mut out = Asked::default();
    p.handle(now, ev, v, &mut Tokens, &mut out);
    out
}

fn part(p: &mut Path, part: Part<Addr>, v: &PathView, now: &mut Now) -> Asked {
    let mut out = Asked::default();
    p.part(now, part, v, &mut Tokens, &mut out);
    out
}

/// Machine half of `suspicion`: `Part::Check` with a direct remote, unanswered
/// data, and `now.suspect` starts a challenge and sends a challenge probe.
#[kani::proof]
#[kani::unwind(33)]
fn path_suspicion() {
    let (mut p, v, mut now) = any_path();
    let r = direct(&p);
    kani::assume(p.challenge().is_none() && v.unanswered && now.suspect);
    let out = part(&mut p, Part::Check, &v, &mut now);
    assert!(p.remote() == Remote::Direct(r), "the remote changed");
    assert!(p.challenge().is_some(), "no challenge");
    assert!(out.challenged & bit(r) != 0, "no probe to the remote");
    kani::cover!(true, "a suspicion");
}

/// Machine half of `death`: `Part::ChallengeTimers` past the deadline moves off
/// the challenged direct remote to a previously proven direct path, relay, or none.
#[kani::proof]
#[kani::unwind(33)]
fn path_death() {
    let (mut p, v, mut now) = any_path();
    kani::assume(p.challenge().is_some() && now.deadline);
    // An active challenge always targets a direct remote (`Kept::kept`).
    let r = direct(&p);
    let proofs = p.paths().proofs;
    part(&mut p, Part::ChallengeTimers, &v, &mut now);
    match p.remote() {
        Remote::Direct(a) => {
            assert!(a != r, "the challenged remote stays");
            assert!(proofs & bit(a) != 0, "an unproven direct remote");
        }
        Remote::Relay | Remote::None => {}
    }
    kani::cover!(true, "a death");
}

/// Machine half of `r2_challenges` and `r3_challenges`: a handshake arriving
/// from anywhere other than the current direct remote keeps that remote and
/// ensures a challenge is running (emitting a probe if none was running).
#[kani::proof]
#[kani::unwind(33)]
fn path_handshake_challenges() {
    let (mut p, v, mut now) = any_path();
    let r = direct(&p);
    let from = if kani::any() { Some(id()) } else { None };
    kani::assume(from != Some(r));
    let cands: Set = kani::any();
    let ran = p.challenge().is_some();
    let ev = crate::path::Event::Handshake {
        from,
        message2: kani::any(),
        cands,
        dead: kani::any(),
    };
    let out = step(&mut p, ev, &v, &mut now);
    assert!(p.remote() == Remote::Direct(r), "the remote changed");
    assert!(p.challenge().is_some(), "no challenge");
    assert!(
        ran || out.challenged & bit(r) != 0,
        "no probe to the remote"
    );
    kani::cover!(!ran, "a challenge begun");
}

/// Machine half of `resume_marks`: `IdleResume` on a direct remote keeps the
/// remote and marks it resumed for the next tick.
#[kani::proof]
#[kani::unwind(33)]
fn path_resume_marks() {
    let (mut p, v, mut now) = any_path();
    let r = direct(&p);
    step(&mut p, crate::path::Event::IdleResume, &v, &mut now);
    assert!(p.remote() == Remote::Direct(r), "the remote changed");
    assert!(p.resumed(), "no challenge asked for");
    kani::cover!(true, "a resume");
}

/// Verifies `NetworkChange` on an idle tunnel defers the change without altering
/// the remote or sending probes.
#[kani::proof]
#[kani::unwind(33)]
fn path_change_held() {
    let (mut p, v, mut now) = any_path();
    kani::assume(!now.in_use);
    let remote = p.remote();
    let out = step(&mut p, crate::path::Event::NetworkChange, &v, &mut now);
    assert!(p.change() != Change::No, "not kept");
    assert!(p.remote() == remote, "the remote changed");
    assert!(out.challenged | out.probed == 0, "probed");
    kani::cover!(true, "a change held");
}

/// Verifies `TrafficCheck` or `IdleResume` promotes a deferred network change
/// to `Change::Due`.
#[kani::proof]
#[kani::unwind(5)]
fn path_change_used() {
    let (mut p, v, mut now) = any_path();
    kani::assume(p.change() != Change::No);
    if kani::any() {
        step(&mut p, crate::path::Event::TrafficCheck, &v, &mut now);
    } else {
        step(&mut p, crate::path::Event::IdleResume, &v, &mut now);
    }
    assert!(p.change() == Change::Due, "not due");
    kani::cover!(true, "a use");
}

/// Machine half of `resume_challenges` and deferred change application:
/// `Part::Use` challenges a resumed direct remote (unless an applied network
/// change already moved off it) and schedules an immediate round for any due
/// network change.
#[kani::proof]
#[kani::unwind(33)]
fn path_use_due() {
    let (mut p, v, mut now) = any_path();
    let resumed = p.resumed();
    let r = match p.remote() {
        Remote::Direct(a) => Some(a),
        _ => None,
    };
    let ran = p.challenge().is_some();
    let due = match p.change() {
        Change::No => false,
        Change::Kept => now.in_use,
        Change::Due => true,
    };
    let out = part(&mut p, Part::Use, &v, &mut now);
    if let (true, Some(r)) = (resumed, r) {
        assert!(
            p.remote() != Remote::Direct(r)
                || (p.challenge().is_some() && (ran || out.challenged & bit(r) != 0)),
            "the resumed remote not challenged"
        );
    }
    assert!(!p.resumed(), "a resume left");
    if due {
        assert!(p.change() == Change::No, "the change not applied");
        assert!(p.round_at().is_some() && now.round_due, "no round due");
    }
    kani::cover!(resumed && due, "both");
}
