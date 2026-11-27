//! Kani proofs of calmness: with no packets from the peer and no new
//! application data, a member sends only finitely many packets. A
//! lexicographically ordered budget never increases on calm inputs, and every
//! send strictly decreases it.
//!
//! Path machine budget (`path_budget`):
//! - remaining moves (non-remote proofs count 2, direct remote counts 1, since
//!   only replies add proofs and moving discards others),
//! - remaining challenge tries (full budget + 1 while a direct remote is
//!   unchallenged),
//! - pending rounds (wanted round, scheduled round, unseen candidates),
//! - remaining probe tries.
//!
//! Session machine budget (`tunnel_budget`):
//! - remaining confirmation test requests,
//! - queued application payload waiting on the attempt,
//! - remaining handshake attempt tries.
//! Every tick send spends from this budget except sends funded by member flags:
//! owed keepalives and dead-peer declarations (whose rekey may raise tries).
//!
//! Combined member budget (`member_budget`):
//! `(path_budget, owed_keepalive, confirm_left, waiting_payload, unanswered, tries_left)`.
//! Calm inputs are timers (`Timer::Path`, `Timer::Session`, `Input::Age`):
//! - `Timer::Path`: tick parts (`calm_path_*`) spend `path_budget`, the most
//!   significant component, and no path action raises it (`calm_path_actions`;
//!   `NoPath` only affects lower-ranked components).
//! - `Timer::Session`: tick (`calm_tunnel_tick`) and actions
//!   (`calm_tunnel_actions`) never raise anything above `unanswered`. Each send
//!   strictly drops `owed_keepalive`, `confirm_left`/`waiting_payload`,
//!   `tries_left`, or disarms `unanswered` on death. Nested `Built` events
//!   raise nothing (`calm_tunnel_built`).
//! - `Input::Age`: runs neither machine and sends nothing.
//!
//! Because every calm send strictly lowers the bounded budget and no calm step
//! raises it, a member sends finitely many packets without peer input.

use crate::member::{Clock, Ctx, Machine, Member};
use crate::net::Addr;
use crate::path::{Action, Kept, Part, Path, Remote, View};
use crate::proofs::{small, timely};
use crate::tunnel::Held;
use crate::{Outbox, Set, Via};
use clawbula_machines::path::PROBE_TRIES;

/// Path machine budget, most significant component first.
pub(crate) fn path_budget(p: &Path, v: &View) -> (u32, u32, u32, u32) {
    let count = |s: Set| s.count_ones();
    let proofs = p.paths().proofs;
    let (direct, rest) = match p.remote() {
        Remote::Direct(a) => (1, proofs & !crate::bit(a)),
        _ => (0, proofs),
    };
    let moves = 2 * count(rest) + direct;
    let all = u32::from(PROBE_TRIES) + 1;
    let challenge = match (direct, p.challenge()) {
        (0, _) => 0,
        (_, None) => all,
        (_, Some(c)) => all - u32::from(c.tries),
    };
    let rounds = u32::from(p.want_round())
        + u32::from(p.round_at().is_some())
        + u32::from(p.candidates(v) != p.seen());
    let q = p.probes();
    let probing = q.probing;
    let probes = u32::from(PROBE_TRIES) * count(probing)
        - count(q.second & probing)
        - count(q.third & probing);
    (moves, challenge, rounds, probes)
}

/// Verifies that a single path tick part never increases `path_budget` and
/// strictly decreases it whenever it emits a non-`WantRelay` action.
fn path_calm(part: Part<Addr>) {
    let mut p: Path = kani::any();
    kani::assume(p.small());
    let v: View = kani::any();
    let sets = [v.onlink, v.private, v.v6, v.allowed, v.usable, v.known];
    kani::assume(sets.iter().all(|&s| small(s)) && v.mutant.is_none());
    let mut now: crate::path::Now = kani::any();
    kani::assume(timely(&p, &now));
    let before = path_budget(&p, &v);
    let mut out = crate::path::Actions::default();
    crate::path::part(&mut p, part, &v, &mut now, &mut out);
    let after = path_budget(&p, &v);
    let asks = out.any(|a| !matches!(a, Action::WantRelay));
    assert!(after <= before, "no budget gained");
    assert!(!asks || after < before, "every ask spends");
    kani::cover!(true, "a part");
}

macro_rules! path_calm {
    ($($name:ident => $part:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(17)]
        fn $name() {
            path_calm($part);
        }
    )*};
}

path_calm! {
    calm_path_round => Part::Round;
    calm_path_probe_timers => Part::ProbeTimers;
    calm_path_challenge_timers => Part::ChallengeTimers;
    calm_path_check => Part::Check;
}

/// Session machine budget, most significant component first.
pub(crate) fn tunnel_budget(t: &crate::tunnel::Tunnel) -> (u32, u32, u32) {
    let confirm = t.confirm().map_or(0, |c| u32::from(c.left));
    let (payload, tries) = t.attempt().map_or((0, 0), |a| {
        (
            u32::from(a.payload),
            u32::from(t.timing().0) + 1 - u32::from(a.tries),
        )
    });
    (confirm, payload, tries)
}

/// Calm session machine events: tick, nested `Built` response to `Build`, or
/// `NoPath` from the path machine.
#[derive(Clone, Copy, PartialEq)]
enum Calm {
    Tick,
    Built,
    NoPath,
}

/// Verifies calm session event properties with no traffic: keepalives and
/// deaths fire only when due (or on `NoPath`), no session is installed,
/// `confirm` and `payload` never grow, and non-death sends strictly lower the
/// budget.
fn tunnel_calm(which: Calm) {
    use crate::tunnel::{Action as A, Built, Event, Tunnel};
    let mut t: Tunnel = kani::any();
    kani::assume(t.ids_small());
    let mut c: crate::tunnel::Clock = kani::any();
    c.mutant = None;
    c.traffic = false;
    let ev = if which == Calm::NoPath {
        Event::NoPath
    } else if which == Calm::Built {
        // Match the member's `Built` preconditions (same as `proofs`):
        // matches current attempt tries, fresh round index, no timers due.
        let tries: u8 = kani::any();
        let index: u8 = kani::any();
        kani::assume(index < 32 && !t.has(index) && t.open_round() != Some(index));
        kani::assume(t.attempt().is_some_and(|a| a.tries == tries));
        c.attempt_due = false;
        c.confirm_due = false;
        c.check_due = false;
        Event::Built {
            tries,
            round: Some(Built {
                index,
                order: kani::any(),
                payload: (),
            }),
        }
    } else {
        Event::Tick
    };
    let f = kani::any();
    let before = tunnel_budget(&t);
    let mut out = crate::tunnel::Actions::default();
    crate::tunnel::handle(&mut t, ev, &f, &mut c, &mut out);
    let after = tunnel_budget(&t);
    let has = |p: fn(&A) -> bool| out.any(|a| p(&a));
    let dead = has(|a| matches!(a, A::Dead { .. }));
    let spends = has(|a| {
        matches!(
            a,
            A::Build { .. }
                | A::Test(_)
                | A::Done {
                    payload: true,
                    on: Some(_),
                    ..
                }
        )
    });
    assert!(
        !has(|a| matches!(a, A::Keepalive(_))) || c.keepalive_due,
        "a keepalive when due"
    );
    assert!(
        !dead || c.dead_due || which == Calm::NoPath,
        "a death when due"
    );
    assert!(!has(|a| matches!(a, A::Installed(_))), "no session made");
    assert!(
        (after.0, after.1) <= (before.0, before.1),
        "requests and data never grow"
    );
    assert!(dead || after <= before, "no budget gained but by a death");
    assert!(!spends || dead || after < before, "every send spends");
    kani::cover!(true, "an event");
}

#[kani::proof]
#[kani::unwind(9)]
fn calm_tunnel_tick() {
    tunnel_calm(Calm::Tick);
}

#[kani::proof]
#[kani::unwind(9)]
fn calm_tunnel_built() {
    tunnel_calm(Calm::Built);
}

#[kani::proof]
#[kani::unwind(9)]
fn calm_tunnel_no_path() {
    tunnel_calm(Calm::NoPath);
}

/// Combined member budget, most significant first:
/// `(path_budget, owed_keepalive, confirm_left, waiting_payload, unanswered, tries_left)`.
pub(crate) type Budget = ((u32, u32, u32, u32), u32, u32, u32, u32, u32);

pub(crate) fn member_budget(x: &Member, ctx: &Ctx) -> Budget {
    let path = x
        .path
        .map_or((0, 0, 0, 0), |p| path_budget(&p, &x.view(ctx)));
    let (confirm, payload, tries) = tunnel_budget(&x.tunnel);
    (
        path,
        u32::from(x.owe),
        confirm,
        payload,
        u32::from(x.unanswered),
        tries,
    )
}

/// Budget components ranked above the dead-peer timer (`unanswered`).
pub(crate) fn above_dead(b: &Budget) -> ((u32, u32, u32, u32), u32, u32, u32) {
    (b.0, b.1, b.2, b.3)
}

fn any_member() -> (Member, Ctx, Clock, u8) {
    let x: Member = kani::any();
    kani::assume(crate::proofs::kept(&x) && x.path.is_none_or(|p| p.small()));
    let ctx: Ctx = kani::any();
    kani::assume(ctx.local < 32 && ctx.local2 < 32 && ctx.me < 2 && ctx.lan <= 3);
    kani::assume(ctx.mutant.is_none() && ctx.lowest <= x.level);
    let mut clock: Clock = kani::any();
    clock.tunnel.mutant = None;
    let stamp: u8 = kani::any();
    kani::assume(stamp < 30);
    (x, ctx, clock, stamp)
}

/// Verifies that any non-`Installed` session action never raises the budget
/// above `unanswered`, clears `owe` when sending keepalive/test/data, disarms
/// `unanswered` on `Dead { disarm: true }`, and otherwise never raises the budget.
fn tunnel_action_calm() {
    use crate::tunnel::Action as A;
    let (mut x, ctx, clock, mut stamp) = any_member();
    let a: A = kani::any();
    let small = |i: u8| i < 32;
    kani::assume(match a {
        A::Send { round, .. } => small(round),
        A::Opened(i) | A::Shut(i) | A::Installed(i) | A::Test(i) | A::Keepalive(i) => small(i),
        A::Done { on, .. } => on.is_none_or(small),
        A::Removed { s, .. } => small(s),
        A::Primary(p) | A::Top(p) => p.is_none_or(small),
        _ => true,
    });
    kani::assume(!matches!(a, A::Installed(_)));
    let mut out = Outbox::default();
    let before = member_budget(&x, &ctx);
    let mut m = Machine {
        x: &mut x,
        ctx: &ctx,
        clock,
        stamp: &mut stamp,
        out: &mut out,
        hs: None,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    };
    m.tunnel_action(a);
    let after = member_budget(&x, &ctx);
    let sent = out.iter().next().is_some();
    assert!(
        above_dead(&after) <= above_dead(&before),
        "nothing above the timer gained"
    );
    match a {
        A::Keepalive(_) | A::Test(_) | A::Done { .. } => {
            assert!(!sent || after.1 == 0, "nothing owed after a send");
        }
        A::Dead { disarm: true } => assert!(after.4 == 0, "the timer disarmed"),
        A::Dead { .. } => assert!(after <= before, "no budget gained"),
        _ => assert!(after <= before, "no budget gained"),
    }
    kani::cover!(true, "an action");
}

/// Verifies that any path action never raises the budget above `unanswered`,
/// clears `owe` after sending a keepalive, and otherwise (except `Keepalive`
/// and `Rehandshake`) never raises the budget.
fn path_action_calm() {
    use crate::path::Action as A;
    let (mut x, ctx, clock, mut stamp) = any_member();
    let a: A = kani::any();
    if let A::Probe { to, token } | A::ProbeReply { to, token } = a {
        kani::assume(to < 32 && token.to < 32);
    }
    let primary: u8 = kani::any();
    kani::assume(primary < 32);
    let mut out = Outbox::default();
    let before = member_budget(&x, &ctx);
    let mut m = Machine {
        x: &mut x,
        ctx: &ctx,
        clock,
        stamp: &mut stamp,
        out: &mut out,
        hs: None::<Via>,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    };
    m.path_action(a, primary);
    let after = member_budget(&x, &ctx);
    let sent = out.iter().next().is_some();
    assert!(
        above_dead(&after) <= above_dead(&before),
        "nothing above the timer gained"
    );
    match a {
        A::Keepalive => assert!(!sent || after.1 == 0, "nothing owed after a send"),
        A::Rehandshake => {}
        _ => assert!(after <= before, "no budget gained"),
    }
    kani::cover!(true, "an action");
}

#[kani::proof]
#[kani::unwind(17)]
#[kani::stub(
    crate::member::Machine::tunnel_at,
    crate::member::Machine::tunnel_calm_stub
)]
fn calm_tunnel_actions() {
    tunnel_action_calm();
}

#[kani::proof]
#[kani::unwind(17)]
#[kani::stub(
    crate::member::Machine::tunnel_at,
    crate::member::Machine::tunnel_calm_stub
)]
fn calm_path_actions() {
    path_action_calm();
}
