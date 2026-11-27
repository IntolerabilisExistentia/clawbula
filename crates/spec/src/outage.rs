//! Single-member step lemmas supporting the no-permanent-outage argument.
//!
//! Goal: from any state left by faults, as long as the application keeps
//! sending and handshakes can get through, data is eventually acknowledged
//! again. The argument decomposes into five parts:
//! 1. Detection: unanswered data keeps the dead-peer timer armed until it
//!    fires into a handshake attempt.
//! 2. Soundness: data counts as answered only when the peer proves receipt of
//!    a packet sent since the timer was armed.
//! 3. Persistence: an attempt retries across available routes; if it gives up,
//!    subsequent application data starts a new attempt.
//! 4. Path fallback: an unacknowledged direct remote dies at its challenge
//!    deadline and falls back to the relay, a proven path, or none.
//! 5. Reset: one clean handshake round installs a shared primary session on
//!    both ends.
//!
//! Where a lemma involves the session or path machine, its machine-level half
//! is proved by Kani in `proofs::outage` (except the keepalive machine part,
//! which is not yet proved, and member-only lemmas that have no machine half).
//! Deferred network changes on idle tunnels are proved via `path_change_*` and
//! `path_use_due`. Full single-member steps including `Member` glue are checked
//! by `check::outage::lemma_search`; that rounds keep arriving and stale
//! packets eventually drain remains an argument checked by `check::outage`.
//!
//! Each [`Lemma`] specifies a precondition `pre(&Before)` and postcondition
//! `post(&Before, &Member, &Outbox)` over one `Member::handle` step.
//!
//! Clean handshake reset chain between `m` and `p` (relay world):
//! 1. `m` has an active attempt (`fires_dead`, `fires_send`, `after_giving_up`).
//!    On its try (`r1_builds`, `r1d_doubted`, or `r1c_request` + `r1c_reply`
//!    without a key), `m` sends a fresh `Msg1` with stamp `s` (above the
//!    world's counter) via the hub and holds round `s` open.
//! 2. `p` accepts `Msg1` (`r2_answers`, since `s` is above every stamp `p`
//!    knows and above any open round of `p`), installs `s` as `next`, and
//!    replies with `Msg2(s)` via the hub.
//! 3. `m` completes round `s` (`r3_completes`), promotes `s` to primary, arms
//!    `unanswered` in epoch `e`, and sends a packet requesting an answer on `s`
//!    to its remote.
//! 4. `p` receives that packet (`r4_takes_up`), promotes `s` to proven primary,
//!    records `e`, and either immediately acknowledges `e` on `s` or sets `owe`
//!    for `r6_keepalive`.
//! 5. `m` receives the acknowledgement (`r5_answered`, with `stays_armed` and
//!    `epoch_kept` ensuring `e` stayed intact), clearing `unanswered` and
//!    marking `s` proven. Steady-state traffic then cycles through `arms`,
//!    `epoch_sent`, `r6_steady`/`r6_keepalive`, and `r5_answered`.
//!
//! In the direct world, hub handshakes (`r2_challenges`, `r3_challenges`),
//! unanswered data (`suspicion`), and idle resumes (`resume_marks`,
//! `resume_challenges`) challenge any active direct remote. If that direct
//! remote is dead, packets in steps 3-5 are lost until `death` moves off the
//! dead remote; `stays_armed` and `fires_dead` then trigger a fresh round.
//!
//! World-level assumptions outside individual lemmas: monotonic global stamp
//! counter (`Before::stamp`), hub delivery and permitting isolation levels,
//! timely firing of attempt/keepalive/challenge/resume timers, no interfering
//! inputs mid-round, and epoch-equality preservation by `State::settle`. Known
//! non-closing links: an attempt waits for young unproven sessions until
//! `Input::Age` (`try_progress`); a challenge probe emitted at step 2 is
//! dropped if `p` has no primary session yet (`r2_challenges`, retried after
//! step 4); and a step-3 test request to a dead direct remote is lost until
//! the next round.

use crate::member::{Clock, Ctx, Member, TRIES, Timer};
use crate::path::Remote;
use crate::tunnel::{Held, Id};
use crate::{Inner, Input, Level, Out, Outbox, Via, bit};
use clawbula_machines::isolation::takes;
use clawbula_machines::node::Packet;

/// Pre-step snapshot for a single-member lemma check.
#[derive(Clone, Copy, Debug)]
pub struct Before<'a> {
    pub x: &'a Member,
    pub ctx: &'a Ctx,
    pub clock: &'a Clock,
    /// Global message-1 stamp counter before the step.
    pub stamp: u8,
    pub input: Input,
}

pub type Post = Result<(), &'static str>;

fn need(c: bool, why: &'static str) -> Post {
    if c { Ok(()) } else { Err(why) }
}

pub struct Lemma {
    pub name: &'static str,
    pub pre: fn(&Before) -> bool,
    pub post: fn(&Before, &Member, &Outbox) -> Post,
}

pub const LEMMAS: &[Lemma] = &[
    Lemma {
        name: "arms",
        pre: arms_pre,
        post: arms_post,
    },
    Lemma {
        name: "stays_armed",
        pre: stays_armed_pre,
        post: stays_armed_post,
    },
    Lemma {
        name: "fires_dead",
        pre: fires_dead_pre,
        post: fires_dead_post,
    },
    Lemma {
        name: "fires_send",
        pre: fires_send_pre,
        post: fires_send_post,
    },
    Lemma {
        name: "acks_taken",
        pre: acks_taken_pre,
        post: acks_taken_post,
    },
    Lemma {
        name: "cleared_by_answer",
        pre: cleared_by_answer_pre,
        post: cleared_by_answer_post,
    },
    Lemma {
        name: "try_progress",
        pre: try_progress_pre,
        post: try_progress_post,
    },
    Lemma {
        name: "after_giving_up",
        pre: after_giving_up_pre,
        post: after_giving_up_post,
    },
    Lemma {
        name: "suspicion",
        pre: suspicion_pre,
        post: suspicion_post,
    },
    Lemma {
        name: "death",
        pre: death_pre,
        post: death_post,
    },
    Lemma {
        name: "r1_builds",
        pre: r1_pre,
        post: r1_post,
    },
    Lemma {
        name: "r1c_request",
        pre: r1c_request_pre,
        post: r1c_request_post,
    },
    Lemma {
        name: "r1c_reply",
        pre: r1c_reply_pre,
        post: r1c_reply_post,
    },
    Lemma {
        name: "r1d_doubted",
        pre: r1d_pre,
        post: r1d_post,
    },
    Lemma {
        name: "r2_answers",
        pre: r2_pre,
        post: r2_post,
    },
    Lemma {
        name: "r2_challenges",
        pre: r2_challenges_pre,
        post: challenges_post,
    },
    Lemma {
        name: "r3_completes",
        pre: r3_pre,
        post: r3_post,
    },
    Lemma {
        name: "r3_challenges",
        pre: r3_challenges_pre,
        post: challenges_post,
    },
    Lemma {
        name: "r4_takes_up",
        pre: r4_pre,
        post: r4_post,
    },
    Lemma {
        name: "r5_answered",
        pre: r5_pre,
        post: r5_post,
    },
    Lemma {
        name: "r6_steady",
        pre: r6_pre,
        post: r6_post,
    },
    Lemma {
        name: "r6_keepalive",
        pre: r6_keepalive_pre,
        post: r6_keepalive_post,
    },
    Lemma {
        name: "epoch_sent",
        pre: epoch_sent_pre,
        post: epoch_sent_post,
    },
    Lemma {
        name: "epoch_kept",
        pre: epoch_kept_pre,
        post: epoch_kept_post,
    },
    Lemma {
        name: "resume_marks",
        pre: resume_marks_pre,
        post: resume_marks_post,
    },
    Lemma {
        name: "resume_challenges",
        pre: resume_challenges_pre,
        post: resume_challenges_post,
    },
];

/// Deliberately stricter properties than the implementation enforces, used in
/// `lemma_search` to measure how often the broader implementation rules fire.
pub const STRICTER: &[Lemma] = &[
    Lemma {
        name: "reply_elsewhere",
        pre: reply_elsewhere_pre,
        post: reply_elsewhere_post,
    },
    Lemma {
        name: "first_on_answered",
        pre: first_on_answered_pre,
        post: first_on_answered_post,
    },
];

// ---- helpers --------------------------------------------------------------

fn session_tick(b: &Before) -> bool {
    b.input == Input::Timer(Timer::Session)
}

fn path_tick(b: &Before) -> bool {
    b.input == Input::Timer(Timer::Path)
}

fn taken(x: &Member, via: Via) -> bool {
    takes(x.level, via == Via::Hub)
}

fn session_of(i: Inner) -> Option<(Id, u8)> {
    match i {
        Inner::Data { sess, ack, .. }
        | Inner::Probe { sess, ack, .. }
        | Inner::Reply { sess, ack, .. }
        | Inner::Punch { sess, ack, .. } => Some((sess, ack)),
        _ => None,
    }
}

fn inner(o: Out) -> Option<Inner> {
    match o {
        Out::Direct(_, i) | Out::Hub(i) => Some(i),
        Out::HubKeepalive => None,
    }
}

fn sends(out: &Outbox, f: impl Fn(Out, Inner) -> bool) -> bool {
    out.iter().any(|o| inner(o).is_some_and(|i| f(o, i)))
}

fn tries(x: &Member) -> Option<u8> {
    x.tunnel.attempt().map(|a| a.tries)
}

fn waits(x: &Member) -> bool {
    x.tunnel
        .any_held(|s| x.facts.proven & bit(s) == 0 && x.young & bit(s) != 0)
}

fn to_remote(x: &Member, ctx: &Ctx, o: Out) -> bool {
    match (x.remote(), o) {
        (Remote::Direct(a), Out::Direct(b, _)) => a == b,
        (Remote::Relay | Remote::None, Out::Hub(_)) => ctx.relay,
        _ => false,
    }
}

/// Returns whether `input` qualifies as an answer under `node::answers`: a
/// permitted session packet on a held session that acknowledges `x.epoch`, is
/// the first packet received on that session, or is a direct reply to an active
/// challenge probe (from any source, since the authenticated token proves the
/// peer received the probe).
pub fn answer_shape(x: &Member, input: Input) -> bool {
    let Input::Peer(via, i) = input else {
        return false;
    };
    let Some((sess, ack)) = session_of(i) else {
        return false;
    };
    if !taken(x, via) || !x.tunnel.has(sess) {
        return false;
    }
    let first = x.facts.proven & bit(sess) == 0;
    let reply = match (via, i) {
        (Via::Direct(_), Inner::Reply { token, .. }) => x
            .path
            .as_ref()
            .and_then(|p| p.sent(&token))
            .is_some_and(|p| p.challenge),
        _ => false,
    };
    ack == x.epoch || first || reply
}

// ---- 1. detection ---------------------------------------------------------

/// Sending data on a primary session (above `Level::None`) arms `unanswered`.
pub fn arms_pre(b: &Before) -> bool {
    b.input == Input::Send && b.x.level != Level::None && b.x.primary().is_some()
}

pub fn arms_post(_b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(y.unanswered, "data not unanswered")
}

/// `unanswered` clears only on an [`answer_shape`] input or a due dead-peer
/// timer tick (which sets `dead` so the member still awaits an answer).
/// Machine half: `proofs::outage::tunnel_any_*`.
pub fn stays_armed_pre(b: &Before) -> bool {
    b.x.unanswered
}

pub fn stays_armed_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    let fired = session_tick(b) && b.clock.tunnel.dead_due;
    need(
        y.unanswered || answer_shape(b.x, b.input) || fired,
        "cleared by no answer",
    )
}

/// A due dead-peer tick with a primary session and unanswered data leaves an
/// active handshake attempt. Machine half: `proofs::outage::tunnel_fires_dead`.
pub fn fires_dead_pre(b: &Before) -> bool {
    session_tick(b) && b.clock.tunnel.dead_due && b.x.primary().is_some() && b.x.unanswered
}

pub fn fires_dead_post(_b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(y.tunnel.attempt().is_some(), "no attempt")
}

/// Sending data without a primary session (above `Level::None`) starts an
/// attempt. Machine half: `proofs::outage::tunnel_starts`.
pub fn fires_send_pre(b: &Before) -> bool {
    b.input == Input::Send && b.x.level != Level::None && b.x.primary().is_none()
}

pub fn fires_send_post(_b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(y.tunnel.attempt().is_some(), "no attempt")
}

// ---- 2. soundness ---------------------------------------------------------

/// Every `newest` entry was already stored or just arrived, and every emitted
/// session packet acknowledges only a recorded `newest` epoch.
pub fn acks_taken_pre(_b: &Before) -> bool {
    true
}

pub fn acks_taken_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let got = match b.input {
        Input::Peer(_, Inner::Data { sess, n, epoch, .. }) => Some((sess, n, epoch)),
        _ => None,
    };
    for e in y.newest {
        if e.0 != 0 && !b.x.newest.contains(&e) && got != Some(e) {
            return Err("a newest entry not received");
        }
    }
    let ok = out.iter().filter_map(inner).all(|i| match session_of(i) {
        Some((s, ack)) => ack == 0 || ack == b.x.ack(s) || ack == y.ack(s),
        None => true,
    });
    need(ok, "an acknowledgement not recorded")
}

/// `awaits_answer` clears only on an [`answer_shape`] input or when all
/// previously held sessions are dropped (`Machine::down`).
/// Machine half: `proofs::outage::tunnel_any_*`.
pub fn cleared_by_answer_pre(b: &Before) -> bool {
    b.x.awaits_answer()
}

pub fn cleared_by_answer_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(
        y.awaits_answer() || answer_shape(b.x, b.input) || b.x.tunnel.held() & y.tunnel.held() == 0,
        "cleared by no answer",
    )
}

/// Stricter check (not enforced by code): a direct probe reply from an address
/// other than `token.to` should answer only via `ack` or first-rx.
pub fn reply_elsewhere_pre(b: &Before) -> bool {
    matches!(b.input, Input::Peer(Via::Direct(from), Inner::Reply { token, .. })
        if token.to != from)
        && b.x.unanswered
}

pub fn reply_elsewhere_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    let Input::Peer(via, Inner::Reply { sess, ack, .. }) = b.input else {
        return Err("not a reply");
    };
    let acked = taken(b.x, via)
        && b.x.tunnel.has(sess)
        && (ack == b.x.epoch || b.x.facts.proven & bit(sess) == 0);
    need(
        y.awaits_answer() || acked,
        "a reply from elsewhere answered",
    )
}

/// Stricter check (not enforced by code): only first-rx on an initiator-owned
/// session should answer `unanswered` (the code accepts first-rx on responder
/// sessions too).
pub fn first_on_answered_pre(b: &Before) -> bool {
    let Input::Peer(via, i) = b.input else {
        return false;
    };
    let Some((sess, ack)) = session_of(i) else {
        return false;
    };
    let x = b.x;
    x.unanswered
        && taken(x, via)
        && x.tunnel.has(sess)
        && x.facts.proven & bit(sess) == 0
        && x.facts.initiator & bit(sess) == 0
        && ack != x.epoch
        && !matches!(i, Inner::Reply { .. })
}

pub fn first_on_answered_post(_b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(
        y.awaits_answer(),
        "the first packet on a session we answered answered",
    )
}

// ---- 3. persistence -------------------------------------------------------

/// On a due attempt tick, the member waits if holding a young unproven session,
/// gives up if tries are spent, or sends a round via the hub and increments
/// tries. Machine half: `proofs::outage::tunnel_try`.
pub fn try_progress_pre(b: &Before) -> bool {
    session_tick(b) && b.clock.tunnel.attempt_due && b.x.tunnel.attempt().is_some()
}

pub fn try_progress_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let t = tries(b.x).unwrap_or(0);
    let round = sends(out, |o, i| {
        matches!(o, Out::Hub(_)) && matches!(i, Inner::Msg1 { .. } | Inner::CertRequest { .. })
    });
    // Order matches `Tunnel::try_once`: check wait before retry bound.
    if waits(b.x) {
        need(tries(y) == Some(t), "did not wait")
    } else if t >= TRIES {
        need(y.tunnel.attempt().is_none(), "did not give up")
    } else {
        need(round && tries(y) == Some(t + 1), "no try")
    }
}

/// Sending data after an attempt gave up (no primary session, no attempt)
/// starts a new attempt. Machine half: `proofs::outage::tunnel_starts`.
pub fn after_giving_up_pre(b: &Before) -> bool {
    b.input == Input::Send
        && b.x.level != Level::None
        && b.x.tunnel.attempt().is_none()
        && b.x.primary().is_none()
}

pub fn after_giving_up_post(_b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(y.tunnel.attempt().is_some(), "no attempt")
}

// ---- 4. path --------------------------------------------------------------

/// A path tick with `suspect` on an unchallenged direct remote emits a direct
/// challenge probe to that remote. Machine half: `proofs::outage::path_suspicion`.
pub fn suspicion_pre(b: &Before) -> bool {
    path_tick(b)
        && b.clock.path.suspect
        && b.x.path.as_ref().is_some_and(|p| p.challenge().is_none())
        && matches!(b.x.remote(), Remote::Direct(_))
        && b.x.unanswered
        && !b.x.doubted
}

pub fn suspicion_post(b: &Before, _y: &Member, out: &Outbox) -> Post {
    let Remote::Direct(a) = b.x.remote() else {
        return Err("no direct remote");
    };
    need(
        sends(
            out,
            |o, i| matches!((o, i), (Out::Direct(d, _), Inner::Probe { .. }) if d == a),
        ),
        "no probe to the remote",
    )
}

/// A path tick past the challenge deadline moves off the challenged direct
/// remote to a previously proven direct path, relay, or none.
/// Machine half: `proofs::outage::path_death`.
pub fn death_pre(b: &Before) -> bool {
    path_tick(b)
        && b.clock.path.deadline
        && b.x.path.as_ref().is_some_and(|p| p.challenge().is_some())
}

pub fn death_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    let r = b.x.remote();
    if matches!(r, Remote::Direct(_)) && y.remote() == r {
        return Err("the challenged remote stays");
    }
    // Check pre-step proofs because moving to a proven address consumes its proof.
    let proven = |a| {
        b.x.path
            .as_ref()
            .is_some_and(|p| p.paths().proofs & bit(a) != 0)
    };
    match y.remote() {
        Remote::Direct(a) => need(proven(a), "an unproven direct remote"),
        _ => Ok(()),
    }
}

// ---- 5. reset ---------------------------------------------------------------

fn newest_stamp(x: &Member) -> u8 {
    let mut n = x.accepted;
    for s in [
        x.tunnel.current(),
        x.tunnel.previous(),
        x.tunnel.next(),
        x.tunnel.open_round(),
    ]
    .into_iter()
    .flatten()
    {
        n = n.max(s);
    }
    n
}

/// R1 (builds): with the peer's key and tries remaining (not waiting), a due
/// attempt tick sends a fresh `Msg1` via the hub and holds that round open.
/// Machine half: `proofs::outage::tunnel_try`.
pub fn r1_pre(b: &Before) -> bool {
    try_progress_pre(b) && b.x.key && tries(b.x).is_some_and(|t| t < TRIES) && !waits(b.x)
}

fn fresh_msg1(out: &Outbox, fresh: u8) -> Option<u8> {
    out.iter().find_map(|o| match o {
        Out::Hub(Inner::Msg1 { stamp, .. }) if stamp > fresh => Some(stamp),
        _ => None,
    })
}

pub fn r1_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let fresh = b.stamp.max(newest_stamp(b.x));
    let Some(s) = fresh_msg1(out, fresh) else {
        return Err("no fresh message 1 through the hub");
    };
    need(y.tunnel.open_round() == Some(s), "its round not open")
}

/// R1c (cert request): without the peer's key, a due attempt tick sends a
/// `CertRequest` for the open round via the hub.
/// Machine half: `proofs::outage::tunnel_try`.
pub fn r1c_request_pre(b: &Before) -> bool {
    try_progress_pre(b) && !b.x.key && tries(b.x).is_some_and(|t| t < TRIES) && !waits(b.x)
}

pub fn r1c_request_post(_b: &Before, y: &Member, out: &Outbox) -> Post {
    need(
        sends(out, |o, i| {
            matches!((o, i), (Out::Hub(_), Inner::CertRequest { round })
                if y.tunnel.open_round() == Some(round))
        }),
        "no certificate request through the hub",
    )
}

/// R1c (cert reply): receiving a non-denied `CertReply` matching the open round
/// learns and un-doubts the key, triggers `Event::Retry` (reclaiming a try if
/// at the cap), and either waits on a young unproven session or immediately
/// sends a fresh `Msg1` via the hub. Machine half: `proofs::outage::tunnel_retry`.
pub fn r1c_reply_pre(b: &Before) -> bool {
    match b.input {
        Input::Peer(via, Inner::CertReply { round }) => {
            !b.x.key
                && b.x.tunnel.open_round() == Some(round)
                && !matches!(via, Via::Direct(a) if b.x.deny & bit(a) != 0)
        }
        _ => false,
    }
}

pub fn r1c_reply_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let t = tries(b.x).unwrap_or(0).min(TRIES - 1);
    let fresh = b.stamp.max(newest_stamp(b.x));
    need(y.key && !y.doubts_key, "the key not learned")?;
    if waits(b.x) {
        need(tries(y) == Some(t), "did not wait")
    } else {
        let s = fresh_msg1(out, fresh);
        need(s.is_some(), "no message 1")?;
        need(y.tunnel.open_round() == s, "its round not open")?;
        need(tries(y) == Some(t + 1), "the try not counted")
    }
}

/// R1d (doubted key): like R1, when `doubts_key` is set, also sends a
/// `CertRequest` via the hub and alongside every direct `Msg1`.
/// Machine half: `proofs::outage::tunnel_try`.
pub fn r1d_pre(b: &Before) -> bool {
    r1_pre(b) && b.x.doubts_key
}

pub fn r1d_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    r1_post(b, y, out)?;
    need(
        sends(out, |o, i| {
            matches!((o, i), (Out::Hub(_), Inner::CertRequest { round })
                if y.tunnel.open_round() == Some(round))
        }),
        "no certificate request through the hub",
    )?;
    let asked = |a| {
        sends(
            out,
            |o, i| matches!((o, i), (Out::Direct(d, _), Inner::CertRequest { .. }) if d == a),
        )
    };
    need(
        out.iter()
            .all(|o| !matches!(o, Out::Direct(a, Inner::Msg1 { .. }) if !asked(a))),
        "a direct message 1 without a certificate request",
    )
}

/// R2 (answers): receiving a fresh hub `Msg1` that wins crossing order installs
/// it as `next` and sends `Msg2` back via the hub.
/// Machine half: `proofs::outage::tunnel_answers`.
pub fn r2_pre(b: &Before) -> bool {
    let Input::Peer(Via::Hub, Inner::Msg1 { stamp, .. }) = b.input else {
        return false;
    };
    let theirs = crate::tunnel::Order {
        time: stamp,
        initiator: 1 - b.ctx.me,
    };
    let v = crate::tunnel::View::new(&b.x.facts, &b.clock.tunnel);
    stamp != 0
        && stamp > newest_stamp(b.x)
        && taken(b.x, Via::Hub)
        && b.x.tunnel.answers(theirs, &v)
}

pub fn r2_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Input::Peer(_, Inner::Msg1 { stamp, .. }) = b.input else {
        return Err("not a message 1");
    };
    need(y.tunnel.next() == Some(stamp), "not pending")?;
    need(
        sends(
            out,
            |o, i| matches!((o, i), (Out::Hub(_), Inner::Msg2 { stamp: t, .. }) if t == stamp),
        ),
        "no message 2 through the hub",
    )
}

/// R3 (completes): receiving `Msg2` via the hub for the open round promotes it
/// to primary, ends the attempt, arms `unanswered`, and sends a packet
/// requesting an answer in the post-step epoch to the current remote.
/// Machine half: `proofs::outage::tunnel_completes`.
pub fn r3_pre(b: &Before) -> bool {
    let Input::Peer(Via::Hub, Inner::Msg2 { stamp, .. }) = b.input else {
        return false;
    };
    b.x.tunnel.open_round() == Some(stamp) && taken(b.x, Via::Hub)
}

pub fn r3_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Input::Peer(_, Inner::Msg2 { stamp, .. }) = b.input else {
        return Err("not a message 2");
    };
    need(y.primary() == Some(stamp), "does not send on it")?;
    need(y.tunnel.attempt().is_none(), "attempt not over")?;
    need(
        sends(out, |o, i| {
            matches!(i, Inner::Data { sess, kind, epoch, .. }
                if sess == stamp && kind.wants_answer() && epoch == y.epoch)
                && to_remote(y, b.ctx, o)
        }),
        "no packet on it to the remote in its epoch",
    )?;
    need(y.unanswered, "awaits no answer")
}

/// R2/R3 challenge: a hub handshake while on a direct remote keeps that remote
/// and starts/maintains a challenge (emitting a probe if none was running and a
/// primary session exists), unless all previously held sessions were replaced.
/// Machine half: `proofs::outage::path_handshake_challenges`.
pub fn r2_challenges_pre(b: &Before) -> bool {
    r2_pre(b) && matches!(b.x.remote(), Remote::Direct(_))
}

pub fn r3_challenges_pre(b: &Before) -> bool {
    r3_pre(b) && matches!(b.x.remote(), Remote::Direct(_))
}

pub fn challenges_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Remote::Direct(a) = b.x.remote() else {
        return Err("no direct remote");
    };
    if b.x.tunnel.held() & y.tunnel.held() == 0 {
        return Ok(());
    }
    need(y.remote() == Remote::Direct(a), "the remote changed")?;
    challenged(b, y, out, a)
}

fn challenged(b: &Before, y: &Member, out: &Outbox, a: u8) -> Post {
    need(
        y.path.as_ref().is_some_and(|p| p.challenge().is_some()),
        "no challenge",
    )?;
    let ran = b.x.path.as_ref().is_some_and(|p| p.challenge().is_some());
    need(
        ran || y.primary().is_none() || probed(out, a),
        "no probe to the remote",
    )
}

fn probed(out: &Outbox, a: u8) -> bool {
    sends(out, |o, i| {
        matches!((o, i), (Out::Direct(d, _), Inner::Probe { token, .. })
            if d == a && token.to == a && token.challenge)
    })
}

/// R4 (takes up): receiving the first permitted packet on `next` promotes it to
/// proven primary; if the packet wants an answer, records its epoch and either
/// replies immediately (`TestRequest`) or sets `owe` for a keepalive.
/// Machine half: `proofs::outage::tunnel_takes_up`.
pub fn r4_pre(b: &Before) -> bool {
    let Input::Peer(via, i) = b.input else {
        return false;
    };
    let Some((sess, _)) = session_of(i) else {
        return false;
    };
    b.x.tunnel.next() == Some(sess) && b.x.facts.proven & bit(sess) == 0 && taken(b.x, via)
}

pub fn r4_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Input::Peer(_, i) = b.input else {
        return Err("not a packet");
    };
    let Some((sess, _)) = session_of(i) else {
        return Err("not a session packet");
    };
    need(y.primary() == Some(sess), "does not send on it")?;
    need(y.facts.proven & bit(sess) != 0, "not proven")?;
    let epoch = match i {
        Inner::Data { epoch, kind, .. } if kind.wants_answer() => epoch,
        _ => return Ok(()),
    };
    need(y.ack(sess) == epoch, "does not hold it as the newest")?;
    let acks = sends(out, |o, i| {
        matches!(session_of(i), Some((s, ack)) if s == sess && ack == epoch)
            && to_remote(y, b.ctx, o)
    });
    if matches!(
        i,
        Inner::Data {
            kind: Packet::TestRequest,
            ..
        }
    ) {
        need(acks, "no test reply acknowledging it")
    } else {
        need(acks || y.owe, "neither acknowledges nor owes")
    }
}

/// R5 (answered): receiving a permitted packet on the primary session
/// acknowledging `x.epoch` marks the session proven and clears `unanswered`
/// (unless the step immediately sends new data in a fresh epoch).
pub fn r5_pre(b: &Before) -> bool {
    let Input::Peer(via, i) = b.input else {
        return false;
    };
    let Some((sess, ack)) = session_of(i) else {
        return false;
    };
    b.x.primary() == Some(sess) && b.x.unanswered && ack == b.x.epoch && taken(b.x, via)
}

pub fn r5_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Input::Peer(_, i) = b.input else {
        return Err("not a packet");
    };
    let sess = session_of(i).map_or(0, |s| s.0);
    let anew = y.epoch != b.x.epoch
        && sends(
            out,
            |_, o| matches!(o, Inner::Data { epoch, .. } if epoch == y.epoch),
        );
    need(!y.unanswered || anew, "still unanswered")?;
    need(y.facts.proven & bit(sess) != 0, "not proven")
}

/// R6 (steady): receiving data on a proven primary session either emits an
/// acknowledging packet to the remote or sets `owe`.
pub fn r6_pre(b: &Before) -> bool {
    let Input::Peer(
        via,
        Inner::Data {
            sess,
            kind: Packet::Data,
            ..
        },
    ) = b.input
    else {
        return false;
    };
    b.x.primary() == Some(sess) && b.x.facts.proven & bit(sess) != 0 && taken(b.x, via)
}

pub fn r6_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Input::Peer(_, Inner::Data { sess, .. }) = b.input else {
        return Err("not data");
    };
    let acks = sends(out, |o, i| {
        matches!(session_of(i), Some((s, ack)) if s == sess && ack == y.ack(sess))
            && to_remote(y, b.ctx, o)
    });
    need(y.owe || acks, "neither owes nor answered")
}

/// R6 (keepalive): a due keepalive tick with `owe` and a primary session sends
/// an acknowledging packet to the remote and clears `owe`.
pub fn r6_keepalive_pre(b: &Before) -> bool {
    session_tick(b) && b.clock.tunnel.keepalive_due && b.x.owe && b.x.primary().is_some()
}

pub fn r6_keepalive_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let sess = b.x.primary().unwrap_or(0);
    need(
        sends(out, |o, i| {
            matches!(session_of(i), Some((s, ack)) if s == sess && ack == b.x.ack(sess))
                && to_remote(y, b.ctx, o)
        }),
        "no acknowledgement on the session to the remote",
    )?;
    need(!y.owe, "still owes")
}

// ---- epochs -----------------------------------------------------------------

/// Every emitted packet that wants an answer carries the post-step `epoch` and
/// leaves `awaits_answer` true.
pub fn epoch_sent_pre(_b: &Before) -> bool {
    true
}

pub fn epoch_sent_post(_b: &Before, y: &Member, out: &Outbox) -> Post {
    let asks = |i| matches!(i, Inner::Data { kind, .. } if kind.wants_answer());
    need(
        out.iter()
            .filter_map(inner)
            .all(|i| !asks(i) || matches!(i, Inner::Data { epoch, .. } if epoch == y.epoch)),
        "a packet that asks for an answer not in the epoch",
    )?;
    need(
        !sends(out, |_, i| asks(i)) || y.awaits_answer(),
        "asked for an answer, awaits none",
    )
}

/// While `unanswered` is set, `epoch` does not change unless cleared by an
/// answer, a due dead-peer tick, or all held sessions disappearing.
/// Machine half: `proofs::outage::tunnel_any_*`.
pub fn epoch_kept_pre(b: &Before) -> bool {
    b.x.unanswered
}

pub fn epoch_kept_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    let fired = session_tick(b) && b.clock.tunnel.dead_due;
    need(
        y.epoch == b.x.epoch
            || answer_shape(b.x, b.input)
            || fired
            || b.x.tunnel.held() & y.tunnel.held() == 0,
        "the epoch moved",
    )
}

// ---- the resume -------------------------------------------------------------

/// `Input::Resume` on a direct remote keeps that remote and sets `resumed` (or
/// already has an active challenge). Machine half: `proofs::outage::path_resume_marks`.
pub fn resume_marks_pre(b: &Before) -> bool {
    b.input == Input::Resume && matches!(b.x.remote(), Remote::Direct(_))
}

pub fn resume_marks_post(b: &Before, y: &Member, _out: &Outbox) -> Post {
    need(y.remote() == b.x.remote(), "the remote changed")?;
    need(
        y.path
            .as_ref()
            .is_some_and(|p| p.resumed() || p.challenge().is_some()),
        "no challenge asked for",
    )
}

/// A path tick after `Input::Resume` on a direct remote either moves off that
/// remote (due to a deferred network change) or starts/maintains a challenge.
/// Machine half: `proofs::outage::path_use_due`.
pub fn resume_challenges_pre(b: &Before) -> bool {
    path_tick(b)
        && matches!(b.x.remote(), Remote::Direct(_))
        && b.x.path.as_ref().is_some_and(|p| p.resumed())
}

pub fn resume_challenges_post(b: &Before, y: &Member, out: &Outbox) -> Post {
    let Remote::Direct(a) = b.x.remote() else {
        return Err("no direct remote");
    };
    if y.remote() != Remote::Direct(a) {
        return Ok(());
    }
    challenged(b, y, out, a)
}
