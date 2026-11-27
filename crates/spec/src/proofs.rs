//! Kani inductive safety proofs for [`Member`].
//!
//! Proves that [`Member::safe`] (isolation, known remotes, allow list) is an
//! inductive invariant and that no step sends disallowed packets (no direct
//! sends below `Level::Direct`, only certificates/keepalives at `Level::None`,
//! and nothing to denied addresses).
//!
//! Each harness takes an arbitrary safe member state within bounds, arbitrary
//! context and clock answers, and verifies one piece of a step:
//! - `input_*`: each input kind, with `Machine::tunnel_at`, `Machine::path`,
//!   and `Machine::path_action` stubbed after checking caller preconditions.
//! - `tunnel_actions`, `path_actions`, `start_path`: individual machine actions
//!   and initial path startup under the same stubs.
//! - `tunnel_*`, `path_*`: individual session and path machine events satisfy
//!   [`crate::tunnel::contract`] and [`crate::path::contract`].
//! - `outage`: machine-level parts of the no-permanent-outage lemmas.
//!
//! Together with the collection refinement proofs (`model::proofs`) and clock
//! proofs in `clawbula_machines`, these safety properties carry over to the
//! production node state machines.
//!
//! Unproved assumptions in `tunnel_contract`: newly allocated session/round IDs
//! are fresh (world uses a monotonic counter), and `Event::Built` carries the
//! current attempt's `tries`.

use crate::member::{Clock, Ctx, DATA_ON_DELETED, Machine, Member, ON_UNCONFIRMED, OUT, Timer};
use crate::net::{Addr, NO_ADDR};
use crate::path::{Kept, Token};
use crate::tunnel::Held;
use crate::{Inner, Input, Level, Out, Outbox, Set, Via, bit};
use clawbula_machines::node::Packet;

/// Bounds a bitset to at most 3 addresses (own primary, secondary, reflexive).
pub(crate) fn small(s: Set) -> bool {
    s.count_ones() <= 3
}

fn addr() -> Addr {
    let a: Addr = kani::any();
    kani::assume(a < 32);
    a
}

pub(crate) fn input(k: u8) -> Input {
    let via = if kani::any() {
        Via::Hub
    } else {
        Via::Direct(addr())
    };
    let sess: u8 = kani::any();
    let stamp: u8 = kani::any();
    kani::assume(sess < 32 && stamp < 32);
    let cands: Set = kani::any();
    kani::assume(small(cands));
    let echo = kani::any();
    let ack = kani::any();
    let n = kani::any();
    let token = Token {
        to: addr(),
        challenge: kani::any(),
    };
    match k {
        0 => Input::Peer(via, Inner::CertRequest { round: stamp }),
        1 => Input::Peer(via, Inner::CertReply { round: stamp }),
        2 => Input::Peer(via, Inner::Msg1 { stamp, cands }),
        3 => Input::Peer(via, Inner::Msg2 { stamp, cands }),
        4 => Input::Peer(
            via,
            Inner::Probe {
                sess,
                token,
                echo,
                ack,
            },
        ),
        5 => Input::Peer(
            via,
            Inner::Reply {
                sess,
                token,
                echo,
                ack,
            },
        ),
        6 => Input::Peer(
            via,
            Inner::Punch {
                sess,
                cands,
                echo,
                ack,
            },
        ),
        7 => Input::Peer(
            via,
            Inner::Data {
                sess,
                n,
                kind: kani::any::<Packet>(),
                moves: kani::any(),
                echo,
                follows: kani::any(),
                ack,
                epoch: kani::any(),
            },
        ),
        8 => Input::Seen(addr()),
        9 => Input::Moved,
        10 => Input::Resume,
        11 => Input::Send,
        12 => Input::Age,
        13 => Input::Traffic,
        14 => Input::Timer(Timer::Session),
        15 => Input::Timer(Timer::Path),
        _ => Input::Rekey,
    }
}

fn bounded(x: &Member) -> bool {
    kept(x) && x.path.is_none_or(|p| p.small())
}

/// Structural bounds preserved by every step and assumed on stub outputs.
pub(crate) fn kept(x: &Member) -> bool {
    x.deny & bit(NO_ADDR) == 0
        && x.configured < 32
        && x.reflexive < 32
        && x.path.is_none_or(|p| p.kept())
        && x.tunnel.ids_small()
}

pub(crate) fn place() -> (Ctx, Clock, u8) {
    let ctx: Ctx = kani::any();
    kani::assume(ctx.local < 32 && ctx.local2 < 32 && ctx.me < 2 && ctx.lan <= 3);
    kani::assume(ctx.mutant.is_none());
    let mut clock: Clock = kani::any();
    clock.tunnel.mutant = None;
    let stamp: u8 = kani::any();
    kani::assume(stamp < 30);
    (ctx, clock, stamp)
}

pub(crate) fn safe_member() -> Member {
    let x: Member = kani::any();
    kani::assume(bounded(&x) && x.safe());
    x
}

/// Checks that every send in `out` obeys isolation rules for `level` and that
/// no safety violation was flagged. `DATA_ON_DELETED` and `ON_UNCONFIRMED` are
/// excluded here because they depend on multi-step temporal/session-machine
/// reachability and are checked by the Stateright scenarios. `public` allows
/// direct `CertReply` responses when answering a peer input.
fn sends_ok(level: Level, public: bool, out: &Outbox) -> bool {
    // Scan all slots without early return to avoid branch blowup in Kani.
    let mut ok = true;
    let mut k = 0;
    while k < OUT {
        if let Some(o) = out.sends[k] {
            ok &= match (level, o) {
                (_, Out::Direct(_, Inner::CertReply { .. })) if public => true,
                (Level::Direct, _) => true,
                (Level::Relay, _) => !matches!(o, Out::Direct(..)),
                (Level::None, _) => {
                    matches!(o, Out::Hub(Inner::CertReply { .. }) | Out::HubKeepalive)
                }
            };
        }
        k += 1;
    }
    ok && out
        .violation
        // Compare lengths (distinct across violation messages) to avoid
        // string-comparison loops in CBMC.
        .is_none_or(|v| v.len() == DATA_ON_DELETED.len() || v.len() == ON_UNCONFIRMED.len())
}

fn input_safe(k: u8) {
    let mut x = safe_member();
    let level = x.level;
    let (ctx, clock, mut stamp) = place();
    kani::assume(ctx.lowest <= level);
    let mut out = Outbox::default();
    x.handle(&ctx, &clock, &mut stamp, input(k), &mut out);
    assert!(x.safe(), "safe");
    assert!(sends_ok(level, ctx.public, &out), "sends");
    kani::cover!(true, "an input");
}

fn id() -> u8 {
    let i: u8 = kani::any();
    kani::assume(i < 32);
    i
}

/// Verifies `Machine::tunnel_action` preserves safety under `tunnel::contract`
/// (no sending actions at `Level::None`).
fn tunnel_action_safe() {
    use crate::tunnel::Action as A;
    let mut x = safe_member();
    let level = x.level;
    let (ctx, clock, mut stamp) = place();
    kani::assume(ctx.lowest <= level);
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
    let sends = matches!(
        a,
        A::Build { .. }
            | A::Send { .. }
            | A::Done { .. }
            | A::Test(_)
            | A::Keepalive(_)
            | A::Installed(_)
    );
    kani::assume(level != Level::None || !sends);
    let mut out = Outbox::default();
    let mut m = Machine {
        x: &mut x,
        ctx: &ctx,
        clock,
        stamp: &mut stamp,
        out: &mut out,
        hs: kani::any(),
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    };
    kani::assume(
        m.hs.is_none_or(|v| matches!(v, Via::Hub) || matches!(v, Via::Direct(a) if a < 32)),
    );
    kani::assume(m.hs_owed());
    m.tunnel_action(a);
    assert!(x.safe(), "safe");
    assert!(sends_ok(level, false, &out), "sends");
    kani::cover!(true, "an action");
}

/// Verifies initial `PeerPath::start` on the first installed session preserves
/// safety when `via` satisfies `hs_owed` and `tunnel::contract`.
fn start_path_safe() {
    let mut x = safe_member();
    let level = x.level;
    let (ctx, clock, mut stamp) = place();
    kani::assume(x.path.is_none() && level != Level::None);
    let via: Via = kani::any();
    if let Via::Direct(a) = via {
        kani::assume(a < 32 && level == Level::Direct && x.heard & bit(a) != 0);
        kani::assume(x.deny & bit(a) == 0);
    }
    let mut out = Outbox::default();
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
    let v = m.x.view(m.ctx);
    let mut acts = crate::path::Actions::default();
    let mut p = crate::path::new(&mut m.clock.path);
    crate::path::start(&mut p, via.from(), &v, &mut m.clock.path, &mut acts);
    m.x.path = Some(p);
    let on = id();
    for a in acts.iter() {
        m.path_action(a, on);
    }
    assert!(x.safe(), "safe");
    assert!(sends_ok(level, false, &out), "sends");
    kani::cover!(true, "a start");
}

/// Verifies `Machine::path_action` preserves safety under `path::contract`.
fn path_action_safe() {
    use crate::path::Action as A;
    let mut x = safe_member();
    let level = x.level;
    let (ctx, clock, mut stamp) = place();
    let mut out = Outbox::default();
    let primary = id();
    let a: A = kani::any();
    if let A::Probe { to, token } | A::ProbeReply { to, token } = a {
        kani::assume(to < 32 && token.to < 32);
    }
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
    kani::assume(m.probe_owed(a));
    m.path_action(a, primary);
    assert!(x.safe(), "safe");
    assert!(sends_ok(level, false, &out), "sends");
    kani::cover!(true, "an action");
}

macro_rules! member_proofs {
    ($f:ident: $($k:literal => $name:ident;)*) => {$(
        #[kani::proof]
        #[kani::unwind(17)]
        #[kani::stub(crate::member::Machine::tunnel_at, crate::member::Machine::tunnel_stub)]
        #[kani::stub(crate::member::Machine::path, crate::member::Machine::path_stub)]
        #[kani::stub(crate::member::Machine::path_action, crate::member::Machine::path_action_stub)]
        fn $name() {
            $f($k);
        }
    )*};
}

member_proofs! { input_safe:
    0 => input_cert_request;
    1 => input_cert_reply;
    2 => input_msg1;
    3 => input_msg2;
    4 => input_probe;
    5 => input_reply;
    6 => input_punch;
    7 => input_data;
    8 => input_seen;
    9 => input_moved;
    10 => input_resume;
    11 => input_send;
    12 => input_age;
    13 => input_traffic;
    14 => input_session_timer;
    15 => input_path_timer;
    16 => input_rekey;
}

#[kani::proof]
#[kani::unwind(17)]
#[kani::stub(crate::member::Machine::tunnel_at, crate::member::Machine::tunnel_stub)]
#[kani::stub(crate::member::Machine::path, crate::member::Machine::path_stub)]
#[kani::stub(
    crate::member::Machine::path_action,
    crate::member::Machine::path_action_stub
)]
fn tunnel_actions() {
    tunnel_action_safe();
}

#[kani::proof]
#[kani::unwind(17)]
#[kani::stub(crate::member::Machine::tunnel_at, crate::member::Machine::tunnel_stub)]
#[kani::stub(
    crate::member::Machine::path_action,
    crate::member::Machine::path_action_stub
)]
fn start_path() {
    start_path_safe();
}

#[kani::proof]
#[kani::unwind(17)]
#[kani::stub(crate::member::Machine::tunnel_at, crate::member::Machine::tunnel_stub)]
#[kani::stub(crate::member::Machine::path, crate::member::Machine::path_stub)]
fn path_actions() {
    path_action_safe();
}

/// Verifies [`crate::tunnel::contract`] and `ids_small` for session event `k`.
fn tunnel_contract(k: u8) {
    let (mut t, f, mut c) = any_tunnel();
    let before = t;
    let ev = tunnel_event(k, &before);
    let mut out = crate::tunnel::Actions::default();
    crate::tunnel::handle(&mut t, ev, &f, &mut c, &mut out);
    assert!(crate::tunnel::contract(&before, ev, &t, &out), "contract");
    assert!(t.ids_small(), "invariants");
    kani::cover!(true, "an event");
}

pub(crate) fn any_tunnel() -> (
    crate::tunnel::Tunnel,
    crate::tunnel::Facts,
    crate::tunnel::Clock,
) {
    let t: crate::tunnel::Tunnel = kani::any();
    kani::assume(t.ids_small());
    let mut c: crate::tunnel::Clock = kani::any();
    c.mutant = None;
    (t, kani::any(), c)
}

/// Constructs symbolic session event `k` subject to caller assumptions: fresh
/// IDs for `Answered`/`Install`/`Built`, and `Built.tries` matching the active
/// attempt.
pub(crate) fn tunnel_event(k: u8, before: &crate::tunnel::Tunnel) -> crate::tunnel::Event {
    use crate::tunnel::{Answer, Built, Event};
    let id = || {
        let i: u8 = kani::any();
        kani::assume(i < 32);
        i
    };
    let ev = match k {
        0 => Event::Want,
        1 => Event::Answered(id()),
        2 => Event::Install(id()),
        3 => Event::Completed {
            round: id(),
            answer: if kani::any() {
                Answer::Peer(id())
            } else {
                Answer::Elsewhere
            },
        },
        4 => Event::FirstRx(id()),
        5 => Event::Rekey {
            index: id(),
            why: kani::any(),
        },
        6 => Event::NoPath,
        7 => Event::Retry,
        8 => Event::Built {
            tries: kani::any(),
            round: if kani::any() {
                Some(Built {
                    index: id(),
                    order: kani::any(),
                    payload: (),
                })
            } else {
                None
            },
        },
        9 => Event::Close { why: kani::any() },
        _ => Event::Tick,
    };
    let new = |i: u8| !before.has(i) && before.open_round() != Some(i);
    match ev {
        Event::Answered(i) | Event::Install(i) => kani::assume(new(i)),
        Event::Built { tries, round } => {
            kani::assume(before.attempt().is_some_and(|a| a.tries == tries));
            kani::assume(round.is_none_or(|r| new(r.index)));
        }
        _ => {}
    }
    ev
}

macro_rules! tunnel_contract {
    ($($k:literal => $name:ident;)*) => {$(
        #[kani::proof]
        #[kani::unwind(9)]
        fn $name() {
            tunnel_contract($k);
        }
    )*};
}

tunnel_contract! {
    0 => tunnel_want;
    1 => tunnel_answered;
    2 => tunnel_install;
    3 => tunnel_completed;
    4 => tunnel_first_rx;
    5 => tunnel_rekey;
    6 => tunnel_no_path;
    7 => tunnel_retry;
    8 => tunnel_built;
    9 => tunnel_close;
    10 => tunnel_tick;
}

/// Verifies [`crate::path::contract`] and `kept` for path event `k`, optionally
/// restricted to a case split `case` for solver tractability.
fn path_contract(
    k: u8,
    case: impl Fn(&crate::path::Path, &crate::path::View, &crate::path::Now) -> bool,
) {
    use crate::path::{Event, Path, View};
    let mut p: Path = kani::any();
    kani::assume(p.small());
    let v: View = kani::any();
    let sets = [v.onlink, v.private, v.v6, v.allowed, v.usable, v.known];
    kani::assume(sets.iter().all(|&s| small(s)) && v.mutant.is_none());
    let from = || if kani::any() { Some(addr()) } else { None };
    let cands = || {
        let c: Set = kani::any();
        kani::assume(small(c));
        c
    };
    let token = || Token {
        to: addr(),
        challenge: kani::any(),
    };
    let ev = match k {
        0 => Event::Rx {
            from: from(),
            clock: kani::any(),
        },
        1 => Event::Probe {
            from: from(),
            token: token(),
        },
        2 => Event::Reply {
            from: from(),
            token: token(),
        },
        3 => Event::Handshake {
            from: from(),
            message2: kani::any(),
            cands: cands(),
            dead: kani::any(),
        },
        4 => Event::PunchRequest { cands: cands() },
        5 => Event::NetworkChange,
        6 => Event::OwnCandidates,
        7 => Event::IdleResume,
        8 => Event::TrafficCheck,
        9 => Event::RelayDown,
        _ => unreachable!("a tick is proved in parts"),
    };
    let open: Set = kani::any();
    kani::assume(v.allowed & !open == 0);
    let before = p;
    let mut now: crate::path::Now = kani::any();
    kani::assume(timely(&p, &now) && case(&p, &v, &now));
    let mut out = crate::path::Actions::default();
    crate::path::handle(&mut p, ev, &v, &mut now, &mut out);
    let c = crate::path::contract(&before, ev, &v, open, &p, &out);
    assert!(c[0], "known remotes");
    assert!(c[1], "the allow list");
    assert!(c[2], "probes allowed");
    assert!(c[3], "isolation");
    assert!(p.kept(), "kept");
    kani::cover!(true, "an event");
}

fn all(_: &crate::path::Path, _: &crate::path::View, _: &crate::path::Now) -> bool {
    true
}

/// Number of probeable addresses (`reachable`) used to partition large proofs.
fn reach(p: &crate::path::Path, v: &crate::path::View) -> u32 {
    p.reachable(v).count_ones()
}

macro_rules! path_contract {
    ($($k:literal => $name:ident $(: $case:expr)?;)*) => {$(
        #[kani::proof]
        #[kani::unwind(17)]
        fn $name() {
            path_contract($k, path_contract!(@case $($case)?));
        }
    )*};
    (@case) => { all };
    (@case $case:expr) => { $case };
}

path_contract! {
    0 => path_rx;
    1 => path_probe;
    2 => path_reply;
    3 => path_handshake;
    4 => path_punch_request;
    // Partition NetworkChange by hub flag and reachable count (max 11 under `Kept::small`:
    // 3 known + 3 peer candidates + 3 reflexive + 2 remembered).
    5 => path_network_change_hub: |_, v, _| v.hub;
    5 => path_network_change_reach1: |p, v, _| !v.hub && reach(p, v) <= 1;
    5 => path_network_change_reach2: |p, v, _| !v.hub && reach(p, v) == 2;
    5 => path_network_change_reach3: |p, v, _| !v.hub && reach(p, v) == 3;
    5 => path_network_change_reach4: |p, v, _| !v.hub && reach(p, v) == 4;
    5 => path_network_change_reach5: |p, v, _| !v.hub && reach(p, v) == 5;
    5 => path_network_change_reach6: |p, v, _| !v.hub && reach(p, v) == 6;
    5 => path_network_change_reach7: |p, v, _| !v.hub && reach(p, v) == 7;
    5 => path_network_change_reach8: |p, v, _| !v.hub && reach(p, v) == 8;
    5 => path_network_change_reach9: |p, v, _| !v.hub && reach(p, v) == 9;
    5 => path_network_change_reach10: |p, v, _| !v.hub && reach(p, v) == 10;
    5 => path_network_change_reach11: |p, v, _| !v.hub && reach(p, v) == 11;
    6 => path_own_candidates;
    7 => path_idle_resume;
    8 => path_traffic_check;
    9 => path_relay_down;
}

/// Clock consistency assumption: once a challenge exhausts `PROBE_TRIES`,
/// `challenge_due` implies `deadline` has passed (`next_at` equals `deadline`).
pub(crate) fn timely(p: &crate::path::Path, now: &crate::path::Now) -> bool {
    let spent = p
        .challenge()
        .is_some_and(|c| c.tries >= clawbula_machines::path::PROBE_TRIES);
    !(spent && now.challenge_due) || now.deadline
}

/// Verifies [`crate::path::contract`] and `kept` for one tick sub-step (`Part`).
fn path_part_contract(
    part: crate::path::Part<crate::net::Addr>,
    case: impl Fn(&crate::path::Path, &crate::path::View, &crate::path::Now) -> bool,
) {
    use crate::path::{Event, Path, View};
    let mut p: Path = kani::any();
    kani::assume(p.small());
    let v: View = kani::any();
    let sets = [v.onlink, v.private, v.v6, v.allowed, v.usable, v.known];
    kani::assume(sets.iter().all(|&s| small(s)) && v.mutant.is_none());
    let open: Set = kani::any();
    kani::assume(v.allowed & !open == 0);
    let before = p;
    let mut now: crate::path::Now = kani::any();
    kani::assume(timely(&p, &now) && case(&p, &v, &now));
    let mut out = crate::path::Actions::default();
    crate::path::part(&mut p, part, &v, &mut now, &mut out);
    let c = crate::path::contract(&before, Event::Tick, &v, open, &p, &out);
    assert!(c[0], "known remotes");
    assert!(c[1], "the allow list");
    assert!(c[2], "probes allowed");
    assert!(c[3], "isolation");
    assert!(p.kept(), "kept");
    kani::cover!(true, "a part");
}

macro_rules! path_part_contract {
    ($($name:ident => $part:expr $(, $case:expr)?;)*) => {$(
        #[kani::proof]
        #[kani::unwind(17)]
        fn $name() {
            path_part_contract($part, path_contract!(@case $($case)?));
        }
    )*};
}

/// Whether the active challenge is on its first try (which probes all candidates).
fn first_try(p: &crate::path::Path) -> bool {
    p.challenge().is_some_and(|c| c.tries == 1)
}

path_part_contract! {
    // Partition Round by `round_due` and reachable count.
    path_tick_round_idle3 => crate::path::Part::Round,
        |p, v, now| !now.round_due && reach(p, v) <= 3;
    path_tick_round_idle7 => crate::path::Part::Round,
        |p, v, now| !now.round_due && (4..=7).contains(&reach(p, v));
    path_tick_round_idle8 => crate::path::Part::Round,
        |p, v, now| !now.round_due && reach(p, v) >= 8;
    path_tick_round_reach3 => crate::path::Part::Round,
        |p, v, now| now.round_due && reach(p, v) <= 3;
    path_tick_round_reach4 => crate::path::Part::Round,
        |p, v, now| now.round_due && reach(p, v) == 4;
    path_tick_round_reach7 => crate::path::Part::Round,
        |p, v, now| now.round_due && (5..=7).contains(&reach(p, v));
    path_tick_round_reach8 => crate::path::Part::Round,
        |p, v, now| now.round_due && reach(p, v) >= 8;
    path_tick_probe_timers => crate::path::Part::ProbeTimers;
    // Partition ChallengeTimers by deadline, try number, and reachable count (max 11).
    path_tick_challenge_timers_deadline => crate::path::Part::ChallengeTimers,
        |_, _, now| now.deadline;
    path_tick_challenge_timers_first1 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) <= 1;
    path_tick_challenge_timers_first2 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 2;
    path_tick_challenge_timers_first3 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 3;
    path_tick_challenge_timers_first4 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 4;
    path_tick_challenge_timers_first5 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 5;
    path_tick_challenge_timers_first6 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 6;
    path_tick_challenge_timers_first7 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 7;
    path_tick_challenge_timers_first8 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 8;
    path_tick_challenge_timers_first9 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 9;
    path_tick_challenge_timers_first10 => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 10;
    path_tick_challenge_timers_first11_due => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 11 && now.challenge_due
            && p.probes().probing == 0;
    path_tick_challenge_timers_first11_probing => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 11 && now.challenge_due
            && p.probes().probing != 0;
    path_tick_challenge_timers_first11_idle => crate::path::Part::ChallengeTimers,
        |p, v, now| !now.deadline && first_try(p) && reach(p, v) == 11 && !now.challenge_due;
    path_tick_challenge_timers_later => crate::path::Part::ChallengeTimers,
        |p, _, now| !now.deadline && !first_try(p);
    path_tick_check => crate::path::Part::Check;
}

mod outage;
