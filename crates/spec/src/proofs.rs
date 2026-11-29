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
    kani::assume(kept(&x) && x.safe());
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
    let v = crate::tunnel::View::new(&f, &c);
    let mut sent = crate::tunnel::Sent::default();
    t.handle(&mut c, ev, &v, &mut crate::tunnel::Fixed, &mut sent);
    assert!(crate::tunnel::contract(&before, ev, &t, sent), "contract");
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

/// Verifies [`crate::path::contract`] and `kept` for path event `k`.
fn path_contract(k: u8) {
    use crate::path::{Event, Path, Probed, Tokens, View};
    let mut p: Path = kani::any();
    kani::assume(p.kept());
    let v: View = kani::any();
    kani::assume(v.mutant.is_none());
    let from = || if kani::any() { Some(addr()) } else { None };
    let cands = || kani::any::<Set>();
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
    kani::assume(timely(&p, &now));
    let mut probed = Probed::default();
    p.handle(&mut now, ev, &v, &mut Tokens, &mut probed);
    let c = crate::path::contract(&before, ev, &v, open, &p, probed);
    assert!(c[0], "known remotes");
    assert!(c[1], "the allow list");
    assert!(c[2], "probes allowed");
    assert!(c[3], "isolation");
    assert!(p.kept(), "kept");
    kani::cover!(true, "an event");
}

macro_rules! path_contract {
    ($($k:literal => $name:ident;)*) => {$(
        #[kani::proof]
        #[kani::unwind(33)]
        fn $name() {
            path_contract($k);
        }
    )*};
}

path_contract! {
    0 => path_rx;
    1 => path_probe;
    2 => path_reply;
    3 => path_handshake;
    4 => path_punch_request;
    5 => path_network_change;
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
fn path_part_contract(part: crate::path::Part<crate::net::Addr>) {
    use crate::path::{Event, Path, Probed, Tokens, View};
    let mut p: Path = kani::any();
    kani::assume(p.kept());
    let v: View = kani::any();
    kani::assume(v.mutant.is_none());
    let open: Set = kani::any();
    kani::assume(v.allowed & !open == 0);
    let before = p;
    let mut now: crate::path::Now = kani::any();
    kani::assume(timely(&p, &now));
    let mut probed = Probed::default();
    p.part(&mut now, part, &v, &mut Tokens, &mut probed);
    let c = crate::path::contract(&before, Event::Tick, &v, open, &p, probed);
    assert!(c[0], "known remotes");
    assert!(c[1], "the allow list");
    assert!(c[2], "probes allowed");
    assert!(c[3], "isolation");
    assert!(p.kept(), "kept");
    kani::cover!(true, "a part");
}

macro_rules! path_part_contract {
    ($($name:ident => $part:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(33)]
        fn $name() {
            path_part_contract($part);
        }
    )*};
}

path_part_contract! {
    path_tick_use => crate::path::Part::Use;
    path_tick_round => crate::path::Part::Round;
    path_tick_probe_timers => crate::path::Part::ProbeTimers;
    path_tick_challenge_timers => crate::path::Part::ChallengeTimers;
    path_tick_check => crate::path::Part::Check;
}

/// One-step bisimulation for `State::compress_seq` (sender side):
/// shifting `Member::sent` by any constant `shift` (without overflow) shifts
/// every emitted `Inner::Data.n` by `shift` and leaves all other state and
/// outputs identical.
#[kani::proof]
#[kani::unwind(64)]
fn seq_sender_bisim() {
    let mut x1: Member = kani::any();
    let (ctx, clock, mut stamp1) = place();
    let sess: u8 = kani::any();
    let kind: clawbula_machines::node::Packet = kani::any();
    let shift: u8 = kani::any();
    kani::assume(x1.sent < u8::MAX);
    let s2 = x1.sent.checked_add(shift);
    kani::assume(s2.is_some_and(|v| v < u8::MAX));
    let mut x2 = x1;
    x2.sent = s2.unwrap();
    let mut stamp2 = stamp1;
    let mut out1 = Outbox::default();
    let mut out2 = Outbox::default();
    let mut m1 = Machine {
        x: &mut x1,
        ctx: &ctx,
        clock,
        stamp: &mut stamp1,
        out: &mut out1,
        hs: None,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    };
    m1.send_on(sess, kind);
    let mut m2 = Machine {
        x: &mut x2,
        ctx: &ctx,
        clock,
        stamp: &mut stamp2,
        out: &mut out2,
        hs: None,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    };
    m2.send_on(sess, kind);
    assert_eq!(stamp1, stamp2);
    assert_eq!(x2.sent, x1.sent + shift);
    x2.sent = x1.sent;
    assert_eq!(x1, x2);
    assert_eq!(out1.len, out2.len);
    assert_eq!(out1.violation, out2.violation);
    assert_eq!(out1.roams, out2.roams);
    assert_eq!(out1.handshakes, out2.handshakes);
    let mut emitted_data = false;
    for i in 0..crate::member::OUT {
        let mut map_inner = |inner: Inner| match inner {
            Inner::Data {
                sess,
                n,
                kind,
                moves,
                echo,
                follows,
                ack,
                epoch,
            } => {
                emitted_data = true;
                Inner::Data {
                    sess,
                    n: n + shift,
                    kind,
                    moves,
                    echo,
                    follows,
                    ack,
                    epoch,
                }
            }
            other => other,
        };
        let expected = out1.sends[i].map(|o| match o {
            crate::member::Out::Direct(a, inner) => crate::member::Out::Direct(a, map_inner(inner)),
            crate::member::Out::Hub(inner) => crate::member::Out::Hub(map_inner(inner)),
            crate::member::Out::HubKeepalive => crate::member::Out::HubKeepalive,
        });
        assert_eq!(out2.sends[i], expected);
    }
    kani::cover!(emitted_data && shift > 0, "sender emitted shifted Data");
}

/// One-step bisimulation for `State::compress_seq` (receiver side):
/// any strictly monotone `0`-preserving relabeling of `Member::newest[*].1`
/// and an incoming `Inner::Data.n` commutes with `Machine::newest` and leaves
/// all other state identical.
#[kani::proof]
#[kani::unwind(17)]
fn seq_receiver_bisim() {
    let mut x1: Member = kani::any();
    let (ctx, clock, mut stamp1) = place();
    let sess: u8 = kani::any();
    let n1: u8 = kani::any();
    let epoch: u8 = kani::any();
    // Arbitrary strictly monotone 0-preserving map on the 4 active sequence values.
    let a = [x1.newest[0].1, x1.newest[1].1, x1.newest[2].1, n1];
    let b: [u8; 4] = kani::any();
    for i in 0..4 {
        kani::assume((a[i] == 0) == (b[i] == 0));
        for j in 0..4 {
            kani::assume((a[i] < a[j]) == (b[i] < b[j]));
            kani::assume((a[i] == a[j]) == (b[i] == b[j]));
        }
    }
    let mut x2 = x1;
    for i in 0..3 {
        x2.newest[i].1 = b[i];
    }
    let mut stamp2 = stamp1;
    let mut out1 = Outbox::default();
    let mut out2 = Outbox::default();
    let r1 = Machine {
        x: &mut x1,
        ctx: &ctx,
        clock,
        stamp: &mut stamp1,
        out: &mut out1,
        hs: None,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    }
    .newest(sess, n1, epoch);
    let r2 = Machine {
        x: &mut x2,
        ctx: &ctx,
        clock,
        stamp: &mut stamp2,
        out: &mut out2,
        hs: None,
        cands: 0,
        hi: None,
        built: false,
        stepped: false,
    }
    .newest(sess, b[3], epoch);
    assert_eq!(r1, r2);
    assert_eq!(stamp1, stamp2);
    assert_eq!(out1, out2);
    // Map `x1.newest[*].1` through the same bijection and compare full `Member`.
    let mut mapped = x1;
    for slot in &mut mapped.newest {
        let v = slot.1;
        for i in 0..4 {
            if a[i] == v {
                slot.1 = b[i];
                break;
            }
        }
    }
    assert_eq!(mapped, x2);
    kani::cover!(
        r1 && x1.newest[0].0 != 0 && a[3] != b[3],
        "receiver accepted relabeled newer Data"
    );
    kani::cover!(
        !r1 && a[3] != b[3],
        "receiver rejected relabeled stale Data"
    );
}

/// One-step bisimulation for `State::compress_moves`:
/// any `0`-preserving bijection on our own `moves` space (and independently on
/// the peer's `moves` space) that preserves `clock.moves + 1` as fresh commutes
/// with `Path::handle`.
#[kani::proof]
#[kani::unwind(33)]
fn moves_path_bisim() {
    use crate::path::{Event, Path, Probed, Tokens, View};
    let mut p1: Path = kani::any();
    kani::assume(p1.kept());
    let v: View = kani::any();
    kani::assume(v.mutant.is_none());
    let mut now1: crate::path::Now = kani::any();
    kani::assume(timely(&p1, &now1));
    let mut now2 = now1;

    // Arbitrary Rx event carrying peer's clock (moves = peer space, echo = our space).
    let from = addr();
    let peer_c1 = clawbula_machines::path::Clock {
        moves: kani::any(),
        echo: kani::any(),
        follows: kani::any(),
    };
    let c_mask = clawbula_machines::path::Clock::MOVES;
    kani::assume(peer_c1.moves <= c_mask && peer_c1.echo <= c_mask);
    kani::assume(p1.clock().moves < c_mask);
    kani::assume(p1.clock().echo <= c_mask);
    if let Some((fc, _)) = p1.followed() {
        kani::assume(fc.moves <= c_mask && fc.echo <= c_mask);
    }

    // Relabel our own moves space: [clock.moves, followed.echo, peer_c.echo, clock.moves + 1].
    let our_next1 = (p1.clock().moves + 1) & c_mask;
    let our_a = [
        p1.clock().moves,
        p1.followed().map_or(0, |(c, _)| c.echo),
        peer_c1.echo,
        our_next1,
    ];
    let our_b: [u16; 4] = kani::any();
    kani::assume(our_b[0] < c_mask && our_b[3] == (our_b[0] + 1) & c_mask);
    for i in 0..4 {
        kani::assume(our_b[i] <= c_mask);
        kani::assume((our_a[i] == 0) == (our_b[i] == 0));
        for j in 0..4 {
            kani::assume((our_a[i] == our_a[j]) == (our_b[i] == our_b[j]));
        }
    }

    // Relabel peer's moves space: [clock.echo, followed.moves, peer_c.moves].
    let peer_a = [
        p1.clock().echo,
        p1.followed().map_or(0, |(c, _)| c.moves),
        peer_c1.moves,
    ];
    let peer_b: [u16; 3] = kani::any();
    for i in 0..3 {
        kani::assume(peer_b[i] <= c_mask);
        kani::assume((peer_a[i] == 0) == (peer_b[i] == 0));
        for j in 0..3 {
            kani::assume((peer_a[i] == peer_a[j]) == (peer_b[i] == peer_b[j]));
        }
    }

    let mut p2 = p1;
    {
        let parts = p2.parts_mut();
        parts.clock.moves = our_b[0];
        parts.clock.echo = peer_b[0];
        if let Some((fc, _)) = parts.followed.as_mut() {
            fc.moves = peer_b[1];
            fc.echo = our_b[1];
        }
    }
    let peer_c2 = clawbula_machines::path::Clock {
        moves: peer_b[2],
        echo: our_b[2],
        follows: peer_c1.follows,
    };

    let from_opt: Option<crate::net::Addr> = if kani::any() { Some(from) } else { None };
    let ev1 = Event::Rx {
        from: from_opt,
        clock: peer_c1,
    };
    let ev2 = Event::Rx {
        from: from_opt,
        clock: peer_c2,
    };
    let mut pr1 = Probed::default();
    let mut pr2 = Probed::default();
    p1.handle(&mut now1, ev1, &v, &mut Tokens, &mut pr1);
    p2.handle(&mut now2, ev2, &v, &mut Tokens, &mut pr2);
    assert_eq!(pr1.targets, pr2.targets);
    assert_eq!(pr1.bad_addr, pr2.bad_addr);
    assert_eq!(now1.up, now2.up);

    // Map `p1`'s post-state clocks through the same bijections and assert full equality.
    let map_our = |x: u16| -> u16 {
        for i in 0..4 {
            if our_a[i] == x {
                return our_b[i];
            }
        }
        x
    };
    let map_peer = |x: u16| -> u16 {
        for i in 0..3 {
            if peer_a[i] == x {
                return peer_b[i];
            }
        }
        x
    };
    let mut mapped = p1;
    {
        let parts = mapped.parts_mut();
        parts.clock.moves = map_our(parts.clock.moves);
        parts.clock.echo = map_peer(parts.clock.echo);
        if let Some((fc, _)) = parts.followed.as_mut() {
            fc.moves = map_peer(fc.moves);
            fc.echo = map_our(fc.echo);
        }
    }
    assert_eq!(mapped, p2);
    kani::cover!(
        p1.clock().moves != our_a[0] && our_a[0] != our_b[0],
        "path moved under relabeled clock"
    );
}

/// One-step frame proof for POR Rule 2: `Net::egress(A, ..)` only mutates
/// `routers[lan[A] - 1]` (when `lan[A] != 0`) and leaves every other router
/// and topology field unchanged — so `egress(A)` and `egress(B)` touch
/// disjoint state whenever `lan[A] == 0 || lan[A] != lan[B]`.
#[kani::proof]
#[kani::unwind(8)]
fn por_net_egress_frame() {
    use crate::net::{LANS, MAPS, Net};
    use crate::{A, B};
    let net: Net = kani::any();
    kani::assume(net.lan[A] <= LANS as u8 && net.lan[B] <= LANS as u8);
    kani::assume(net.lan[A] == 0 || net.lan[A] != net.lan[B]);
    let dst_a = addr();
    let mut after = net;
    let src = after.egress(A, dst_a);
    assert_eq!(after.lan, net.lan);
    assert_eq!(after.multi, net.multi);
    assert_eq!(after.rehomed, net.rehomed);
    assert_eq!(after.crossed, net.crossed);
    assert_eq!(after.deaf, net.deaf);
    let r: usize = kani::any();
    let j: usize = kani::any();
    kani::assume(r < LANS && j < MAPS);
    kani::assume(net.lan[A] == 0 || r != net.lan[A] as usize - 1);
    assert_eq!(after.routers[r].nat, net.routers[r].nat);
    assert_eq!(
        after.routers[r].maps[j].inside,
        net.routers[r].maps[j].inside
    );
    assert_eq!(after.routers[r].maps[j].dst, net.routers[r].maps[j].dst);
    assert_eq!(
        after.routers[r].maps[j].allowed,
        net.routers[r].maps[j].allowed
    );
    kani::cover!(
        net.lan[A] != 0 && net.lan[B] != 0 && r == net.lan[B] as usize - 1 && src.is_some(),
        "A NAT egress leaves B's router untouched"
    );
}

/// One-step independence proof for POR Rule 2: when `A` and `B` are on
/// disjoint LANs, `Net::egress(A, ..)` does not change `Net::ingress` for any
/// datagram targeting `B`.
#[kani::proof]
#[kani::unwind(8)]
fn por_net_ingress_disjoint() {
    use crate::net::{LANS, MAPS, Net, Reach};
    use crate::{A, B};
    let net: Net = kani::any();
    kani::assume(net.lan[A] <= LANS as u8 && net.lan[B] <= LANS as u8);
    kani::assume(net.lan[A] == 0 || net.lan[A] != net.lan[B]);
    for r in 0..LANS {
        for j in 0..MAPS {
            kani::assume(net.routers[r].maps[j].inside.is_none_or(|x| x < 2));
        }
    }
    let dst_a = addr();
    let pkt_src = addr();
    let pkt_dst = addr();
    let mut after_a = net;
    after_a.egress(A, dst_a);
    let before_to_b = net.ingress(pkt_src, pkt_dst) == Some(Reach::Member(B));
    let after_to_b = after_a.ingress(pkt_src, pkt_dst) == Some(Reach::Member(B));
    assert_eq!(before_to_b, after_to_b);
    kani::cover!(
        before_to_b && net.lan[A] != 0,
        "ingress to B preserved across A NAT egress"
    );
}

mod outage;
