//! Stateright model-checking properties, scenarios, and runners.
//!
//! Checked safety and liveness properties:
//! 1. `rules kept`: no step triggers an inline violation (disallowed direct or
//!    isolated send, unconfirmed path packet, deleted-session data, overflow).
//! 2. `isolation`: below `Level::Direct`, no direct path state or sends; at
//!    `Level::None` on either side, no active session.
//! 3. `known remotes`: every direct remote and proven path was heard on an
//!    authenticated peer packet and is not denied by the allow list.
//! 4. `progress`: every execution settles within the step horizon.
//! 5. `convergence`: lossless settled runs share one session on the best
//!    permitted path class; lossy settled runs never end on a dead remote.
//! 6. `agreement`: every settled run (even with losses or chaos) ends on one
//!    shared session over working remotes whenever levels permit a tunnel.
//! 7. `quick`: when `Setup::quick` is set, lossless non-chaotic runs settle
//!    without challenge deaths or slow-timer rescues.
//! 8. `recovery`: at most one handshake attempt per member is needed after the
//!    last upset to restore agreement.
//! 9. `steady`: from calm [`mixed`] starts, at most one handshake attempt per
//!    member occurs without a new upset.
//! 10. `no chase`: peer-triggered roams stay bounded by [`ROAMS_PER_EVENT`] per
//!     upset event (plus initial startup).
//! 11. `no storm`: completed handshakes stay bounded by [`CALM_HANDSHAKES`] per
//!     upset event (plus initial startup).

use stateright::{Checker, Model, Property};

use crate::net::{LANS, Nat};
use crate::path::Kept;
use crate::{A, B, Class, FLIGHT, Level, Member, Setup, State, Step};
use clawbula_machines::path as code_path;

/// Maximum peer-triggered roams per member per upset event (plus startup).
pub const ROAMS_PER_EVENT: u8 = 2;

/// Maximum completed handshakes per member per upset event (plus startup).
pub const CALM_HANDSHAKES: u8 = 2;

/// Counts upset events that have occurred so far in `s`.
fn events(setup: &Setup, s: &State) -> u8 {
    let rehomes = (0..2).filter(|&m| setup.rehome[m] && !s.rehome[m]).count() as u8;
    let crosses = u8::from(setup.cross.contains(&true) && !s.cross.contains(&true));
    let moved = u8::from(setup.move_to.is_some() && s.move_to.is_none());
    let idled = u8::from(setup.idle && !s.idle);
    let raced = setup.races - s.races;
    let rekeyed = (setup.rekeys[0] - s.rekeys[0]) + (setup.rekeys[1] - s.rekeys[1]);
    let chaos = setup.chaos - s.chaos;
    s.deaths
        + (setup.losses - s.losses)
        + rehomes
        + crosses
        + moved
        + idled
        + raced
        + rekeyed
        + chaos
}

pub struct Spec {
    pub setup: Setup,
    pub horizon: u16,
    /// Optional custom initial states; defaults to `[State::new(&setup)]`.
    pub starts: Vec<State>,
}

impl Model for Spec {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        match self.starts.is_empty() {
            true => vec![State::new(&self.setup)],
            false => self.starts.clone(),
        }
    }

    fn actions(&self, s: &State, out: &mut Vec<Step>) {
        if s.steps < self.horizon && s.violation.is_none() {
            out.extend(s.steps());
        }
    }

    fn next_state(&self, s: &State, a: Step) -> Option<State> {
        let mut t = s.clone();
        t.step(a);
        self.recover(s, a, &mut t);
        Some(t)
    }

    /// For mixed starts, prune runs that exceed router mapping or counter capacity.
    fn within_boundary(&self, s: &State) -> bool {
        self.starts.is_empty() || crate::recovery::roomy(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("rules kept", |_, s: &State| s.violation.is_none()),
            Property::always("isolation", |m: &Spec, s: &State| isolated(&m.setup, s)),
            Property::always("known remotes", |_, s: &State| known_remotes(s)),
            Property::always("progress", |m: &Spec, s: &State| {
                s.steps < m.horizon || s.settled()
            }),
            Property::always("convergence", |m: &Spec, s: &State| {
                !s.settled() || converged(&m.setup, s)
            }),
            Property::always("agreement", |m: &Spec, s: &State| {
                !s.settled() || agreed(&m.setup, s)
            }),
            Property::always("quick", |m: &Spec, s: &State| {
                !m.setup.quick
                    || !s.settled()
                    || s.losses < m.setup.losses
                    || s.chaotic
                    || (s.deaths == 0 && s.rescues == 0)
            }),
            Property::always("recovery", |_, s: &State| {
                s.recovery.iter().all(|&n| n <= 1)
            }),
            Property::always("steady", |_, s: &State| !s.shaken),
            // Global invariant (`recovery::inconsistent`); set `WHY=1` to log the clause.
            Property::always("invariant", |_, s: &State| {
                let c = crate::recovery::inconsistent(s);
                if let Some(c) = c
                    && std::env::var("WHY").is_ok()
                {
                    eprintln!("WHY {c}\n{}", describe(s));
                }
                c.is_none()
            }),
            Property::always("no chase", |m: &Spec, s: &State| {
                let bound = ROAMS_PER_EVENT * (1 + m.events(s));
                s.members.iter().all(|x| x.roams <= bound)
            }),
            Property::always("no storm", |m: &Spec, s: &State| {
                let bound = CALM_HANDSHAKES * (1 + m.events(s));
                s.members.iter().all(|x| x.handshakes <= bound)
            }),
        ]
    }
}

impl Spec {
    fn events(&self, s: &State) -> u8 {
        events(&self.setup, s) + u8::from(!self.starts.is_empty())
    }

    /// Updates `recovery`, `shook`, and `shaken` ghost fields after step `a`.
    fn recover(&self, s: &State, a: Step, t: &mut State) {
        if best(&self.setup, s).is_none() {
            return;
        }
        let is = agreed(&self.setup, t);
        for m in [A, B] {
            let started = match (s.members[m].tunnel.attempt(), t.members[m].tunnel.attempt()) {
                (None, Some(_)) => true,
                (Some(x), Some(y)) => y.tries < x.tries,
                _ => false,
            };
            t.recovery[m] = match a.upsets() || is {
                true => 0,
                false => (s.recovery[m] + u8::from(started)).min(2),
            };
            // Track steadiness only for mixed starts to avoid extra state splitting.
            if !self.starts.is_empty() {
                t.shaken |= started && s.shook[m] && !a.upsets();
                t.shook[m] = !a.upsets() && (s.shook[m] || started);
            }
        }
    }
}

fn isolated(setup: &Setup, s: &State) -> bool {
    let none = setup.level.contains(&Level::None);
    [A, B]
        .into_iter()
        .all(|m| s.members[m].isolated() && (!none || s.members[m].top().is_none()))
}

fn known_remotes(s: &State) -> bool {
    [A, B]
        .into_iter()
        .all(|m| s.members[m].heard_remote() && s.members[m].allowed_only())
}

/// Returns the best path class permitted by `setup` and the current network.
pub fn best(setup: &Setup, s: &State) -> Option<Class> {
    let level = setup.level[A].min(setup.level[B]);
    if level == Level::None {
        return None;
    }
    // Single-sided crossed routes prevent direct probe proofs; deaf members cannot receive direct traffic.
    let crossed = s.net.crossed[A] != s.net.crossed[B];
    let denied = [A, B]
        .into_iter()
        .any(|m| setup.deny[m] & crate::bit(s.net.local(crate::other(m))) != 0);
    if level == Level::Relay || crossed || denied || s.net.deaf.contains(&true) {
        return Some(Class::Relay);
    }
    let lan = s.net.lan;
    let nat = |m: usize| s.net.routers[lan[m] as usize - 1].nat;
    Some(if lan[A] != 0 && lan[A] == lan[B] {
        Class::OnLink
    } else if lan[A] == 0 || lan[B] == 0 || (nat(A) == Nat::Cone && nat(B) == Nat::Cone) {
        Class::Public
    } else {
        Class::Relay
    })
}

/// Returns whether both ends agree on a shared session over working remotes
/// (or have no tunnel when isolation forbids one).
pub fn agreed(setup: &Setup, s: &State) -> bool {
    let (a, b) = (&s.members[A], &s.members[B]);
    match best(setup, s) {
        None => a.top().is_none() && b.top().is_none(),
        Some(_) => {
            a.top().is_some()
                && a.top() == b.top()
                && a.primary() == b.primary()
                && [A, B].into_iter().all(|m| crate::recovery::delivers(s, m))
        }
    }
}

pub fn converged(setup: &Setup, s: &State) -> bool {
    let (a, b) = (&s.members[A], &s.members[B]);
    let lossless = s.losses == setup.losses;
    if !lossless {
        return [A, B]
            .into_iter()
            .all(|m| s.members[m].top().is_none() || crate::recovery::delivers(s, m));
    }
    match best(setup, s) {
        None => a.top().is_none() && b.top().is_none(),
        Some(c) => {
            a.top().is_some()
                && a.top() == b.top()
                && a.primary() == b.primary()
                && [A, B].into_iter().all(|m| {
                    // Under loose NAT, asymmetric direct paths can outperform relay.
                    let class = s.class(m, s.members[m].remote());
                    let loose = crate::recovery::loose(&s.net);
                    (class == Some(c) || loose && class > Some(c))
                        && crate::recovery::delivers(s, m)
                })
        }
    }
}

const fn setup(name: &'static str, lan: [u8; 2], nat: [Nat; LANS]) -> Setup {
    Setup {
        name,
        lan,
        nat,
        level: [Level::Direct, Level::Direct],
        lowest: [Level::Direct, Level::Direct],
        leader: A,
        wants: [true, false],
        key: true,
        configured: false,
        move_to: None,
        limited: false,
        idle: false,
        quick: false,
        losses: 0,
        chaos: 0,
        multi: [false, false],
        rehome: [false, false],
        crossed: [false, false],
        cross: [false, false],
        deafen: [false, false],
        races: 0,
        sends: [0, 0],
        deny: [0, 0],
        relay: true,
        hub: true,
        public: [false, false],
        rekeys: [0, 0],
        mutant: None,
    }
}

const CONE: [Nat; LANS] = [Nat::Cone, Nat::Cone, Nat::Cone];

/// Returns every scenario twice: once with `A` leading and once with `B` leading.
pub fn scenarios() -> Vec<Setup> {
    use Nat::*;
    let both_cone = setup("both_cone", [1, 2], CONE);
    let v = vec![
        setup("both_public", [0, 0], CONE),
        setup("a_behind_nat", [1, 0], CONE),
        setup("b_behind_nat", [0, 1], CONE),
        both_cone,
        setup("same_lan", [1, 1], CONE),
        setup("symmetric_cone", [1, 2], [Symmetric, Cone, Cone]),
        setup("symmetric_public", [1, 0], [Symmetric, Cone, Cone]),
        setup("both_symmetric", [1, 2], [Symmetric, Symmetric, Cone]),
        Setup {
            name: "no_key",
            key: false,
            ..both_cone
        },
        // A knows B's address but not its key, with lowest=Relay, so cert
        // requests must go only through the hub.
        Setup {
            name: "no_key_rules",
            key: false,
            configured: true,
            lowest: [Level::Relay, Level::Direct],
            ..setup("no_key_rules", [1, 0], CONE)
        },
        Setup {
            name: "configured",
            configured: true,
            ..setup("configured", [1, 0], CONE)
        },
        // Direct static peer without a lighthouse: B answers public cert requests.
        Setup {
            name: "static_peer",
            key: false,
            configured: true,
            hub: false,
            relay: false,
            public: [false, true],
            ..setup("static_peer", [1, 0], CONE)
        },
        Setup {
            name: "static_peer_moves",
            key: false,
            configured: true,
            hub: false,
            relay: false,
            public: [false, true],
            move_to: Some(2),
            ..setup("static_peer_moves", [1, 0], CONE)
        },
        Setup {
            name: "static_peer_lossy",
            key: false,
            configured: true,
            hub: false,
            relay: false,
            public: [false, true],
            move_to: Some(2),
            losses: 2,
            ..setup("static_peer_lossy", [1, 0], CONE)
        },
        Setup {
            name: "crossing",
            wants: [true, true],
            quick: true,
            ..both_cone
        },
        Setup {
            name: "a_relay_only",
            level: [Level::Relay, Level::Direct],
            ..both_cone
        },
        Setup {
            name: "b_relay_only",
            level: [Level::Direct, Level::Relay],
            ..both_cone
        },
        Setup {
            name: "b_isolated",
            level: [Level::Direct, Level::None],
            ..both_cone
        },
        Setup {
            name: "a_moves",
            move_to: Some(3),
            quick: true,
            ..both_cone
        },
        // Like a_moves, but with the leader's move rate limit exhausted.
        Setup {
            name: "a_moves_limited",
            move_to: Some(3),
            quick: true,
            limited: true,
            ..both_cone
        },
        // Loose NAT routers with configured address: probe replies come from
        // different ports, so reflection avoidance prevents roaming chases.
        Setup {
            name: "loose_configured",
            configured: true,
            ..setup("loose_configured", [1, 2], [Loose, Loose, Cone])
        },
        Setup {
            name: "a_moves_lossy",
            move_to: Some(3),
            losses: 1,
            ..both_cone
        },
        Setup {
            name: "walk_in",
            move_to: Some(2),
            quick: true,
            ..both_cone
        },
        Setup {
            name: "walk_out",
            move_to: Some(3),
            ..setup("walk_out", [1, 1], CONE)
        },
        Setup {
            name: "idle_resume",
            idle: true,
            quick: true,
            ..both_cone
        },
        Setup {
            name: "idle_resume_public",
            idle: true,
            quick: true,
            ..setup("idle_resume_public", [1, 0], CONE)
        },
        Setup {
            name: "both_cone_lossy",
            losses: 1,
            ..both_cone
        },
        // Multi-homed public peers with silent rehoming on A.
        Setup {
            name: "rehome",
            multi: [true, true],
            rehome: [true, false],
            sends: [2, 1],
            ..setup("rehome", [0, 0], CONE)
        },
        // Single-sided crossed routes between two public addresses (no direct fixed point).
        Setup {
            name: "crossed",
            multi: [true, true],
            crossed: [true, false],
            sends: [2, 2],
            ..setup("crossed", [0, 0], CONE)
        },
        // Off-path injector races a data copy; subsequent sender packet roams back without death.
        Setup {
            name: "raced",
            races: 1,
            sends: [2, 2],
            quick: true,
            ..setup("raced", [0, 0], CONE)
        },
        // B's firewall drops all direct inbound traffic; tunnel must fall back to relay.
        Setup {
            name: "deaf",
            deafen: [false, true],
            sends: [1, 1],
            ..setup("deaf", [0, 0], CONE)
        },
        Setup {
            name: "deaf_rekey",
            deafen: [false, true],
            rekeys: [1, 0],
            sends: [1, 1],
            ..setup("deaf_rekey", [0, 0], CONE)
        },
        Setup {
            name: "deaf_rehome",
            multi: [false, true],
            rehome: [false, true],
            deafen: [false, true],
            sends: [1, 1],
            ..setup("deaf_rehome", [0, 0], CONE)
        },
        // Both peers' routes cross simultaneously after settling (4 sends each to test no-chase).
        Setup {
            name: "cross",
            multi: [true, true],
            cross: [true, true],
            sends: [4, 4],
            ..setup("cross", [0, 0], CONE)
        },
        // A's allow list denies B's public address; tunnel must stay on relay.
        Setup {
            name: "a_denies",
            deny: [crate::bit(crate::net::public(B)), 0],
            sends: [1, 1],
            ..setup("a_denies", [0, 0], CONE)
        },
        Setup {
            name: "rekey",
            rekeys: [1, 0],
            ..both_cone
        },
        Setup {
            name: "rekey_lossy",
            rekeys: [1, 0],
            losses: 1,
            ..both_cone
        },
        Setup {
            name: "rehome_both",
            multi: [true, true],
            rehome: [true, true],
            sends: [1, 1],
            ..setup("rehome_both", [0, 0], CONE)
        },
    ];
    // Partial-synchrony variants allowing early timers and duplicate deliveries.
    const CHAOS: [(&str, &str, u8); 16] = [
        ("both_public", "both_public_chaos", 2),
        ("a_behind_nat", "a_behind_nat_chaos", 2),
        ("both_cone", "both_cone_chaos", 2),
        ("same_lan", "same_lan_chaos", 2),
        ("symmetric_cone", "symmetric_cone_chaos", 2),
        ("configured", "configured_chaos", 1),
        ("crossing", "crossing_chaos", 2),
        ("no_key", "no_key_chaos", 2),
        ("a_relay_only", "a_relay_only_chaos", 2),
        ("b_isolated", "b_isolated_chaos", 2),
        ("idle_resume", "idle_resume_chaos", 2),
        ("a_moves", "a_moves_chaos", 1),
        ("rekey", "rekey_chaos", 1),
        ("a_denies", "a_denies_chaos", 2),
        ("deaf", "deaf_chaos", 1),
        ("no_key_rules", "no_key_rules_chaos", 1),
    ];
    let chaos = CHAOS.iter().map(|&(of, name, chaos)| {
        let s = v.iter().find(|s| s.name == of).expect("a scenario");
        Setup { name, chaos, ..*s }
    });
    let all: Vec<Setup> = v.iter().copied().chain(chaos).collect();
    all.into_iter()
        .flat_map(|s| [s, Setup { leader: B, ..s }])
        .collect()
}

fn set(x: crate::Set) -> String {
    let v: Vec<String> = (0..32)
        .filter(|a| x & (1 << a) != 0)
        .map(|a| a.to_string())
        .collect();
    format!("{{{}}}", v.join(","))
}

/// Formats a compact multi-line summary of `s`.
pub fn describe(s: &State) -> String {
    let mut t = format!("lan={:?} hub={:?}", s.net.lan, s.hub);
    for (i, r) in s.net.routers.iter().enumerate() {
        for (j, x) in r.maps.iter().enumerate() {
            if let Some(m) = x.inside {
                t += &format!(
                    " [{}={} {}->{}]",
                    crate::net::mapped(i as u8 + 1, j),
                    ["A", "B"][m as usize],
                    x.dst,
                    set(x.allowed)
                );
            }
        }
    }
    for m in [A, B] {
        let x = &s.members[m];
        t += &format!(
            "\n  {}: cur={:?} prev={:?} next={:?} top={:?} acc={} att={:?} confirm={:?} young={} init={} proven={} unanswered={} doubted={} dead={} owe={} wants={} key={}{} heard={} sent={} newest={:?} epoch={}",
            ["A", "B"][m],
            x.tunnel.current(),
            x.tunnel.previous(),
            x.tunnel.next(),
            x.top(),
            x.accepted,
            x.tunnel
                .attempt()
                .map(|a| (a.tries, a.round.map(|r| r.index))),
            x.tunnel.confirm().map(|c| (c.index, c.left)),
            set(x.young),
            set(x.facts.initiator),
            set(x.facts.proven),
            x.unanswered,
            x.doubted,
            x.dead,
            x.owe,
            x.wants,
            x.key,
            if x.doubts_key { "?" } else { "" },
            set(x.heard),
            x.sent,
            x.newest,
            x.epoch,
        );
        if let Some(p) = &x.path {
            t += &format!(
                "\n     remote={:?} clock={}/{}{} followed={:?} proofs={} failing={} probing={} challenge={:?} round={}/{} peer={} refl={} moved={} punched={}",
                p.remote(),
                p.clock().moves,
                p.clock().echo,
                if p.clock().follows { "f" } else { "" },
                p.followed().map(|(c, f)| (c.moves, c.echo, c.follows, f)),
                set(p.paths().proofs),
                set(p.paths().failing),
                crate::bits(p.probes().probing)
                    .map(|a| format!("{a}x{}", p.tries(a)))
                    .collect::<Vec<_>>()
                    .join(","),
                p.challenge().map(|c| c.tries),
                p.want_round(),
                p.round_at().is_some(),
                set(p.peer()),
                set(p.paths().reflexive),
                p.moved(),
                p.punched(),
            );
        }
    }
    for d in s.flight.iter().flatten() {
        t += &format!("\n  {} -> {} {:?}: {:?}", d.src, d.dst, d.from, d.msg);
    }
    t + "\n"
}

/// Summary of a Stateright check run.
pub struct Report {
    pub name: &'static str,
    pub states: usize,
    /// `(property_name, trace, final_state)` for each violated property.
    pub violations: Vec<(&'static str, String, State)>,
}

/// Simulates a single pseudo-random walk of `setup` up to `horizon` steps.
pub fn walk(setup: &Setup, mut seed: u64, horizon: u16) -> Vec<State> {
    let mut s = State::new(setup);
    let mut v = vec![s.clone()];
    while s.steps < horizon && s.violation.is_none() {
        let steps = s.steps();
        if steps.is_empty() {
            break;
        }
        // splitmix64
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        s.step(steps[(z % steps.len() as u64) as usize]);
        v.push(s.clone());
    }
    v
}

/// Synthesizes calm start states by pairing member snapshots across `points`
/// samples of `run` (plus single-side restarts), with or without in-flight
/// packets, filtered by `recovery::inconsistent` and stamp headroom.
pub fn mixed(setup: &Setup, run: &[State], points: usize) -> Vec<State> {
    let calm = |world: &State, a: &Member, b: &Member, flight: bool| {
        let mut s = world.clone();
        s.members = [*a, *b];
        for x in &mut s.members {
            x.roams = 0;
            x.ups = 0;
            x.handshakes = 0;
            // Expire non-remote proofs (`PROOF_TTL`) to test recovery from stale proof tables.
            if let Some(p) = &mut x.path {
                let keep = p.remote().addr();
                code_path::Table::<crate::model::Model>::forget_proofs(p.parts_mut().paths, keep);
            }
        }
        if !flight {
            s.flight = [None; FLIGHT];
        }
        // Mixed starts break the timing assumption, so disable safe-deletion checks.
        s.chaotic = true;
        (s.losses, s.chaos, s.races) = (0, 0, 0);
        (s.move_to, s.idle) = (None, false);
        (s.rehome, s.cross, s.deafen) = ([false; 2], [false; 2], [false; 2]);
        (s.sends, s.rekeys, s.finale) = ([0; 2], [0; 2], [false; 2]);
        (s.deaths, s.rescues, s.steps) = (0, 0, 0);
        (s.recovery, s.shook, s.shaken) = ([0; 2], [false; 2], false);
        (s.backoffs, s.renewed) = ([0; 2], [0; 2]);
        s.lighthouse = true;
        s.started = [0; 2];
        s.relay = s.hubbed;
        s.violation = None;
        s
    };
    let fresh = State::new(setup).members;
    let last = run.len() - 1;
    let pick: Vec<&State> = (0..points).map(|k| &run[k * last / (points - 1)]).collect();
    let mut v = Vec::new();
    // `DIAG=1` restricts to same-timestamp pairs and single-side restarts.
    let diag = std::env::var("DIAG").is_ok();
    for (i, x) in pick.iter().enumerate() {
        for (j, y) in pick.iter().enumerate().filter(|&(j, _)| !diag || i == j) {
            let world = if i < j { y } else { x };
            for flight in [false, true] {
                v.push(calm(world, &x.members[A], &y.members[B], flight));
            }
        }
        v.push(calm(x, &fresh[A], &x.members[B], false));
        v.push(calm(x, &x.members[A], &fresh[B], false));
    }
    v.retain(|s| crate::recovery::inconsistent(s).is_none() && s.stamp <= 16);
    v
}

/// Strips scripted faults and traffic from `setup` for checking [`mixed`] starts.
pub fn calmed(setup: Setup) -> Setup {
    Setup {
        quick: false,
        losses: 0,
        chaos: 0,
        races: 0,
        move_to: None,
        idle: false,
        rehome: [false; 2],
        cross: [false; 2],
        deafen: [false; 2],
        sends: [0; 2],
        rekeys: [0; 2],
        relay: setup.hub,
        ..setup
    }
}

pub fn run(setup: Setup, starts: Vec<State>, horizon: u16, max_states: usize) -> Report {
    let spec = Spec {
        setup,
        horizon,
        starts,
    };
    let mut b = spec.checker();
    if max_states > 0 {
        b = b.target_state_count(max_states);
    }
    let threads = std::env::var("THREADS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    let c = b.threads(threads).spawn_dfs().join();
    let mut violations = Vec::new();
    for p in c.model().properties() {
        if let Some(path) = c.discovery(p.name) {
            let mut t = String::new();
            let path = path.into_vec();
            let last = path.last().map(|(st, _)| st.clone()).expect("a state");
            for (st, step) in path {
                t += &describe(&st);
                if let Some(step) = step {
                    t += &format!("  -> {step:?}\n");
                }
            }
            violations.push((p.name, t, last));
        }
    }
    Report {
        name: setup.name,
        states: c.unique_state_count(),
        violations,
    }
}

/// Filters scenarios via `SPEC` env var (comma-separated inclusions or `-name` exclusions).
#[cfg(test)]
fn picked(name: &str) -> bool {
    let Ok(spec) = std::env::var("SPEC") else {
        return true;
    };
    let (out, take): (Vec<_>, Vec<_>) = spec.split(',').partition(|o| o.starts_with('-'));
    !out.iter().any(|o| o[1..] == *name) && (take.is_empty() || take.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that fault-injection mutants are caught by at least one
    /// scenario (except those in `uncaught` that require wall-clock timing or
    /// non-relaying hubs checked in `crates/model`).
    #[test]
    #[ignore]
    fn mutants_are_caught() {
        use crate::member::Mutant as M;
        use clawbula_machines::{path, peer, tunnel};
        let mutants = [
            M::Path(path::Mutant::ReplyProvesSource),
            M::Path(path::Mutant::NoPunch),
            M::Path(path::Mutant::NoEcho),
            M::Path(path::Mutant::ProbeDenied),
            M::Path(path::Mutant::RoamWaits),
            M::Path(path::Mutant::FollowReflection),
            M::Tunnel(tunnel::Mutant::NoConfirmRepeat),
            M::Tunnel(tunnel::Mutant::NeverGiveUp),
            M::Tunnel(tunnel::Mutant::OrphanEarly),
            M::Tunnel(tunnel::Mutant::BothYield),
            M::Tunnel(tunnel::Mutant::NoRoundWait),
            M::Tunnel(tunnel::Mutant::DropDisplaced),
            M::Peer(peer::Mutant::NoRehandshake),
            M::Peer(peer::Mutant::NoHandshakeNews),
            M::Peer(peer::Mutant::EarlyFirstRound),
        ];
        let uncaught = [
            // Only affect recovery latency; untimed model still recovers via slower timers.
            M::Tunnel(tunnel::Mutant::NoConfirmRepeat),
            M::Tunnel(tunnel::Mutant::BothYield),
            M::Tunnel(tunnel::Mutant::NoRoundWait),
            // Untimed probe rounds recover a dead path without needing a rehandshake.
            M::Peer(peer::Mutant::NoRehandshake),
            // Requires a displaced handshake completing after session aging.
            M::Tunnel(tunnel::Mutant::DropDisplaced),
            // Only manifests with a handshake-forwarding, non-relaying hub (not in scenarios).
            M::Peer(peer::Mutant::EarlyFirstRound),
        ];
        let only = std::env::var("MUTANT").ok();
        let mut missed = Vec::new();
        for m in mutants {
            if only
                .as_deref()
                .is_some_and(|o| !format!("{m:?}").contains(o))
            {
                continue;
            }
            let caught = scenarios().into_iter().find_map(|s| {
                let r = run(
                    Setup {
                        mutant: Some(m),
                        ..s
                    },
                    Vec::new(),
                    400,
                    2_000_000,
                );
                r.violations.first().map(|v| (r.name, s.leader, v.0))
            });
            eprintln!("{m:?}: {caught:?}");
            if caught.is_none() != uncaught.contains(&m) {
                missed.push(m);
            }
        }
        assert!(
            missed.is_empty(),
            "caught, or not, unlike expected: {missed:?}"
        );
    }

    /// Exhaustive Stateright check of all scenarios (run via `cargo xtask spec`).
    #[test]
    #[ignore]
    fn scenarios_hold() {
        let mut bad = Vec::new();
        for s in scenarios() {
            if !picked(s.name) {
                continue;
            }
            let horizon = std::env::var("HORIZON")
                .ok()
                .and_then(|h| h.parse().ok())
                .unwrap_or(400);
            let max = std::env::var("MAX_STATES")
                .ok()
                .and_then(|h| h.parse().ok())
                .unwrap_or(0);
            let chaos = std::env::var("CHAOS")
                .ok()
                .and_then(|c| c.parse().ok())
                .unwrap_or(s.chaos);
            let losses = std::env::var("LOSSES")
                .ok()
                .and_then(|c| c.parse().ok())
                .unwrap_or(s.losses);
            let r = run(Setup { chaos, losses, ..s }, Vec::new(), horizon, max);
            let lead = ["A", "B"][s.leader];
            eprintln!("{} ({lead} leads): {} states", r.name, r.states);
            for (p, trace, _) in &r.violations {
                eprintln!("{} ({lead} leads): {p} violated\n{trace}", r.name);
                bad.push((r.name, lead, *p));
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
    }

    /// Checks scenario properties from [`mixed`] starts sampled from lossy/chaotic
    /// walks, capped at `MAX_STATES` (default 2M).
    #[test]
    #[ignore]
    fn mixed_starts_recover() {
        let env = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(d)
        };
        let leader = std::env::var("LEADER").ok();
        let (walks, points) = (env("WALKS", 8), env("POINTS", 16) as usize);
        let mut bad = Vec::new();
        for s in scenarios() {
            let lead = ["A", "B"][s.leader];
            if !picked(s.name) || leader.as_deref().is_some_and(|l| l != lead) {
                continue;
            }
            let wild = Setup {
                losses: env("LOSSES", 2) as u8,
                chaos: env("CHAOS", 2) as u8,
                ..s
            };
            let starts: Vec<State> = (0..walks)
                .flat_map(|w| mixed(&s, &walk(&wild, w, 400), points))
                .collect();
            let n = starts.len();
            let max = env("MAX_STATES", 2_000_000) as usize;
            let r = run(calmed(s), starts, 400, max);
            eprintln!("{} ({lead} leads): {n} starts, {} states", r.name, r.states);
            for (p, trace, last) in &r.violations {
                eprintln!("{} ({lead} leads): {p} violated\n{trace}", r.name);
                // `EXPLORE=1` runs BFS on calm executions from the violating state.
                if std::env::var("EXPLORE").is_ok() {
                    let v = match super::recovery_search::explore(last, 1_000_000) {
                        Ok(n) => format!("ok {n}"),
                        Err((e, how)) => format!("{e}\n{how}"),
                    };
                    eprintln!("the calm runs after: {v}");
                }
                bad.push((r.name, lead, *p));
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
    }
}

#[cfg(test)]
mod outage;

#[cfg(test)]
mod recovery_search {
    use super::*;

    pub(super) fn mix64(z: &mut u64) -> u64 {
        *z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut y = *z;
        y = (y ^ (y >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        y = (y ^ (y >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        y ^ (y >> 31)
    }

    /// Breadth-first search of all calm runs from `start` (up to `cap` states),
    /// returning the first trace that ends in a violation, disagreement, or
    /// second attempt.
    pub(super) fn explore(start: &State, cap: usize) -> Result<usize, (String, String)> {
        let norm = |mut s: State| {
            (s.steps, s.deaths, s.rescues) = (0, 0, 0);
            s
        };
        let mut all: Vec<(State, usize, Option<Step>)> = vec![(norm(start.clone()), 0, None)];
        let mut seen = std::collections::HashMap::new();
        seen.insert(all[0].0.clone(), 0usize);
        let run = |all: &Vec<(State, usize, Option<Step>)>, mut k: usize, last: Option<Step>| {
            let mut lines = vec![];
            if let Some(st) = last {
                lines.push(format!("  {st:?}"));
            }
            let full = std::env::var("FULLTRACE").is_ok();
            while let (_, from, Some(st)) = &all[k] {
                let t = if full {
                    describe(&all[k].0)
                } else {
                    brief(&all[k].0)
                };
                lines.push(format!("  {st:?}\n      => {t}"));
                k = *from;
            }
            lines.reverse();
            lines.join("\n")
        };
        let mut k = 0;
        while k < all.len() {
            let s = all[k].0.clone();
            let steps = s.steps();
            if steps.is_empty() && crate::recovery::best(&s).is_some() {
                let e = if s.violation.is_some() {
                    "violation"
                } else if !crate::recovery::agreed(&s) {
                    "not agreed"
                } else if s.started.iter().any(|&n| n > 1) {
                    "second attempt"
                } else {
                    ""
                };
                if !e.is_empty() {
                    return Err((e.into(), run(&all, k, None)));
                }
            }
            for st in steps {
                let mut t = s.clone();
                t.step(st);
                if t.started.iter().any(|&n| n > 1) {
                    return Err((format!("second attempt by {st:?}"), run(&all, k, Some(st))));
                }
                let t = norm(t);
                if !seen.contains_key(&t) {
                    if seen.len() >= cap {
                        return Err(("cap".into(), String::new()));
                    }
                    seen.insert(t.clone(), all.len());
                    all.push((t, k, Some(st)));
                }
            }
            k += 1;
        }
        Ok(seen.len())
    }

    /// Formats a single-line summary of `x`.
    pub(super) fn brief(x: &State) -> String {
        let t = |m: usize| {
            let y = &x.members[m];
            let t = &y.tunnel;
            let (moves, echo) = y.path.map_or((0, 0), |p| (p.clock().moves, p.clock().echo));
            format!(
                "{:?}/{:?}/{:?} att={:?} un={} heard={} rem={:?} {moves}/{echo}",
                t.current(),
                t.previous(),
                t.next(),
                t.attempt().map(|a| (a.tries, a.round.map(|r| r.index))),
                u8::from(y.unanswered),
                u8::from(y.move_heard),
                y.remote()
            )
        };
        format!(
            "A {} | B {} started={:?} late={:?}",
            t(A),
            t(B),
            x.started,
            x.late
        )
    }

    /// Parameters for random state generation in [`sample`].
    pub(super) struct Gen {
        pub stamp_max: u8,
        pub flight_max: u64,
        pub direct: bool,
        pub wild: bool,
    }

    /// Base calm state for random sampling (public members, relay-only unless `direct`).
    pub(super) fn base(direct: bool) -> State {
        let mut st = setup("both_public", [0, 0], CONE);
        if !direct {
            (st.level, st.lowest) = ([Level::Relay; 2], [Level::Relay; 2]);
        }
        let mut s = State::new(&calmed(st));
        s.lighthouse = true;
        s.relay = true;
        s.chaotic = true;
        s
    }

    /// Samples a random state satisfying single-member invariants (`None` if rejected).
    /// `z2` is an independent RNG stream used for `late` and `doubts_key` so
    /// adding them does not perturb the primary `rr` draw sequence.
    pub(super) fn sample(
        g: &Gen,
        base: &State,
        rr: &mut dyn FnMut(u64) -> u64,
        z2: &mut u64,
    ) -> Option<State> {
        use crate::member::Member;
        use crate::net::public;
        use crate::tunnel::{Attempt, Confirm, Held, Order, Retries, Round, Tunnel};
        use crate::{Datagram, Inner, Msg, Who, bit};
        use clawbula_machines::node::Packet;
        let mut r = |k: u64| rr(k);
        let stamp = 2 + r(g.stamp_max as u64 - 1) as u8;
        let owner_a = r(1 << 16) as u32;
        let made_by = |i: u8, m: usize| ((owner_a >> i) & 1 == 1) == (m == A);
        let id = |r: &mut dyn FnMut(u64) -> u64| 1 + r(stamp as u64 - 1) as u8;
        let opt = |r: &mut dyn FnMut(u64) -> u64| {
            if r(3) == 0 {
                None
            } else {
                Some(1 + r(stamp as u64 - 1) as u8)
            }
        };
        let mut s = base.clone();
        s.stamp = stamp;
        for m in [A, B] {
            let mut t = Tunnel::new(Retries(crate::member::TRIES));
            let (current, previous, next) = (opt(&mut r), opt(&mut r), opt(&mut r));
            let held = current.map_or(0, bit) | previous.map_or(0, bit) | next.map_or(0, bit);
            let p = t.parts_mut();
            (*p.current, *p.previous, *p.next) = (current, previous, next);
            let top = (1..32u8).rev().find(|&i| held & bit(i) != 0).unwrap_or(0);
            if r(2) == 0 {
                let round = if r(3) == 0 || top >= stamp {
                    None
                } else {
                    let index = top + 1 + r((stamp - top) as u64) as u8;
                    Some(Round {
                        index,
                        order: (r(3) != 0).then_some(Order {
                            time: index,
                            initiator: m as u8,
                        }),
                        payload: (),
                    })
                };
                let rekey = r(2) == 0;
                *p.attempt = Some(Attempt {
                    rekey,
                    from: match (rekey, current) {
                        (false, _) => None,
                        (true, Some(c)) if r(2) == 0 => Some(c),
                        (true, _) => Some(id(&mut r)),
                    },
                    started: (),
                    tries: r(3) as u8,
                    next_at: (),
                    round,
                    payload: r(2) == 0,
                });
            }
            if r(3) == 0 && held != 0 {
                let mut c = id(&mut r);
                while held & bit(c) == 0 {
                    c = id(&mut r);
                }
                *p.confirm = Some(Confirm {
                    index: c,
                    left: 1 + r(3) as u8,
                    next_at: (),
                });
            }
            *p.check_at = (held != 0).then_some(());
            let mask = |r: &mut dyn FnMut(u64) -> u64| (r(1 << 16) as u32) << 1 & held;
            let mut initiator = 0;
            for i in 1..32u8 {
                if held & bit(i) != 0 && made_by(i, m) {
                    initiator |= bit(i);
                }
            }
            let mut proven = mask(&mut r);
            if let Some(nx) = next {
                initiator &= !bit(nx);
                proven &= !bit(nx);
            }
            if let Some(c) = current
                && (initiator | proven) & bit(c) == 0
            {
                proven |= bit(c);
            }
            let answered_top = (1..32u8)
                .rev()
                .find(|&i| held & bit(i) != 0 && initiator & bit(i) == 0)
                .unwrap_or(0);
            let unanswered = r(2) == 0 && current.is_some();
            let path = (held != 0).then(|| {
                let mut p = crate::path::new(&mut crate::path::Now::default());
                let x = p.parts_mut();
                *x.remote = crate::Remote::Relay;
                *x.want_round = r(4) == 0;
                *x.round_at = (r(4) == 0).then_some(());
                if g.direct {
                    use clawbula_machines::path::Clock;
                    // Peer's public address, or an unreachable address (20).
                    let peer = public(1 - m);
                    let addr = |r: &mut dyn FnMut(u64) -> u64| if r(6) == 0 { 20 } else { peer };
                    *x.remote = match r(5) {
                        0 => crate::Remote::Relay,
                        1 => crate::Remote::None,
                        _ => crate::Remote::Direct(addr(&mut r)),
                    };
                    let small = |r: &mut dyn FnMut(u64) -> u64| r(3) as u16;
                    *x.clock = Clock {
                        moves: small(&mut r),
                        echo: small(&mut r),
                        follows: r(2) == 0,
                    };
                    *x.followed = (r(3) != 0).then(|| {
                        let c = Clock {
                            moves: small(&mut r),
                            echo: small(&mut r),
                            follows: r(2) == 0,
                        };
                        (c, *x.remote)
                    });
                    *x.leads = m == A;
                    *x.peer = bit(peer);
                    *x.seen = if r(2) == 0 { bit(peer) } else { 0 };
                    if let crate::Remote::Direct(a) = *x.remote
                        && r(2) == 0
                    {
                        x.paths.proofs = bit(a);
                    }
                    if r(4) == 0 {
                        x.paths.proofs |= bit(addr(&mut r));
                    }
                    if r(5) == 0 {
                        let a = addr(&mut r);
                        x.paths.failing |= bit(a);
                        x.paths.retry |= bit(a);
                    }
                    if r(4) == 0 {
                        let a = addr(&mut r);
                        x.probes.probing |= bit(a);
                        if r(2) == 0 {
                            x.probes.second |= bit(a);
                        }
                    }
                    if matches!(*x.remote, crate::Remote::Direct(_)) && r(4) == 0 {
                        *x.challenge = Some(crate::path::Challenge {
                            started: (),
                            deadline: (),
                            tag: (),
                            tries: 1 + r(3) as u8,
                            sent_at: (),
                            next_at: (),
                            after_move: r(2) == 0,
                        });
                    }
                    *x.moved = r(6) == 0;
                }
                p
            });
            let waits = (current.is_none() || t.attempt().is_some())
                && t.attempt().is_none_or(|a| !a.payload);
            let x = &mut s.members[m];
            *x = Member {
                tunnel: t,
                facts: crate::tunnel::Facts { initiator, proven },
                young: mask(&mut r),
                heard_since: mask(&mut r),
                accepted: answered_top.max(r(stamp as u64 + 1) as u8),
                sent: 5 + r(3) as u8,
                newest: {
                    let mut w = [(0, 0, 0); 3];
                    for (k, p) in [current, previous, next].into_iter().enumerate() {
                        if let Some(p) = p.filter(|&p| proven & bit(p) != 0) {
                            w[k] = (p, 0, 0);
                        }
                    }
                    w
                },
                epoch: 1,
                unanswered,
                owe: r(2) == 0 && current.is_some(),
                doubted: unanswered && r(4) == 0,
                dead: held != 0 && r(4) == 0,
                key: r(3) != 0,
                wants: r(3) == 0 && waits,
                retransmits: r(2) as u8,
                path,
                // Occasionally seed a stale reflexive address so `Wake::Lighthouse` is due.
                reflexive: if r(6) == 0 { 20 } else { public(m) },
                move_heard: !g.direct || r(3) != 0,
                ups: if g.direct { r(7) as u8 } else { 0 },
                ..*x
            };
            if let Some(a) = x.tunnel.parts_mut().attempt
                && current.is_some_and(|c| proven & bit(c) != 0)
            {
                a.from = current;
            }
            for (e, h) in [current, previous, next].into_iter().enumerate() {
                if let Some(h) = h
                    && r(2) == 0
                {
                    x.newest[e] = (h, r(6) as u8, 0);
                    x.newest[e].2 = u8::from(r(2) == 0);
                }
            }
            if g.wild {
                // Perturb additional fields to cover broader arbitrary states.
                let any = |r: &mut dyn FnMut(u64) -> u64| bit(1 + r(stamp as u64) as u8);
                if r(4) == 0 {
                    x.facts.initiator |= any(&mut r);
                }
                if r(4) == 0 {
                    x.facts.proven |= any(&mut r);
                }
                if r(4) == 0 {
                    x.young |= any(&mut r);
                }
                if r(4) == 0 {
                    x.heard_since |= any(&mut r);
                }
                if r(6) == 0 {
                    x.accepted = r(stamp as u64 + 1) as u8;
                }
                if r(6) == 0
                    && let Some(c) = x.tunnel.parts_mut().confirm
                {
                    c.index = id(&mut r);
                }
                if r(6) == 0
                    && let Some(a) = x.tunnel.parts_mut().attempt
                {
                    a.from = opt(&mut r);
                    a.tries = r(4) as u8;
                }
                if r(6) == 0
                    && let Some(a) = x.tunnel.parts_mut().attempt
                    && let Some(rd) = &mut a.round
                {
                    rd.order = (r(2) == 0).then(|| Order {
                        time: r(stamp as u64 + 1) as u8,
                        initiator: r(2) as u8,
                    });
                }
                if r(6) == 0 {
                    let e = r(3) as usize;
                    let h = id(&mut r);
                    x.newest[e] = (h, r(8) as u8, 0);
                    x.newest[e].2 = u8::from(r(2) == 0);
                }
                if r(6) == 0 {
                    x.sent = r(9) as u8;
                }
            }
            crate::member::order(&mut x.newest);
            let (primary, top) = (x.primary(), x.top());
            let p = x.tunnel.parts_mut();
            (*p.published, *p.published_top) = (primary, top);
            s.started[m] = r(2) as u8;
            s.finale[m] = r(3) == 0;
            // Preserve RNG alignment with previous seeds.
            r(4);
        }
        r(stamp as u64 + 1);
        if g.direct && s.members.iter().all(|x| x.unanswered) {
            s.late = [[false, false], [true, false], [false, true]][(mix64(z2) % 3) as usize];
        }
        for x in &mut s.members {
            x.doubts_key = x.key && mix64(z2).is_multiple_of(2);
        }
        s.flight = [None; FLIGHT];
        let n = r(g.flight_max + 1) as usize;
        for slot in s.flight.iter_mut().take(n) {
            let sess = id(&mut r);
            let inner = match r(7) {
                0 => Inner::CertRequest { round: sess },
                1 => Inner::CertReply { round: sess },
                2 => Inner::Msg1 {
                    stamp: sess,
                    cands: 0,
                },
                3 => Inner::Msg2 {
                    stamp: sess,
                    cands: 0,
                },
                k => Inner::Data {
                    sess,
                    n: r(6) as u8,
                    kind: [Packet::Data, Packet::TestRequest, Packet::TestReply][k as usize - 4],
                    moves: 0,
                    echo: 0,
                    follows: false,
                    ack: u8::from(r(2) == 0),
                    epoch: u8::from(r(2) == 0),
                },
            };
            let (m, o) = if r(2) == 0 { (A, B) } else { (B, A) };
            let small = |r: &mut dyn FnMut(u64) -> u64| r(3) as u16;
            let inner = match (g.direct, inner) {
                (
                    true,
                    Inner::Data {
                        sess,
                        n,
                        kind,
                        ack,
                        epoch,
                        ..
                    },
                ) => Inner::Data {
                    sess,
                    n,
                    kind,
                    moves: small(&mut r),
                    echo: small(&mut r),
                    follows: r(2) == 0,
                    ack,
                    epoch,
                },
                (_, i) => i,
            };
            if g.direct && r(2) == 0 {
                let dst = if r(6) == 0 { 20 } else { public(o) };
                let inner = match r(4) {
                    0 => Inner::Probe {
                        sess,
                        token: crate::path::Token {
                            to: dst,
                            challenge: r(2) == 0,
                        },
                        echo: small(&mut r),
                        ack: u8::from(r(2) == 0),
                    },
                    1 => Inner::Reply {
                        sess,
                        token: crate::path::Token {
                            to: public(m),
                            challenge: r(2) == 0,
                        },
                        echo: small(&mut r),
                        ack: u8::from(r(2) == 0),
                    },
                    _ => inner,
                };
                *slot = Some(Datagram {
                    src: public(m),
                    dst,
                    from: Who::Member(m as u8),
                    msg: Msg::Direct(inner),
                });
                continue;
            }
            *slot = Some(if r(2) == 0 {
                Datagram {
                    src: public(m),
                    dst: crate::net::HUB,
                    from: Who::Member(m as u8),
                    msg: if r(8) == 0 {
                        Msg::Keepalive
                    } else {
                        Msg::Forward(o as u8, inner)
                    },
                }
            } else {
                Datagram {
                    src: crate::net::HUB,
                    dst: public(o),
                    from: Who::Hub,
                    msg: if r(8) == 0 {
                        Msg::Seen(public(o))
                    } else {
                        Msg::Forward(m as u8, inner)
                    },
                }
            });
        }
        s.settle();
        s.members
            .iter()
            .all(|x| x.tunnel.ids_small() && x.path.is_none_or(|p| p.kept()))
            .then_some(s)
    }

    /// Fuzzes `recovery::inconsistent` across chaotic walks (losses, early
    /// timers, restarts) and calm continuations for every scenario.
    #[test]
    #[ignore]
    fn j0_on_walks() {
        use crate::member::Member;
        let chaos: u8 = std::env::var("CHAOS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(6);
        let (mut bad, mut n) = (Vec::new(), 0usize);
        for setup in scenarios() {
            let wild = Setup {
                losses: chaos,
                chaos,
                ..setup
            };
            let fresh: [Member; 2] = State::new(&setup).members;
            for seed in 0..40u64 {
                let mut s = State::new(&wild);
                let mut z = seed ^ 0x5555;
                let mut v = vec![];
                while s.steps < 600 && s.violation.is_none() {
                    let steps = s.steps();
                    if steps.is_empty() {
                        break;
                    }
                    // Restart only when no handshake messages are in flight (`no_stale_msg1`).
                    let r = mix64(&mut z);
                    let handshake = crate::recovery::flying(&s).any(|(_, i, _)| {
                        matches!(i, crate::Inner::Msg1 { .. } | crate::Inner::Msg2 { .. })
                    });
                    if r.is_multiple_of(97) && !handshake {
                        let m = (r >> 8) as usize % 2;
                        s.restart_as(m, fresh[m]);
                    }
                    s.step(steps[(mix64(&mut z) % steps.len() as u64) as usize]);
                    v.push(s.clone());
                }
                let points: Vec<State> = v.iter().step_by(25).cloned().collect();
                for st in points {
                    let mut c = st;
                    (c.losses, c.chaos, c.races) = (0, 0, 0);
                    let mut z = seed ^ 0x777;
                    while c.steps < 2000 {
                        let steps = c.steps();
                        if steps.is_empty() {
                            break;
                        }
                        c.step(steps[(mix64(&mut z) % steps.len() as u64) as usize]);
                        v.push(c.clone());
                    }
                }
                for x in v {
                    if x.stamp > 30 {
                        continue;
                    }
                    n += 1;
                    if let Some(c) = crate::recovery::inconsistent(&x) {
                        bad.push(format!("{} {c}:\n{}", setup.name, describe(&x)));
                    }
                }
            }
        }
        eprintln!("states {n}");
        assert!(
            bad.is_empty(),
            "{} states, the first: {}",
            bad.len(),
            bad[0]
        );
    }
}
