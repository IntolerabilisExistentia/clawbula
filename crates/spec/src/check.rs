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

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::net::{LANS, Nat};
use crate::path::Kept;
use crate::{A, B, Class, FLIGHT, Level, Member, Setup, State, Step, StepDelta};
use clawbula_machines::path as code_path;

/// Maximum peer-triggered roams per member per upset event (plus startup).
pub const ROAMS_PER_EVENT: u8 = 2;

/// Maximum completed handshakes per member per upset event (plus startup).
pub const CALM_HANDSHAKES: u8 = 2;

/// Counts scripted/budgeted upset events that have occurred so far in `s`
/// (excluding `deaths`, which is folded into the path-additive ghost slack).
fn static_events(setup: &Setup, s: &State) -> u8 {
    let rehomes = (0..2).filter(|&m| setup.rehome[m] && !s.rehome[m]).count() as u8;
    let crosses = u8::from(setup.cross.contains(&true) && !s.cross.contains(&true));
    let moved = u8::from(setup.move_to.is_some() && s.move_to.is_none());
    let idled = u8::from(setup.idle && !s.idle);
    let raced = setup.races - s.races;
    let rekeyed = (setup.rekeys[0] - s.rekeys[0]) + (setup.rekeys[1] - s.rekeys[1]);
    let chaos = setup.chaos - s.chaos;
    (setup.losses - s.losses) + rehomes + crosses + moved + idled + raced + rekeyed + chaos
}

/// Passthrough hasher for pre-hashed 128-bit state fingerprints.
#[derive(Default)]
struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
        }
    }

    fn write_u128(&mut self, i: u128) {
        self.0 = i as u64;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Default)]
struct IdentityBuildHasher;

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    fn build_hasher(&self) -> IdentityHasher {
        IdentityHasher(0)
    }
}

/// Fast single-pass 128-bit non-cryptographic hasher (two independent
/// 64-bit FxHash-style lanes) to avoid two SipHash passes per transition.
struct Fast128(u64, u64);

impl Fast128 {
    const K1: u64 = 0x517c_c1b7_2722_0a95;
    const K2: u64 = 0x9e37_79b9_7f4a_7c15;

    fn new() -> Self {
        Self(0x243f_6a88_85a3_08d3, 0x1319_8a2e_0370_7344)
    }

    #[inline]
    fn mix(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(Self::K1);
        self.1 = (self.1.rotate_left(7) ^ v.wrapping_add(Self::K2)).wrapping_mul(Self::K2);
    }

    #[inline]
    fn finish128(self) -> u128 {
        let mut a = self.0;
        a ^= a >> 30;
        a = a.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        a ^= a >> 27;
        a = a.wrapping_mul(0x94d0_49bb_1331_11eb);
        a ^= a >> 31;
        let mut b = self.1;
        b ^= b >> 30;
        b = b.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        b ^= b >> 27;
        b = b.wrapping_mul(0x94d0_49bb_1331_11eb);
        b ^= b >> 31;
        ((a as u128) << 64) | (b as u128)
    }
}

impl Hasher for Fast128 {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for c in chunks {
            self.mix(u64::from_ne_bytes(*c));
        }
        if !rem.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            self.mix(u64::from_ne_bytes(buf) ^ (rem.len() as u64));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

fn fingerprint(s: &State) -> u128 {
    let mut h = Fast128::new();
    s.hash(&mut h);
    h.finish128()
}

/// Worst-case monotone ghost values accumulated along paths to a state.
/// Every property reads at most one independent component of `Ghost`, so
/// component-wise `max` (`join`) on a DAG is exact (no false positives or
/// false negatives).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ghost {
    steps: u16,
    /// Worst-case `roams[m] - ROAMS_PER_EVENT * deaths`.
    chase: [i16; 2],
    /// Worst-case `handshakes[m] - CALM_HANDSHAKES * deaths`.
    storm: [i16; 2],
    /// Worst-case handshake attempts since agreement/upset (`0..=2`).
    recovery: [u8; 2],
    /// Bit 0: any `deaths > 0 || rescues > 0` (when `setup.quick`);
    /// Bit 1: `shook[A]`; Bit 2: `shook[B]` (when checking mixed starts).
    flags: u8,
}

impl Ghost {
    const SLOW: u8 = 1 << 0;
    const SHOOK_A: u8 = 1 << 1;
    const SHOOK_B: u8 = 1 << 2;

    const UNREACHED: Ghost = Ghost {
        steps: 0,
        chase: [i16::MIN / 2; 2],
        storm: [i16::MIN / 2; 2],
        recovery: [0; 2],
        flags: 0,
    };

    fn shook(self, m: usize) -> bool {
        self.flags & [Self::SHOOK_A, Self::SHOOK_B][m] != 0
    }

    /// Component-wise max for topological DP on the DAG.
    fn join(&mut self, other: Ghost) {
        self.steps = self.steps.max(other.steps);
        for m in [A, B] {
            self.chase[m] = self.chase[m].max(other.chase[m]);
            self.storm[m] = self.storm[m].max(other.storm[m]);
            self.recovery[m] = self.recovery[m].max(other.recovery[m]);
        }
        self.flags |= other.flags;
    }
}

#[derive(Clone, Copy)]
struct NodeInfo {
    edge_start: u32,
    edge_len: u16,
    ev_bound: u8,
    flags: u8,
}

impl NodeInfo {
    const TERMINAL: u8 = 1 << 0;
    const QUICK_CHECK: u8 = 1 << 1;
    const HAS_BEST: u8 = 1 << 2;
    const IS_AGREED: u8 = 1 << 3;
}

#[derive(Clone, Copy)]
struct CompactEdge {
    dst: u32,
    packed: u32,
}

impl CompactEdge {
    fn new(dst: u32, step: Step, d: StepDelta) -> Self {
        let mut packed = d.roams[A].min(15) as u32;
        packed |= (d.roams[B].min(15) as u32) << 4;
        packed |= (d.handshakes[A].min(15) as u32) << 8;
        packed |= (d.handshakes[B].min(15) as u32) << 12;
        packed |= (d.deaths.min(15) as u32) << 16;
        packed |= (d.rescues.min(15) as u32) << 20;
        packed |= (u32::from(step.upsets())) << 24;
        packed |= (u32::from(d.started[A])) << 25;
        packed |= (u32::from(d.started[B])) << 26;
        Self { dst, packed }
    }

    fn advance(
        self,
        u: NodeInfo,
        v: NodeInfo,
        g: Ghost,
        quick: bool,
        track_steady: bool,
    ) -> (Ghost, bool) {
        let p = self.packed;
        let roams_a = (p & 0xf) as i16;
        let roams_b = ((p >> 4) & 0xf) as i16;
        let hs_a = ((p >> 8) & 0xf) as i16;
        let hs_b = ((p >> 12) & 0xf) as i16;
        let deaths = ((p >> 16) & 0xf) as i16;
        let rescues = (p >> 20) & 0xf;
        let upsets = (p >> 24) & 1 != 0;
        let started = [(p >> 25) & 1 != 0, (p >> 26) & 1 != 0];

        let mut next = Ghost {
            steps: g.steps.saturating_add(1),
            chase: [
                g.chase[A].saturating_add(roams_a - (ROAMS_PER_EVENT as i16) * deaths),
                g.chase[B].saturating_add(roams_b - (ROAMS_PER_EVENT as i16) * deaths),
            ],
            storm: [
                g.storm[A].saturating_add(hs_a - (CALM_HANDSHAKES as i16) * deaths),
                g.storm[B].saturating_add(hs_b - (CALM_HANDSHAKES as i16) * deaths),
            ],
            recovery: g.recovery,
            flags: if quick && ((g.flags & Ghost::SLOW != 0) || deaths > 0 || rescues > 0) {
                Ghost::SLOW
            } else {
                0
            },
        };
        let mut shaken = false;
        if u.flags & NodeInfo::HAS_BEST != 0 {
            let is = v.flags & NodeInfo::IS_AGREED != 0;
            for m in [A, B] {
                next.recovery[m] = if upsets || is {
                    0
                } else {
                    (g.recovery[m] + u8::from(started[m])).min(2)
                };
                if track_steady {
                    let was = g.shook(m);
                    shaken |= started[m] && was && !upsets;
                    if !upsets && (was || started[m]) {
                        next.flags |= [Ghost::SHOOK_A, Ghost::SHOOK_B][m];
                    }
                }
            }
        } else if track_steady {
            next.flags |= g.flags & (Ghost::SHOOK_A | Ghost::SHOOK_B);
        }
        (next, shaken)
    }
}

fn check_pure_state(setup: &Setup, s: &State) -> Option<&'static str> {
    if s.violation.is_some() {
        return Some("rules kept");
    }
    if !isolated(setup, s) {
        return Some("isolation");
    }
    if !known_remotes(s) {
        return Some("known remotes");
    }
    if let Some(c) = crate::recovery::inconsistent(s) {
        if std::env::var("WHY").is_ok() {
            eprintln!("WHY {c}\n{}", describe(s));
        }
        return Some("invariant");
    }
    None
}

fn check_pure_terminal(setup: &Setup, s: &State) -> Option<&'static str> {
    if !converged(setup, s) {
        return Some("convergence");
    }
    if !agreed(setup, s) {
        return Some("agreement");
    }
    None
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
    for _ in 0..horizon {
        if s.violation.is_some() {
            break;
        }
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
            x.ups = 0;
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

struct Frame {
    id: u32,
    state: State,
    ghost: Ghost,
    via: Option<Step>,
    edges: Vec<(Step, State, StepDelta)>,
    next: usize,
    out_edges: Vec<CompactEdge>,
}

fn format_trace(stack: &[Frame], last: Option<(&State, Step)>) -> String {
    let mut t = String::new();
    for (i, f) in stack.iter().enumerate() {
        t += &describe(&f.state);
        if let Some(next_via) = stack.get(i + 1).and_then(|n| n.via) {
            t += &format!("  -> {next_via:?}\n");
        }
    }
    if let Some((st, step)) = last {
        t += &format!("  -> {step:?}\n");
        t += &describe(st);
    }
    t
}

/// Exact Peled ample-set Partial-Order Reduction for commuting deliveries when
/// datagrams are in flight and no shared fault budgets (`losses`, `chaos`,
/// `races`) remain.
fn por_reduce(setup: &Setup, s: &State, edges: &mut Vec<(Step, State, StepDelta)>) {
    if edges.len() <= 1
        || s.violation.is_some()
        || s.in_flight() == 0
        || s.losses > 0
        || s.chaos > 0
        || s.races > 0
    {
        return;
    }

    // Rule 1: Pure Hub forwarding that does not change `s.hub` and cannot
    // race with any other Hub-bound packet changing `s.hub[other(m)]`.
    if s.in_flight() < FLIGHT
        && let Some(pos) = edges.iter().position(|(step, t, _)| {
            let Step::Deliver(i) = *step else {
                return false;
            };
            let Some(d) = s.flight[i] else {
                return false;
            };
            let (crate::net::HUB, crate::Who::Member(m)) = (d.dst, d.from) else {
                return false;
            };
            let m = m as usize;
            let o = crate::other(m);
            if s.hub[m] != d.src || t.violation.is_some() {
                return false;
            }
            // No other packet in flight to HUB from `o` may change `s.hub[o]`.
            s.flight.iter().flatten().all(|d2| {
                d2.dst != crate::net::HUB
                    || d2.from != crate::Who::Member(o as u8)
                    || d2.src == s.hub[o]
            })
        })
    {
        let chosen = edges.swap_remove(pos);
        edges.clear();
        edges.push(chosen);
        return;
    }

    // Rule 2: Disjoint-member ample set when A and B do not share a NAT router.
    if s.net.lan[A] != 0 && s.net.lan[A] == s.net.lan[B] {
        return;
    }
    let s_in_flight = s.in_flight();
    let s_best = best(setup, s);
    let s_agreed = agreed(setup, s);

    let owner = |step: Step| -> Option<usize> {
        match step {
            Step::Deliver(i) => {
                let d = s.flight[i]?;
                match s.net.ingress(d.src, d.dst) {
                    Some(crate::net::Reach::Member(m)) => Some(m),
                    _ => None,
                }
            }
            Step::Send(m) | Step::Rehome(m) | Step::Deafen(m) | Step::Rekey(m) => Some(m),
            _ => None,
        }
    };

    for m in [A, B] {
        let mut count = 0usize;
        let mut independent = true;
        for &(step, ref t, delta) in edges.iter() {
            if owner(step) != Some(m) {
                continue;
            }
            count += 1;
            if t.violation.is_some()
                || t.stamp != s.stamp
                || t.late != s.late
                || t.members[m].unanswered != s.members[m].unanswered
                || delta.started != [false, false]
                || t.in_flight() > s_in_flight
                || best(setup, t) != s_best
                || agreed(setup, t) != s_agreed
            {
                independent = false;
                break;
            }
        }
        if independent && count > 0 && count < edges.len() {
            edges.retain(|&(step, _, _)| owner(step) == Some(m));
            return;
        }
    }
}

fn make_node_info(setup: &Setup, starts_offset: u8, s: &State, terminal: bool) -> NodeInfo {
    let mut flags = 0u8;
    if terminal {
        flags |= NodeInfo::TERMINAL;
    }
    if setup.quick && s.losses == setup.losses && !s.chaotic {
        flags |= NodeInfo::QUICK_CHECK;
    }
    if best(setup, s).is_some() {
        flags |= NodeInfo::HAS_BEST;
    }
    if agreed(setup, s) {
        flags |= NodeInfo::IS_AGREED;
    }
    NodeInfo {
        edge_start: 0,
        edge_len: 0,
        ev_bound: 1 + static_events(setup, s) + starts_offset,
        flags,
    }
}

/// Two-pass O(V + E) exhaustive checker over the ghost-free behavioral state
/// graph:
/// 1. Single-visit DFS checking pure state/terminal invariants and exact
///    cycle-freedom (`progress`), recording compact edges and DFS postorder.
/// 2. Forward topological DP over the DAG checking exact worst-case monotone
///    ghost bounds (`no chase`, `no storm`, `quick`, `recovery`, `steady`, and
///    `horizon`).
pub fn run(setup: Setup, starts: Vec<State>, horizon: u16, max_states: usize) -> Report {
    let track_steady = !starts.is_empty();
    let starts_offset = u8::from(track_steady);
    let init = if starts.is_empty() {
        vec![State::new(&setup)]
    } else {
        starts
    };
    let mut seen: HashMap<u128, u32, IdentityBuildHasher> =
        HashMap::with_hasher(IdentityBuildHasher);
    let mut nodes: Vec<NodeInfo> = Vec::new();
    let mut on_stack: Vec<bool> = Vec::new();
    let mut all_edges: Vec<CompactEdge> = Vec::new();
    let mut postorder: Vec<u32> = Vec::new();
    let mut roots: Vec<u32> = Vec::new();
    let mut stack: Vec<Frame> = Vec::with_capacity(64);
    let mut pool: Vec<Vec<(Step, State, StepDelta)>> = Vec::new();
    let mut edge_pool: Vec<Vec<CompactEdge>> = Vec::new();
    let mut violations = Vec::new();
    let mut sample_root: Option<State> = None;

    'search: for mut root in init {
        if track_steady && !crate::recovery::roomy(&root) {
            continue;
        }
        root.canonicalize();
        if sample_root.is_none() {
            sample_root = Some(root.clone());
        }
        let key = fingerprint(&root);
        if let Some(&id) = seen.get(&key) {
            roots.push(id);
            continue;
        }
        if max_states > 0 && seen.len() >= max_states {
            break 'search;
        }
        if let Some(prop) = check_pure_state(&setup, &root) {
            violations.push((prop, describe(&root), root));
            break 'search;
        }
        let mut edges = pool.pop().unwrap_or_default();
        root.transitions(&mut edges);
        por_reduce(&setup, &root, &mut edges);
        edges.reverse();
        let id = nodes.len() as u32;
        seen.insert(key, id);
        roots.push(id);
        let terminal = edges.is_empty();
        nodes.push(make_node_info(&setup, starts_offset, &root, terminal));
        if terminal {
            on_stack.push(false);
            postorder.push(id);
            if let Some(prop) = check_pure_terminal(&setup, &root) {
                violations.push((prop, describe(&root), root));
                break 'search;
            }
            pool.push(edges);
            continue;
        }
        on_stack.push(true);
        let out_edges = edge_pool.pop().unwrap_or_default();
        stack.push(Frame {
            id,
            state: root,
            ghost: Ghost::default(),
            via: None,
            edges,
            next: 0,
            out_edges,
        });

        while let Some(top) = stack.last_mut() {
            if top.next >= top.edges.len() {
                let mut f = stack.pop().unwrap();
                let start = all_edges.len() as u32;
                let len = f.out_edges.len() as u16;
                all_edges.extend_from_slice(&f.out_edges);
                nodes[f.id as usize].edge_start = start;
                nodes[f.id as usize].edge_len = len;
                on_stack[f.id as usize] = false;
                postorder.push(f.id);
                f.edges.clear();
                pool.push(f.edges);
                f.out_edges.clear();
                edge_pool.push(f.out_edges);
                continue;
            }
            let idx = top.next;
            top.next += 1;
            let (step, next_state, delta) = {
                let (st, s, d) = &top.edges[idx];
                (*st, s.clone(), *d)
            };
            if track_steady && !crate::recovery::roomy(&next_state) {
                continue;
            }
            let next_info = make_node_info(&setup, starts_offset, &next_state, false);
            let edge = CompactEdge::new(0, step, delta);
            let (next_g, shaken) = edge.advance(
                nodes[top.id as usize],
                next_info,
                top.ghost,
                setup.quick,
                track_steady,
            );
            if shaken {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push(("steady", trace, next_state));
                break 'search;
            }
            if next_g.recovery.iter().any(|&n| n > 1) {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push(("recovery", trace, next_state));
                break 'search;
            }
            let ev = next_info.ev_bound as i16;
            if next_g
                .chase
                .iter()
                .any(|&c| c > (ROAMS_PER_EVENT as i16) * ev)
            {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push(("no chase", trace, next_state));
                break 'search;
            }
            if next_g
                .storm
                .iter()
                .any(|&c| c > (CALM_HANDSHAKES as i16) * ev)
            {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push(("no storm", trace, next_state));
                break 'search;
            }
            let next_key = fingerprint(&next_state);
            if let Some(&dst_id) = seen.get(&next_key) {
                if on_stack[dst_id as usize] {
                    let trace = format_trace(&stack, Some((&next_state, step)));
                    violations.push(("progress", trace, next_state));
                    break 'search;
                }
                top.out_edges.push(CompactEdge::new(dst_id, step, delta));
                continue;
            }
            if max_states > 0 && seen.len() >= max_states {
                break 'search;
            }
            if let Some(prop) = check_pure_state(&setup, &next_state) {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push((prop, trace, next_state));
                break 'search;
            }
            let mut next_edges = pool.pop().unwrap_or_default();
            if next_state.violation.is_none() {
                next_state.transitions(&mut next_edges);
                por_reduce(&setup, &next_state, &mut next_edges);
                next_edges.reverse();
            }
            let dst_id = nodes.len() as u32;
            seen.insert(next_key, dst_id);
            top.out_edges.push(CompactEdge::new(dst_id, step, delta));
            let terminal = next_edges.is_empty();
            let mut info = next_info;
            if terminal {
                info.flags |= NodeInfo::TERMINAL;
            }
            nodes.push(info);
            if terminal {
                on_stack.push(false);
                postorder.push(dst_id);
                if let Some(prop) = check_pure_terminal(&setup, &next_state) {
                    let trace = format_trace(&stack, Some((&next_state, step)));
                    violations.push((prop, trace, next_state));
                    break 'search;
                }
                if (info.flags & NodeInfo::QUICK_CHECK != 0) && (next_g.flags & Ghost::SLOW != 0) {
                    let trace = format_trace(&stack, Some((&next_state, step)));
                    violations.push(("quick", trace, next_state));
                    break 'search;
                }
                pool.push(next_edges);
                continue;
            }
            if next_g.steps >= horizon {
                let trace = format_trace(&stack, Some((&next_state, step)));
                violations.push(("progress", trace, next_state));
                break 'search;
            }
            on_stack.push(true);
            let out_edges = edge_pool.pop().unwrap_or_default();
            stack.push(Frame {
                id: dst_id,
                state: next_state,
                ghost: next_g,
                via: Some(step),
                edges: next_edges,
                next: 0,
                out_edges,
            });
        }
    }

    // Pass 2: exact forward topological DP for additive/monotone ghost bounds.
    if violations.is_empty() && (max_states == 0 || seen.len() < max_states) {
        let mut ghosts = vec![Ghost::UNREACHED; nodes.len()];
        for &r in &roots {
            ghosts[r as usize] = Ghost::default();
        }
        let mut ghost_violation: Option<&'static str> = None;
        'dp: for &u_id in postorder.iter().rev() {
            let u_idx = u_id as usize;
            let u = nodes[u_idx];
            let g = ghosts[u_idx];
            let is_term = u.flags & NodeInfo::TERMINAL != 0;
            if !is_term && g.steps >= horizon {
                ghost_violation = Some("progress");
                break 'dp;
            }
            if g.recovery.iter().any(|&n| n > 1) {
                ghost_violation = Some("recovery");
                break 'dp;
            }
            let ev = u.ev_bound as i16;
            if g.chase.iter().any(|&c| c > (ROAMS_PER_EVENT as i16) * ev) {
                ghost_violation = Some("no chase");
                break 'dp;
            }
            if g.storm.iter().any(|&c| c > (CALM_HANDSHAKES as i16) * ev) {
                ghost_violation = Some("no storm");
                break 'dp;
            }
            if is_term && (u.flags & NodeInfo::QUICK_CHECK != 0) && (g.flags & Ghost::SLOW != 0) {
                ghost_violation = Some("quick");
                break 'dp;
            }
            let start = u.edge_start as usize;
            let end = start + u.edge_len as usize;
            for &e in &all_edges[start..end] {
                let v = nodes[e.dst as usize];
                let (next_g, shaken) = e.advance(u, v, g, setup.quick, track_steady);
                if shaken {
                    ghost_violation = Some("steady");
                    break 'dp;
                }
                ghosts[e.dst as usize].join(next_g);
            }
        }
        if let Some(prop) = ghost_violation {
            let fallback = sample_root.unwrap_or_else(|| State::new(&setup));
            violations.push((
                prop,
                format!("ghost property {prop} violated in DAG DP\n"),
                fallback,
            ));
        }
    }

    Report {
        name: setup.name,
        states: seen.len(),
        violations,
    }
}

#[cfg(test)]
fn checker_threads() -> usize {
    std::env::var("THREADS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1)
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
        let all_scenarios = scenarios();
        let threads = checker_threads().min(all_scenarios.len().max(1));
        let mut missed = Vec::new();
        for m in mutants {
            if only
                .as_deref()
                .is_some_and(|o| !format!("{m:?}").contains(o))
            {
                continue;
            }
            let next = AtomicUsize::new(0);
            let found = AtomicBool::new(false);
            let caught = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..threads)
                    .map(|_| {
                        scope.spawn(|| {
                            while !found.load(Ordering::Relaxed) {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                let Some(&s) = all_scenarios.get(i) else {
                                    break;
                                };
                                let r = run(
                                    Setup {
                                        mutant: Some(m),
                                        ..s
                                    },
                                    Vec::new(),
                                    400,
                                    2_000_000,
                                );
                                if let Some(v) = r.violations.first() {
                                    found.store(true, Ordering::Relaxed);
                                    return Some((r.name, s.leader, v.0));
                                }
                            }
                            None
                        })
                    })
                    .collect();
                handles.into_iter().find_map(|h| h.join().unwrap())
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

    /// Exhaustive check of all scenarios (run via `cargo xtask spec`).
    #[test]
    #[ignore]
    fn scenarios_hold() {
        let horizon = std::env::var("HORIZON")
            .ok()
            .and_then(|h| h.parse().ok())
            .unwrap_or(400);
        let max = std::env::var("MAX_STATES")
            .ok()
            .and_then(|h| h.parse().ok())
            .unwrap_or(0);
        let chaos_env = std::env::var("CHAOS").ok().and_then(|c| c.parse().ok());
        let losses_env = std::env::var("LOSSES").ok().and_then(|c| c.parse().ok());
        let work: Vec<Setup> = scenarios()
            .into_iter()
            .filter(|s| picked(s.name))
            .map(|s| Setup {
                chaos: chaos_env.unwrap_or(s.chaos),
                losses: losses_env.unwrap_or(s.losses),
                ..s
            })
            .collect();
        let next = AtomicUsize::new(0);
        let threads = checker_threads().min(work.len().max(1));
        let bad: Vec<(&'static str, &'static str, &'static str)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local_bad = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(&s) = work.get(i) else {
                                break;
                            };
                            let r = run(s, Vec::new(), horizon, max);
                            let lead = ["A", "B"][s.leader];
                            eprintln!("{} ({lead} leads): {} states", r.name, r.states);
                            for (p, trace, _) in &r.violations {
                                eprintln!("{} ({lead} leads): {p} violated\n{trace}", r.name);
                                local_bad.push((r.name, lead, *p));
                            }
                        }
                        local_bad
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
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
        let losses = env("LOSSES", 2) as u8;
        let chaos = env("CHAOS", 2) as u8;
        let max = env("MAX_STATES", 2_000_000) as usize;
        let explore_on_fail = std::env::var("EXPLORE").is_ok();
        let work: Vec<Setup> = scenarios()
            .into_iter()
            .filter(|s| {
                let lead = ["A", "B"][s.leader];
                picked(s.name) && !leader.as_deref().is_some_and(|l| l != lead)
            })
            .collect();
        let next = AtomicUsize::new(0);
        let threads = checker_threads().min(work.len().max(1));
        let bad: Vec<(&'static str, &'static str, &'static str)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local_bad = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(&s) = work.get(i) else {
                                break;
                            };
                            let lead = ["A", "B"][s.leader];
                            let wild = Setup { losses, chaos, ..s };
                            let starts: Vec<State> = (0..walks)
                                .flat_map(|w| mixed(&s, &walk(&wild, w, 400), points))
                                .collect();
                            let n = starts.len();
                            let r = run(calmed(s), starts, 400, max);
                            eprintln!("{} ({lead} leads): {n} starts, {} states", r.name, r.states);
                            for (p, trace, last) in &r.violations {
                                eprintln!("{} ({lead} leads): {p} violated\n{trace}", r.name);
                                // `EXPLORE=1` runs BFS on calm executions from the violating state.
                                if explore_on_fail {
                                    let v = match super::recovery_search::explore(last, 1_000_000) {
                                        Ok(n) => format!("ok {n}"),
                                        Err((e, how)) => format!("{e}\n{how}"),
                                    };
                                    eprintln!("the calm runs after: {v}");
                                }
                                local_bad.push((r.name, lead, *p));
                            }
                        }
                        local_bad
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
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
        let mut all: Vec<(State, usize, Option<Step>)> = vec![(start.clone(), 0, None)];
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
                for _ in 0..600 {
                    if s.violation.is_some() {
                        break;
                    }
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
                    for _ in 0..2000 {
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
