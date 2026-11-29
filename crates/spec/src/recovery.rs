//! Global pair-and-flight invariants ([`inconsistent`]) that hold across all
//! executions (including packet loss, chaos, and restarts), plus world-level
//! predicates (`best`, `agreed`, `delivers`, `loose`, `hears`, `roomy`,
//! `quiet_calm`) and Kani proofs of [`crate::net::Net`] reachability (`proofs`).

use crate::member::Remote;
use crate::tunnel::Held;

/// Evaluates invariant clauses in order and returns the first failing name
/// (direct calls instead of function-pointer arrays for Kani).
macro_rules! clauses {
    ($($name:literal => $holds:expr,)*) => {{
        $(
            if !$holds {
                return Some($name);
            }
        )*
        None
    }};
}

use crate::net::{HUB, Nat};
use crate::{A, B, Class, Level, State, bit, other};

/// List of global invariants preserved by all transitions (loss, chaos, restarts).
macro_rules! anyway {
    ($then:ident, $l:ident, $s:ident) => {
        $then!(
            "numbered" => numbered($l),
            "net" => net_ok(&$s.net),
            "held facts" => held_facts($l),
            "heard proven" => heard_proven($l),
            "probe heard" => probe_heard($s),
            "follows" => follows($s),
            "ordered" => ordered($s),
            "superseded" => superseded($s),
            "one initiator" => one_initiator($s),
            "proven sent" => proven_sent($l),
            "counted" => counted($l),
            "round unsent" => round_unsent($l),
            "doubted" => doubted($s),
            "idle" => idle($s),
            "published" => published($s),
            "owe current" => owe_current($s),
            "no stale msg1" => no_stale_msg1($l),
            "current confirmed" => current_confirmed($s),
            "tested" => tested($s),
            "newest own" => newest_own($l),
            "crossing" => crossing($l),
            "made once" => made_once($l),
            "previous older" => previous_older($s),
            "tries counted" => tries_counted($s),
            "relay level" => relay_level($l),
            "dead order" => dead_order($s),
        )
    };
}

/// Returns the best path class permitted by both members and the current network.
pub fn best(s: &State) -> Option<Class> {
    let level = s.members[A].level.min(s.members[B].level);
    if level == Level::None {
        return None;
    }
    let crossed = s.net.crossed[A] != s.net.crossed[B];
    let denied = [A, B]
        .into_iter()
        .any(|m| s.members[m].deny & bit(s.net.local(other(m))) != 0);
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

/// Returns whether both members agree on the same active session and send over
/// working remotes (or have no tunnel when isolation forbids one).
pub fn agreed(s: &State) -> bool {
    let (a, b) = (&s.members[A], &s.members[B]);
    match best(s) {
        None => a.top().is_none() && b.top().is_none(),
        Some(_) => {
            a.top().is_some()
                && a.top() == b.top()
                && a.primary() == b.primary()
                && [A, B].into_iter().all(|m| delivers(s, m))
        }
    }
}

/// Returns whether `m`'s remote delivers traffic: symmetric reachability
/// (`State::works`), or unidirectional reachability under [`Nat::Loose`] where
/// asymmetric one-way direct paths carry bidirectional data despite unprovable
/// probes.
pub fn delivers(s: &State, m: usize) -> bool {
    let x = &s.members[m];
    match x.remote() {
        Remote::Direct(a) => {
            let r = Remote::Direct(a);
            x.level == Level::Direct && (s.works(m, r) || loose(&s.net) && s.reaches(m, r))
        }
        r => r == Remote::Relay,
    }
}

/// Returns whether either member sits behind a [`Nat::Loose`] router.
pub fn loose(net: &crate::net::Net) -> bool {
    (0..2).any(|m| net.lan[m] != 0 && net.routers[net.lan[m] as usize - 1].nat == Nat::Loose)
}

/// Structural invariant on [`crate::net::Net`] router tables: mappings belong
/// to members on that LAN, match router NAT type, and have no duplicate keys.
pub fn net_ok(net: &crate::net::Net) -> bool {
    use crate::net::{LANS, MAPS, NO_ADDR};
    if net.lan.iter().any(|&l| l as usize > LANS) {
        return false;
    }
    (0..LANS).all(|r| {
        let router = &net.routers[r];
        let lan = r as u8 + 1;
        (0..MAPS).all(|j| {
            let x = router.maps[j];
            match x.inside {
                None => x.allowed == 0 && x.dst == NO_ADDR,
                Some(i) => {
                    let i = i as usize;
                    let own = i < 2 && net.lan[i] == lan;
                    let shape = x.dst < 32
                        && match router.nat {
                            Nat::Cone => x.dst == NO_ADDR,
                            Nat::Symmetric => x.dst != NO_ADDR && x.allowed & !bit(x.dst) == 0,
                            Nat::Loose => x.dst != NO_ADDR,
                        };
                    let unique = (0..j).all(|k| {
                        let y = router.maps[k];
                        y.inside != x.inside || y.dst != x.dst
                    });
                    own && shape && unique
                }
            }
        })
    })
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::net::Net;

    fn works(net: &Net, m: usize, a: crate::net::Addr) -> bool {
        net.works(m, a)
    }

    /// [`works`] with both directions' NAT mappings already allocated.
    fn established(net: &Net, m: usize, a: crate::net::Addr) -> bool {
        let mut n = *net;
        let Some(src) = n.egress(m, a) else {
            return false;
        };
        let Some(_) = n.egress(other(m), src) else {
            return false;
        };
        let same = (0..crate::net::LANS).all(|r| {
            (0..crate::net::MAPS).all(|j| {
                let (x, y) = (n.routers[r].maps[j], net.routers[r].maps[j]);
                x.inside == y.inside && x.dst == y.dst
            })
        });
        same && works(net, m, a)
    }

    /// Symmetry reduction: `Net` is invariant under swapping members `A <-> B`
    /// and permuting LAN indices `1..=LANS`, so WLOG `m = A`, `lan[A] <= 1`,
    /// and `lan[B] <= lan[A] + 1` (leaving `routers[2]` always empty, and
    /// `routers[1]` empty whenever `lan[B] != 2`, under `net_ok`).
    fn symmetric_net() -> Net {
        let mut net: Net = kani::any();
        kani::assume(net.lan[A] <= 1 && net.lan[B] <= net.lan[A] + 1);
        net.routers[2] = crate::net::Router::new(kani::any());
        if net.lan[B] != 2 {
            net.routers[1] = crate::net::Router::new(kani::any());
        }
        if net.lan[A] == 0 && net.lan[B] == 0 {
            net.routers[0] = crate::net::Router::new(kani::any());
        }
        kani::assume(net_ok(&net));
        net
    }

    fn plain_net() -> Net {
        let net = symmetric_net();
        kani::assume(!net.deaf[A] && !net.deaf[B] && !net.crossed[A] && !net.crossed[B]);
        net
    }

    fn member_index() -> usize {
        if kani::any() { A } else { B }
    }

    fn any_addr() -> crate::net::Addr {
        let a: crate::net::Addr = kani::any();
        kani::assume(a < 32);
        a
    }

    /// A probe to `a` whose reply returns from exact source `a` implies `works`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn proven_works() {
        let mut net = plain_net();
        let m = A;
        let a = any_addr();
        let Some(x) = net.egress(m, a) else { return };
        kani::assume(net.ingress(x, a) == Some(crate::net::Reach::Member(other(m))));
        let Some(back) = net.egress(other(m), x) else {
            return;
        };
        kani::assume(back == a);
        kani::assume(net.ingress(a, x) == Some(crate::net::Reach::Member(m)));
        assert!(works(&net, m, a), "works");
        kani::cover!(true, "a probe reply");
    }

    /// A peer packet from `s` arriving at `m`'s egress source for `s` implies `works`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn heard_works() {
        let mut net = plain_net();
        let m = A;
        let x = any_addr();
        let Some(s) = net.egress(other(m), x) else {
            return;
        };
        kani::assume(net.ingress(s, x) == Some(crate::net::Reach::Member(m)));
        let mut n = net;
        kani::assume(n.egress(m, s) == Some(x));
        assert!(works(&net, m, s), "works");
        kani::cover!(true, "a heard packet");
    }

    /// Proves [`Net::reach_sets`] agrees with [`Net::reaches`] and [`Net::works`]
    /// for every valid network state and address.
    #[kani::proof]
    #[kani::unwind(8)]
    fn reach_sets() {
        let net = symmetric_net();
        let m = A;
        let a = any_addr();
        let (r, w) = net.reach_sets(m);
        assert!(net.reaches(m, a) == (r & bit(a) != 0), "reaches");
        assert!(net.works(m, a) == (w & bit(a) != 0), "works");
        kani::cover!(true, "a net");
    }

    /// An established working path remains established after any additional send.
    #[kani::proof]
    #[kani::unwind(8)]
    fn established_stays() {
        let mut net = plain_net();
        let m = A;
        let a = any_addr();
        kani::assume(established(&net, m, a));
        let i = member_index();
        let d = any_addr();
        let _ = net.egress(i, d);
        assert!(established(&net, m, a), "still established");
        kani::cover!(true, "an established path");
    }

    /// Without multi-homing, loose NAT, deafness, or crossed routes, one-way
    /// delivery implies symmetric reachability (`works`).
    #[kani::proof]
    #[kani::unwind(8)]
    fn delivered_works() {
        let mut net = plain_net();
        let m = A;
        let peer = other(m);
        kani::assume(!net.multi[peer]);
        kani::assume(
            net.lan[peer] == 0 || net.routers[net.lan[peer] as usize - 1].nat != Nat::Loose,
        );
        let a = any_addr();
        let Some(x) = net.egress(m, a) else { return };
        kani::assume(net.ingress(x, a) == Some(crate::net::Reach::Member(other(m))));
        assert!(works(&net, m, a), "works");
        kani::cover!(true, "a delivery");
    }

    /// Swaps members `A <-> B` on an address (`mirror::addr`).
    fn swap_member_addr(a: crate::net::Addr) -> crate::net::Addr {
        if (2..=9).contains(&a) || a == 28 || a == 29 {
            a ^ 1
        } else {
            a
        }
    }

    fn swap_member_set(s: crate::Set) -> crate::Set {
        const LOW: crate::Set = 1 << 2 | 1 << 4 | 1 << 6 | 1 << 8 | 1 << 28;
        const HIGH: crate::Set = LOW << 1;
        (s & !(LOW | HIGH)) | ((s & LOW) << 1) | ((s & HIGH) >> 1)
    }

    fn swap_member_net(net: &Net) -> Net {
        let mut routers = net.routers;
        for r in &mut routers {
            for x in &mut r.maps {
                if let Some(m) = x.inside {
                    x.inside = Some(if m < 2 { 1 - m } else { m });
                }
                x.dst = swap_member_addr(x.dst);
                x.allowed = swap_member_set(x.allowed);
            }
        }
        Net {
            lan: [net.lan[B], net.lan[A]],
            routers,
            multi: [net.multi[B], net.multi[A]],
            rehomed: [net.rehomed[B], net.rehomed[A]],
            crossed: [net.crossed[B], net.crossed[A]],
            deaf: [net.deaf[B], net.deaf[A]],
        }
    }

    /// Swaps LAN indices `l1 <-> l2` (`1..=LANS`) across private and mapped addresses.
    fn swap_lan_addr(a: crate::net::Addr, l1: u8, l2: u8) -> crate::net::Addr {
        if let Some(l) = crate::net::lan_of_private(a) {
            let nl = if l == l1 {
                l2
            } else if l == l2 {
                l1
            } else {
                l
            };
            let m = usize::from((a - 4) % 2);
            crate::net::private(m, nl)
        } else if let Some((l, j)) = crate::net::mapping_of(a) {
            let nl = if l == l1 {
                l2
            } else if l == l2 {
                l1
            } else {
                l
            };
            crate::net::mapped(nl, j)
        } else {
            a
        }
    }

    fn swap_lan_set(s: crate::Set, l1: u8, l2: u8) -> crate::Set {
        // Branchless bit-block swap for adjacent LAN pairs (1<->2 or 2<->3):
        // private bits are 2-wide at 4 + 2*(l-1); mapped bits are 6-wide at 10 + 6*(l-1).
        let (p_shift, m_shift) = if l1 == 1 && l2 == 2 {
            (4u32, 10u32)
        } else {
            (6u32, 16u32)
        };
        let p_lo = 0b11u32 << p_shift;
        let p_hi = p_lo << 2;
        let m_lo = 0x3fu32 << m_shift;
        let m_hi = m_lo << 6;
        (s & !(p_lo | p_hi | m_lo | m_hi))
            | ((s & p_lo) << 2)
            | ((s & p_hi) >> 2)
            | ((s & m_lo) << 6)
            | ((s & m_hi) >> 6)
    }

    fn swap_lan_net(net: &Net, l1: u8, l2: u8) -> Net {
        let map_lan = |l: u8| {
            if l == l1 {
                l2
            } else if l == l2 {
                l1
            } else {
                l
            }
        };
        let mut routers = net.routers;
        routers.swap(usize::from(l1 - 1), usize::from(l2 - 1));
        for r in &mut routers {
            for x in &mut r.maps {
                x.dst = swap_lan_addr(x.dst, l1, l2);
                x.allowed = swap_lan_set(x.allowed, l1, l2);
            }
        }
        Net {
            lan: [map_lan(net.lan[A]), map_lan(net.lan[B])],
            routers,
            ..*net
        }
    }

    fn any_valid_net() -> Net {
        let mut net: Net = kani::any();
        kani::assume(net.lan[A] as usize <= crate::net::LANS);
        kani::assume(net.lan[B] as usize <= crate::net::LANS);
        for r in &mut net.routers {
            for x in &mut r.maps {
                if let Some(m) = x.inside {
                    kani::assume(m < 2);
                }
            }
        }
        net
    }

    /// Verifies that swapping members `A <-> B` is an exact automorphism of
    /// `egress` and `ingress`, validating the `m = A` symmetry reduction in
    /// [`symmetric_net`].
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_member_symmetry() {
        let net = any_valid_net();
        let swapped = swap_member_net(&net);

        let m = member_index();
        let src = any_addr();
        let dst = any_addr();

        let (mut n1, mut n2) = (net, swapped);
        let e1 = n1.egress(m, dst);
        let e2 = n2.egress(other(m), swap_member_addr(dst));
        assert_eq!(e1.map(swap_member_addr), e2, "egress commutes");
        assert!(swap_member_net(&n1) == n2, "egress state commutes");

        let i1 = net.ingress(src, dst).map(|r| match r {
            crate::net::Reach::Hub => crate::net::Reach::Hub,
            crate::net::Reach::Member(k) => crate::net::Reach::Member(other(k)),
        });
        let i2 = swapped.ingress(swap_member_addr(src), swap_member_addr(dst));
        assert_eq!(i1, i2, "ingress commutes");
        kani::cover!(e1.is_some() && i1.is_some(), "delivered");
    }

    fn assert_lan_symmetry(l1: u8, l2: u8) {
        let net = any_valid_net();
        let swapped = swap_lan_net(&net, l1, l2);

        let m = member_index();
        let src = any_addr();
        let dst = any_addr();

        let (mut n1, mut n2) = (net, swapped);
        let e1 = n1.egress(m, dst);
        let e2 = n2.egress(m, swap_lan_addr(dst, l1, l2));
        assert_eq!(e1.map(|a| swap_lan_addr(a, l1, l2)), e2, "egress commutes");
        assert!(swap_lan_net(&n1, l1, l2) == n2, "egress state commutes");

        let i1 = net.ingress(src, dst);
        let i2 = swapped.ingress(swap_lan_addr(src, l1, l2), swap_lan_addr(dst, l1, l2));
        assert_eq!(i1, i2, "ingress commutes");
        kani::cover!(e1.is_some() && i1.is_some(), "delivered");
    }

    /// Verifies that swapping LANs `1 <-> 2` is an exact automorphism of
    /// `egress` and `ingress` (together with `2 <-> 3`, generates all LAN
    /// permutations validating [`symmetric_net`]).
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_12_symmetry() {
        assert_lan_symmetry(1, 2);
    }

    /// Verifies that swapping LANs `2 <-> 3` is an exact automorphism of
    /// `egress` and `ingress`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_23_symmetry() {
        assert_lan_symmetry(2, 3);
    }

    /// Verifies that swapping members `A <-> B` preserves `net_ok` and commutes
    /// with `face`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_member_ok_face_symmetry() {
        let net = any_valid_net();
        let swapped = swap_member_net(&net);
        assert_eq!(net_ok(&net), net_ok(&swapped), "net_ok invariant");
        let m = member_index();
        let dst = any_addr();
        let f1 = net.face(m, dst);
        assert_eq!(
            f1.map(swap_member_addr),
            swapped.face(other(m), swap_member_addr(dst)),
            "face commutes"
        );
        kani::cover!(net_ok(&net) && f1.is_some(), "valid net with face");
    }

    /// Verifies that swapping members `A <-> B` commutes with `reach_sets`.
    /// Fixing `m = A` is exact because `swap_member_net` is an involution
    /// (substituting `swap_member_net(&net)` gives the `m = B` case).
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_member_reach_symmetry() {
        let net = any_valid_net();
        let swapped = swap_member_net(&net);
        let (r1, w1) = net.reach_sets(A);
        let (r2, w2) = swapped.reach_sets(B);
        assert_eq!(
            (swap_member_set(r1), swap_member_set(w1)),
            (r2, w2),
            "reach_sets commutes"
        );
        kani::cover!(r1 != 0 && w1 != 0, "reachable and working addrs");
    }

    fn assert_lan_ok_face_symmetry(l1: u8, l2: u8) {
        let net = any_valid_net();
        let swapped = swap_lan_net(&net, l1, l2);
        assert_eq!(net_ok(&net), net_ok(&swapped), "net_ok invariant");
        let m = member_index();
        let dst = any_addr();
        let f1 = net.face(m, dst);
        assert_eq!(
            f1.map(|a| swap_lan_addr(a, l1, l2)),
            swapped.face(m, swap_lan_addr(dst, l1, l2)),
            "face commutes"
        );
        kani::cover!(net_ok(&net) && f1.is_some(), "valid net with face");
    }

    fn assert_lan_reach_symmetry(l1: u8, l2: u8) {
        let net = any_valid_net();
        let swapped = swap_lan_net(&net, l1, l2);
        // Fixing `m = A` is exact given `net_member_reach_symmetry` (conjugate
        // by `swap_member_net` to obtain `m = B`).
        let (r1, w1) = net.reach_sets(A);
        let (r2, w2) = swapped.reach_sets(A);
        assert_eq!(
            (swap_lan_set(r1, l1, l2), swap_lan_set(w1, l1, l2)),
            (r2, w2),
            "reach_sets commutes"
        );
        kani::cover!(r1 != 0 && w1 != 0, "reachable and working addrs");
    }

    /// Verifies that swapping LANs `1 <-> 2` preserves `net_ok` and commutes
    /// with `face`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_12_ok_face_symmetry() {
        assert_lan_ok_face_symmetry(1, 2);
    }

    /// Verifies that swapping LANs `2 <-> 3` preserves `net_ok` and commutes
    /// with `face`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_23_ok_face_symmetry() {
        assert_lan_ok_face_symmetry(2, 3);
    }

    /// Verifies that swapping LANs `1 <-> 2` commutes with `reach_sets`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_12_reach_symmetry() {
        assert_lan_reach_symmetry(1, 2);
    }

    /// Verifies that swapping LANs `2 <-> 3` commutes with `reach_sets`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn net_lan_23_reach_symmetry() {
        assert_lan_reach_symmetry(2, 3);
    }
}

// ---- what holds whatever happens -----------------------------------------

use crate::{Inner, Msg};

/// All session, round, and handshake IDs are bounded by `s.stamp < 32`.
pub fn numbered(l: &Look) -> bool {
    let s = l.s;
    let max = s.stamp;
    if max >= 32 {
        return false;
    }
    let ok = |i: Option<u8>| i.is_none_or(|i| 1 <= i && i <= max);
    let members = s.members.iter().all(|x| {
        let t = &x.tunnel;
        [
            t.current(),
            t.previous(),
            t.next(),
            t.attempt().and_then(|a| a.round).map(|r| r.index),
            t.attempt().and_then(|a| a.from),
            t.confirm().map(|c| c.index),
        ]
        .into_iter()
        .all(ok)
            && x.accepted <= max
    });
    let flight = l.all(|_, inner, _| match inner {
        Inner::Msg1 { stamp, .. } | Inner::Msg2 { stamp, .. } => stamp <= max,
        Inner::CertRequest { round } | Inner::CertReply { round } => round <= max,
        Inner::Probe { sess, .. }
        | Inner::Reply { sess, .. }
        | Inner::Punch { sess, .. }
        | Inner::Data { sess, .. } => sess <= max,
    });
    members && flight
}

/// Per-session flags (`initiator`, `proven`, `young`) are set only for held
/// sessions; `heard_since` never overlaps an unheld session ID that could be
/// reused.
fn held_facts(l: &Look) -> bool {
    let s = l.s;
    (0..2).all(|m| {
        let x = &s.members[m];
        let gone = !x.tunnel.held();
        let again = 1
            | above(s.stamp)
            | x.tunnel.open_round().map_or(0, bit)
            | l.msg1[other(m)] & above(x.accepted);
        (x.facts.initiator | x.facts.proven | x.young) & gone == 0
            && x.heard_since & gone & again == 0
    })
}

/// Every held session in `heard_since` is proven, and every held session with
/// an in-flight outbound packet is either initiator-owned or proven.
fn heard_proven(l: &Look) -> bool {
    (0..2).all(|m| {
        let x = &l.s.members[m];
        let held = x.tunnel.held();
        x.heard_since & held & !x.facts.proven == 0
            && l.on[m] & held & !(x.facts.initiator | x.facts.proven) == 0
    })
}

/// Path clock consistency: `clock.follows` requires `followed.is_some()`, and
/// followers keep `clock.echo == followed.moves`.
fn follows(s: &State) -> bool {
    s.members.iter().all(|x| {
        x.path.is_none_or(|p| match p.followed() {
            None => !p.clock().follows,
            Some((c, _)) => x.leads || p.clock().echo == c.moves,
        })
    })
}

/// Session and round ordering invariant within each member: `next` is responder-
/// owned and unproven; open rounds are strictly newer than all held sessions;
/// responder sessions are bounded by `accepted` and `next`; initiator `current`
/// is newer than initiator `previous`; responder `current` is newer than any
/// held initiator session; and attempt metadata matches `tries`, `key`, and
/// `from`.
fn ordered(s: &State) -> bool {
    (0..2).all(|m| {
        let x = &s.members[m];
        let t = &x.tunnel;
        let order = |r: crate::tunnel::Round| crate::tunnel::Order {
            time: r.index,
            initiator: m as u8,
        };
        let ours = |i: u8| x.facts.initiator & bit(i) != 0;
        t.next()
            .is_none_or(|n| (x.facts.proven | x.facts.initiator) & bit(n) == 0)
            && t.attempt()
                .and_then(|a| a.round)
                .is_none_or(|r| t.all_held(|i| i < r.index))
            && t.all_held(|i| ours(i) || i <= x.accepted && t.next().is_none_or(|n| i <= n))
            && match (t.current(), t.previous()) {
                (Some(c), Some(p)) => !ours(c) || !ours(p) || c > p,
                _ => true,
            }
            && t.current()
                .is_none_or(|c| ours(c) || t.all_held(|i| !ours(i) || i < c))
            && t.attempt().is_none_or(|a| {
                a.round.is_none_or(|r| {
                    a.tries >= 1 && (r.order.is_none() || x.key && r.order == Some(order(r)))
                }) && (a.round.is_some()
                    || a.tries == 0
                    || x.accepted != 0 && (t.next() == Some(x.accepted) || !t.has(x.accepted)))
                    && a.from.is_none_or(|f| t.next() != Some(f))
            })
    })
}

/// Any attempt coexisting with a proven or initiator-owned `current` must be a
/// rekey of that `current` (`a.from == Some(c)`).
fn superseded(s: &State) -> bool {
    s.members.iter().all(|x| {
        x.tunnel.attempt().is_none_or(|a| {
            x.tunnel.current().is_none_or(|c| {
                (x.facts.proven & bit(c) == 0 || a.from == Some(c))
                    && (x.facts.initiator & bit(c) == 0 || a.from == Some(c))
            })
        })
    })
}

/// For any session held by both members, exactly one is the initiator and the
/// responder's `accepted` is at least that session ID.
fn one_initiator(s: &State) -> bool {
    (0..2).all(|m| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        x.tunnel.all_held(|i| {
            if !y.tunnel.has(i) {
                return true;
            }
            let ours = x.facts.initiator & bit(i) != 0;
            ours != (y.facts.initiator & bit(i) != 0) && (!ours || y.accepted >= i)
        })
    })
}

/// A session the peer has sent on (proven here, in `newest`, or in flight from
/// the peer) cannot be the peer's `next` while the peer also holds a `current`
/// or `previous` session.
fn proven_sent(l: &Look) -> bool {
    let s = l.s;
    let sent_on = |m: usize, i: u8| {
        let x = &s.members[m];
        x.tunnel.next() != Some(i) || x.tunnel.current().is_none() && x.tunnel.previous().is_none()
    };
    (0..2).all(|m| {
        let x = &s.members[m];
        x.tunnel
            .all_held(|i| x.facts.proven & bit(i) == 0 || sent_on(other(m), i))
            && x.newest
                .iter()
                .all(|&(i, _, _)| i == 0 || sent_on(other(m), i))
    }) && (0..2).all(|m| {
        s.members[m]
            .tunnel
            .next()
            .is_none_or(|n| !has(l.on[m], n) || sent_on(m, n))
    })
}

/// Packet counter, `newest` table, epoch ordering, and acknowledgement
/// soundness invariants.
fn counted(l: &Look) -> bool {
    let s = l.s;
    let within = |m: usize, sess: u8, n: u8| {
        let y = &s.members[m];
        !y.tunnel.has(sess) || n <= y.sent
    };
    let seen = (0..2).all(|m| {
        let x = &s.members[m];
        newest_once(x)
            && x.newest.iter().all(|&(i, n, _)| {
                i == 0 || x.tunnel.has(i) && has(x.facts.proven, i) && within(other(m), i, n)
            })
            && (x.level == Level::Direct
                || x.tunnel
                    .all_held(|p| !has(x.facts.proven, p) || x.newest.iter().any(|e| e.0 == p)))
    });
    let flight = l.all(|from, inner, _| match inner {
        Inner::Data { sess, n, .. } => within(from, sess, n),
        _ => true,
    });
    seen && flight && epochs_grow(l) && acks_taken(l)
}

/// Any in-flight packet acknowledging the peer's current epoch on a mutually
/// held session implies its sender recorded that epoch in `newest` (`took`).
fn acks_taken(l: &Look) -> bool {
    let s = l.s;
    let took = [s.took(A), s.took(B)];
    let ok = |m: usize, sess: u8, ack: u8| {
        !s.members[m].tunnel.has(sess)
            || !s.members[other(m)].tunnel.has(sess)
            || !s.current(other(m), ack)
            || has(took[m], sess)
    };
    l.all(|from, inner, _| match inner {
        Inner::Data { sess, ack, .. }
        | Inner::Probe { sess, ack, .. }
        | Inner::Reply { sess, ack, .. }
        | Inner::Punch { sess, ack, .. } => {
            if from == A {
                ok(A, sess, ack)
            } else {
                ok(B, sess, ack)
            }
        }
        _ => true,
    })
}

/// Each session ID appears at most once in `x.newest`.
fn newest_once(x: &crate::member::Member) -> bool {
    let w = &x.newest;
    (w[0].0 == 0 || w[0].0 != w[1].0 && w[0].0 != w[2].0) && (w[1].0 == 0 || w[1].0 != w[2].0)
}

/// Data packets in a member's current epoch have strictly greater packet
/// counters than non-current-epoch packets on held sessions, and are <= `sent`.
fn epochs_grow(l: &Look) -> bool {
    let s = l.s;
    let top = |m: usize| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        let mut t = l.old[m];
        for &(i, k, f) in &y.newest {
            if i != 0 && i < 32 && x.tunnel.has(i) && !s.current(m, f) && k > t {
                t = k;
            }
        }
        t
    };
    let tops = [top(A), top(B)];
    let newer = |m: usize, n: u8, e: u8| !s.current(m, e) || n > tops[m] && n <= s.members[m].sent;
    (0..2).all(|m| {
        let x = &s.members[m];
        tops[m] <= x.sent
            && (l.since[m] & x.tunnel.held() == 0 || tops[m] < x.sent)
            && s.members[other(m)]
                .newest
                .iter()
                .all(|&(i, k, f)| i == 0 || newer(m, k, f))
    }) && l.all(|from, inner, _| match inner {
        // Explicit branch on `A`/`B` avoids variable-index member reads in Kani.
        Inner::Data { n, epoch, .. } => {
            if from == A {
                newer(A, n, epoch)
            } else {
                newer(B, n, epoch)
            }
        }
        _ => true,
    })
}

/// No session packets exist for an open round, and certificate-request rounds
/// (without `order`) have no `Msg1`, `Msg2`, or peer session.
fn round_unsent(l: &Look) -> bool {
    let s = l.s;
    let flight = (0..2).all(|m| {
        let t = &s.members[m].tunnel;
        t.open_round().is_none_or(|r| !has(l.on[m], r))
            && t.attempt()
                .and_then(|a| a.round)
                .is_none_or(|r| r.order.is_some() || !has(l.msg1[m], r.index))
    });
    let seen = (0..2).all(|m| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        x.tunnel.open_round().is_none_or(|r| {
            y.newest.iter().all(|&(i, _, _)| i != r)
                && (y.facts.proven & bit(r) == 0 || !y.tunnel.has(r))
        }) && x.tunnel.attempt().and_then(|a| a.round).is_none_or(|r| {
            r.order.is_some() || !y.tunnel.has(r.index) && !has(l.msg2[other(m)], r.index)
        })
    });
    flight && seen
}

fn doubted(s: &State) -> bool {
    s.members.iter().all(|x| !x.doubted || x.unanswered)
}

/// Path state exists iff at least one session is held; peer timers are clear
/// when no sessions are held.
fn idle(s: &State) -> bool {
    s.members.iter().all(|x| {
        if x.tunnel.first_held().is_some() {
            x.path.is_some()
        } else {
            x.path.is_none() && !x.unanswered && !x.owe && !x.doubted && !x.dead
        }
    })
}

/// Published primary/top pointers always match `primary()` and `top()`.
fn published(s: &State) -> bool {
    s.members
        .iter()
        .all(|x| x.tunnel.published() == x.primary() && x.tunnel.published_top() == x.top())
}

/// `owe` requires a `current` session, no waiting data is ready to send, and
/// waiting data is not duplicated in both `wants` and `attempt.payload`.
fn owe_current(s: &State) -> bool {
    s.members.iter().all(|x| {
        (!x.owe || x.tunnel.current().is_some())
            && x.ready().is_none()
            && !(x.wants && x.tunnel.attempt().is_some_and(|a| a.payload))
    })
}

/// No in-flight `Msg1` for a completed/answered session exceeds the peer's
/// `accepted`, and no in-flight `Msg2` exceeds its sender's `accepted`
/// (assumes restarts outlast handshake message lifetime).
fn no_stale_msg1(l: &Look) -> bool {
    let s = l.s;
    let answer = |m: usize| l.msg2[other(m)] | l.on[A] | l.on[B];
    (0..2).all(|m| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        l.msg1[m] & (x.tunnel.held() | answer(m)) & above(y.accepted) == 0
            && l.msg2[m] & above(x.accepted) == 0
    })
}

/// An initiator-owned `current` session is at least as new as any session its
/// member has in-flight packets on or the peer has proven.
fn newest_own(l: &Look) -> bool {
    let s = l.s;
    (0..2).all(|m| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        x.tunnel.current().is_none_or(|c| {
            x.facts.initiator & bit(c) == 0
                || l.on[m] >> c >> 1 == 0
                    && y.tunnel
                        .all_held(|p| p <= c || y.facts.proven & bit(p) == 0)
        })
    })
}

/// Cross-member ordering invariant for open rounds, rekey sources, and pending
/// `next` sessions during crossing handshakes.
fn crossing(l: &Look) -> bool {
    let s = l.s;
    (0..2).all(|m| {
        let (x, y) = (&s.members[m], &s.members[other(m)]);
        let ours = |i: u8| x.facts.initiator & bit(i) != 0;
        let sent = |q: u8| y.facts.proven & bit(q) != 0 || has(l.on[m], q);
        let theirs = |q: u8| has(l.on[other(m)], q);
        x.tunnel.open_round().is_none_or(|r| {
            made(l, m) & !bit(r) < bit(r)
                && x.accepted < r
                && l.on[m] >> r == 0
                && y.tunnel
                    .all_held(|q| q < r || !sent(q) && y.facts.initiator & bit(q) == 0)
        }) && x
            .tunnel
            .attempt()
            .and_then(|a| a.from)
            .is_none_or(|f| made(l, other(m)) & bit(f) == 0 || f <= x.accepted)
            && y.tunnel.next().is_none_or(|p| {
                y.tunnel
                    .all_held(|q| y.facts.initiator & bit(q) == 0 || q < p)
                    || !ours(p) && !has(l.on[m], p)
            })
            && x.tunnel.all_held(|p| {
                !ours(p)
                    || y.tunnel.next() != Some(p)
                    || x.tunnel.all_held(|q| {
                        ours(q)
                            || q < p
                            || x.facts.proven & bit(q) == 0
                                && !theirs(q)
                                && !(y.tunnel.has(q) && y.facts.initiator & bit(q) != 0)
                    })
            })
    })
}

/// Bitset of session/round IDs initiated by member `m` visible in the state.
fn made(l: &Look, m: usize) -> crate::Set {
    let s = l.s;
    let (x, y) = (&s.members[m], &s.members[other(m)]);
    let mut set: crate::Set = 0;
    let mut k = 0;
    while k < 3 {
        let (i, j) = match k {
            0 => (x.tunnel.current(), y.tunnel.current()),
            1 => (x.tunnel.previous(), y.tunnel.previous()),
            _ => (x.tunnel.next(), y.tunnel.next()),
        };
        if let Some(i) = i
            && x.facts.initiator & bit(i) != 0
        {
            set |= bit(i);
        }
        if let Some(j) = j
            && y.facts.initiator & bit(j) == 0
        {
            set |= bit(j);
        }
        k += 1;
    }
    if let Some(r) = x.tunnel.attempt().and_then(|a| a.round) {
        set |= bit(r.index);
    }
    if y.accepted != 0 {
        set |= bit(y.accepted);
    }
    set | l.msg1[m] | l.msg2[other(m)]
}

/// A young `previous` session alongside an initiator-owned `current` must be
/// older than `current`.
fn previous_older(s: &State) -> bool {
    s.members.iter().all(|x| {
        let t = &x.tunnel;
        match (t.current(), t.previous()) {
            (Some(c), Some(p)) => x.facts.initiator & bit(c) == 0 || x.young & bit(p) == 0 || p < c,
            _ => true,
        }
    })
}

/// `attempt.rekey` matches `attempt.from.is_some()`, and rekey tries do not
/// exceed the stamps elapsed since `from`.
fn tries_counted(s: &State) -> bool {
    s.members.iter().all(|x| {
        x.tunnel.attempt().is_none_or(|a| {
            a.rekey == a.from.is_some()
                && a.from
                    .is_none_or(|f| u16::from(f) + u16::from(a.tries) <= u16::from(s.stamp))
        })
    })
}

/// No session/round ID is attributed to both members.
fn made_once(l: &Look) -> bool {
    made(l, A) & made(l, B) == 0
}

/// Confirmation test requests target only an unproven initiator-owned `current`
/// (with `left < CONFIRM_TRIES`), and a `previous` without `current` must be a
/// displaced unproven responder session.
fn tested(s: &State) -> bool {
    s.members.iter().all(|x| {
        let t = &x.tunnel;
        t.confirm().is_none_or(|c| {
            t.current() == Some(c.index)
                && x.facts.initiator & bit(c.index) != 0
                && x.facts.proven & bit(c.index) == 0
                && c.left < clawbula_machines::tunnel::CONFIRM_TRIES
        }) && (t.current().is_some()
            || t.previous()
                .is_none_or(|p| (x.facts.initiator | x.facts.proven) & bit(p) == 0))
    })
}

/// Any `current` session is either initiator-owned or proven.
fn current_confirmed(s: &State) -> bool {
    s.members.iter().all(|x| {
        x.tunnel
            .current()
            .is_none_or(|c| (x.facts.initiator | x.facts.proven) & bit(c) != 0)
    })
}

/// At most one member's dead-peer timer can be ordered behind the other's.
pub(crate) fn dead_order(s: &State) -> bool {
    !(s.late[A] && s.late[B])
}

/// Members below `Level::Direct` maintain no direct paths, probes, candidates,
/// or non-zero path moves.
fn relay_level(l: &Look) -> bool {
    let s = l.s;
    let below = |m: usize| s.members[m].level != Level::Direct;
    let packets = l.all(|m, i, _| match i {
        Inner::Data { moves, echo, .. } => {
            (moves == 0 || !below(m)) && (echo == 0 || !below(m) || !below(other(m)))
        }
        _ => true,
    });
    packets
        && (0..2).all(|m| {
            let x = &s.members[m];
            x.level == Level::Direct
                || (x.move_heard
                    && l.tests[m] & x.tunnel.held() & !x.facts.initiator == 0
                    && x.answered_cands == 0
                    && (x.tunnel.current().is_some() || !x.unanswered)
                    && x.path.is_none_or(|p| {
                        let sets = [
                            p.paths().proofs,
                            p.paths().reflexive,
                            p.paths().failing,
                            p.paths().retry,
                            p.probes().probing,
                            p.probes().second,
                            p.probes().third,
                            p.probes().after,
                            p.probes().renewed,
                            p.peer(),
                        ];
                        p.clock().moves == 0
                            && (p.clock().echo == 0 || !below(other(m)))
                            && p.followed()
                                .is_none_or(|(c, _)| c.moves == 0 || !below(other(m)))
                            && p.remote() == Remote::Relay
                            && sets.iter().all(|&s| s == 0)
                            && p.challenge().is_none()
                            && p.remembered() == [None, None]
                    }))
        })
}

/// A member holding `sess` only has a direct `Reply` to `dst` in flight if it
/// has already heard direct traffic from `dst`, and only has a direct `Probe`
/// to `dst` in flight if `dst` is known (heard, configured, or in `path`'s
/// peer/reflexive sets).
fn probe_heard(s: &State) -> bool {
    s.flight.iter().flatten().all(|d| match (d.from, d.msg) {
        (crate::Who::Member(m), Msg::Direct(Inner::Reply { sess, .. })) => {
            let x = &s.members[usize::from(m)];
            !x.tunnel.has(sess) || x.heard & bit(d.dst) != 0
        }
        (crate::Who::Member(m), Msg::Direct(Inner::Probe { sess, .. })) => {
            let x = &s.members[usize::from(m)];
            let known = x.heard
                | bit(x.configured)
                | x.path
                    .map_or(0, |p| p.peer() | p.paths().reflexive | p.probes().probing);
            !x.tunnel.has(sess) || known & bit(d.dst) != 0
        }
        _ => true,
    })
}

/// Returns the first failing global invariant clause name, if any.
pub fn inconsistent(s: &State) -> Option<&'static str> {
    inconsistent_in(&Look::new(s))
}

fn inconsistent_in(l: &Look) -> Option<&'static str> {
    let s = l.s;
    anyway!(clauses, l, s)
}

/// Iterates over end-to-end messages in flight as `(sender, inner, to_hub)`.
pub fn flying(s: &State) -> Ends<'_> {
    Ends { s, at: 0 }
}

/// Precomputed bitset summaries of in-flight messages per sender.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sums {
    on: [crate::Set; 2],
    since: [crate::Set; 2],
    tests: [crate::Set; 2],
    msg1: [crate::Set; 2],
    msg2: [crate::Set; 2],
    /// Maximum packet counter on held sessions not in the sender's current epoch.
    old: [u8; 2],
}

impl Sums {
    fn add(&mut self, s: &State, at: &Members, d: crate::Datagram) {
        use clawbula_machines::node::Packet;
        let b = |i: u8| if i < 32 { bit(i) } else { 0 };
        let Some((m, i, _)) = end_of(Some(d)) else {
            return;
        };
        match i {
            Inner::Msg1 { stamp, .. } => self.msg1[m] |= b(stamp),
            Inner::Msg2 { stamp, .. } => self.msg2[m] |= b(stamp),
            Inner::Data {
                sess,
                n,
                kind,
                epoch,
                ..
            } => {
                self.on[m] |= b(sess);
                let since = at.epoch[m] == Some(epoch);
                if !since && at.held[m] & b(sess) != 0 {
                    self.old[m] = self.old[m].max(n);
                }
                if since && arrives_at(s, at, &d, m) {
                    self.since[m] |= b(sess);
                }
                if matches!(kind, Packet::TestRequest) {
                    self.tests[m] |= b(sess);
                }
            }
            Inner::Probe { sess, .. } | Inner::Reply { sess, .. } | Inner::Punch { sess, .. } => {
                self.on[m] |= b(sess)
            }
            _ => {}
        }
    }
}

/// Cached per-member facts computed once per [`Look`] construction.
struct Members {
    epoch: [Option<u8>; 2],
    held: [crate::Set; 2],
    hub: [bool; 2],
}

impl Members {
    fn of(s: &State) -> Members {
        Members {
            epoch: [A, B].map(|m| {
                let x = &s.members[m];
                x.awaits_answer().then_some(x.epoch)
            }),
            held: [A, B].map(|m| s.members[m].tunnel.held()),
            hub: [A, B].map(|m| s.net.ingress(HUB, s.hub[m]) == Some(crate::net::Reach::Member(m))),
        }
    }
}

fn arrives_at(s: &State, at: &Members, d: &crate::Datagram, m: usize) -> bool {
    let peer = Some(crate::net::Reach::Member(other(m)));
    match (d.from, d.msg) {
        (crate::Who::Member(_), Msg::Forward(_, i)) => {
            (echo_of(i).is_none() || s.relay) && at.hub[other(m)]
        }
        _ => s.net.ingress(d.src, d.dst) == peer,
    }
}

/// Single-pass view of `flight` and its [`Sums`] shared by invariant clauses.
pub struct Look<'a> {
    pub s: &'a State,
    ends: [Option<(usize, Inner, bool)>; crate::FLIGHT],
    sums: Sums,
}

impl std::ops::Deref for Look<'_> {
    type Target = Sums;

    fn deref(&self) -> &Sums {
        &self.sums
    }
}

impl<'a> Look<'a> {
    pub fn new(s: &'a State) -> Look<'a> {
        let mut l = Look {
            s,
            ends: [None; crate::FLIGHT],
            sums: Sums::default(),
        };
        let at = Members::of(s);
        let mut k = 0;
        while k < crate::FLIGHT {
            if let Some(d) = s.flight[k] {
                l.ends[k] = end_of(Some(d));
                l.sums.add(s, &at, d);
            }
            k += 1;
        }
        l
    }

    fn all(&self, f: impl Fn(usize, Inner, bool) -> bool) -> bool {
        let mut k = 0;
        while k < crate::FLIGHT {
            if let Some((m, i, h)) = self.ends[k]
                && !f(m, i, h)
            {
                return false;
            }
            k += 1;
        }
        true
    }
}

fn echo_of(i: Inner) -> Option<(u8, u16)> {
    match i {
        Inner::Data { sess, echo, .. }
        | Inner::Probe { sess, echo, .. }
        | Inner::Reply { sess, echo, .. }
        | Inner::Punch { sess, echo, .. } => Some((sess, echo)),
        _ => None,
    }
}

fn has(set: crate::Set, i: u8) -> bool {
    i < 32 && set & bit(i) != 0
}

fn above(i: u8) -> crate::Set {
    if i < 31 { !0 << (i + 1) } else { 0 }
}

// Plain match avoids `Option::map`/`?` overhead in Kani.
#[allow(clippy::question_mark)]
fn end_of(d: Option<crate::Datagram>) -> Option<(usize, Inner, bool)> {
    let Some(d) = d else {
        return None;
    };
    match (d.from, d.msg) {
        (crate::Who::Member(m), Msg::Forward(_, i)) => Some((usize::from(m), i, true)),
        (crate::Who::Member(m), Msg::Direct(i)) => Some((usize::from(m), i, false)),
        (crate::Who::Hub, Msg::Forward(m, i)) => Some((usize::from(m), i, false)),
        _ => None,
    }
}

#[derive(Clone)]
pub struct Ends<'a> {
    s: &'a State,
    at: usize,
}

impl Iterator for Ends<'_> {
    type Item = (usize, Inner, bool);

    fn next(&mut self) -> Option<Self::Item> {
        while self.at < crate::FLIGHT {
            let d = self.s.flight[self.at];
            self.at += 1;
            let Some(d) = d else { continue };
            match (d.from, d.msg) {
                (crate::Who::Member(m), Msg::Forward(_, i)) => {
                    return Some((usize::from(m), i, true));
                }
                (crate::Who::Member(m), Msg::Direct(i)) => return Some((usize::from(m), i, false)),
                (crate::Who::Hub, Msg::Forward(m, i)) => return Some((usize::from(m), i, false)),
                _ => {}
            }
        }
        None
    }
}

// ---- the world ----------------------------------------------------------

/// Returns whether direct-capable members are not deaf to direct packets.
pub fn hears(s: &State) -> bool {
    !s.net.deaf.contains(&true) || s.members.iter().all(|x| x.level != Level::Direct)
}

/// Checks that the state stays within model capacity bounds: at least one free
/// mapping slot per router and packet-counter headroom below `u8::MAX`.
pub fn roomy(s: &State) -> bool {
    s.net
        .routers
        .iter()
        .all(|r| r.maps.iter().any(|x| x.inside.is_none()))
        && s.members
            .iter()
            .all(|x| x.sent < u8::MAX - crate::member::OUT as u8)
}

/// Returns whether nothing is in flight and no fast or slow timers are due.
pub fn quiet_calm(s: &State) -> bool {
    let fast = |m: usize| s.fast_due(m) || s.timer_start(m);
    s.in_flight() == 0 && !fast(A) && !fast(B) && (0..2).all(|m| s.slow_wakes(m).next().is_none())
}
