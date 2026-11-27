//! Scenarios for the path model, accepted threat-model risks, and mutants that
//! must be caught.

use std::time::Duration;

use super::{A, B, BOTH, Class, Config, Move, Mutant, PathCfg};
use crate::Cfg;

fn path(class: [Class; 2]) -> PathCfg {
    PathCfg {
        class,
        up: [true, true],
        known: [true, true],
        nat: [false, false],
        open: true,
        v6: false,
        denied: [false, false],
    }
}

/// Public path with filtering NATs on both sides; NAT pinholes start open when
/// `open` is true.
fn natted(open: bool) -> PathCfg {
    PathCfg {
        nat: [true, true],
        open,
        ..path([Class::Public, Class::Public])
    }
}

/// Path that starts down and unknown to both sides until a move brings it up.
fn unknown(p: PathCfg) -> PathCfg {
    PathCfg {
        up: [false, false],
        known: [false, false],
        ..p
    }
}

/// A LAN (path 0, on-link for both) and a public path (path 1); the tunnel
/// starts on the public path and should promote to the LAN.
pub fn promote_lan() -> Config {
    Config {
        name: "promote_lan",
        paths: vec![
            path([Class::OnLink, Class::OnLink]),
            path([Class::Public, Class::Public]),
        ],
        start: [Some(1), Some(1)],
        hub: [false, false],
        leader: A,
        injector: None,
        races: 0,
        losses: 0,
        punch_losses: 0,
        quick: false,
        sends: [1, 1],
        toggles: Vec::new(),
        moves: Vec::new(),
        relay: false,
        isolated: [false, false],
        public: [None, None],
        idles: 0,
        torn: 0,
        liar: None,
        lies: 0,
        timely: true,
        delay: Duration::ZERO,
        horizon: Duration::from_secs(60),
        mutants: Vec::new(),
    }
}

/// Like [`promote_lan`], with one arbitrary packet drop.
pub fn promote_lan_lossy() -> Config {
    Config {
        name: "promote_lan_lossy",
        losses: 1,
        ..promote_lan()
    }
}

/// Like [`promote_lan`], with `b` acting as a hub (no probing rounds of its
/// own) so `a`'s rounds drive promotion for both sides.
pub fn promote_hub() -> Config {
    Config {
        name: "promote_hub",
        hub: [false, true],
        ..promote_lan()
    }
}

/// Starting state for a roaming chase: both sides begin on different working
/// paths.
pub fn chase() -> Config {
    Config {
        name: "chase",
        start: [Some(0), Some(1)],
        ..promote_lan()
    }
}

/// Three paths: LAN (0), routed private (1), and public (2). Both sides start
/// on the public path and probe concurrently until both converge on the LAN.
/// Limited to one send per side to keep exhaustive search tractable (~7M states
/// vs. >150M with two sends); in-flight packets on abandoned paths are covered
/// by [`chase`].
pub fn crossing() -> Config {
    Config {
        name: "crossing",
        paths: vec![
            path([Class::OnLink, Class::OnLink]),
            path([Class::Private, Class::Private]),
            path([Class::Public, Class::Public]),
        ],
        start: [Some(2), Some(2)],
        ..promote_lan()
    }
}

/// Two paths with symmetric inverted classes (`Private`/`Public` vs.
/// `Public`/`Private`), starting on different paths; both sides must settle on
/// the leader's private path.
pub fn tie() -> Config {
    Config {
        name: "tie",
        paths: vec![
            path([Class::Private, Class::Public]),
            path([Class::Public, Class::Private]),
        ],
        start: [Some(0), Some(1)],
        ..promote_lan()
    }
}

/// Public path (1), a routed private path known only to `a` (2), and a LAN (0)
/// that comes up mid-run.
pub fn e2e_promote() -> Config {
    let mut lan = path([Class::OnLink, Class::OnLink]);
    lan.up = [false, false];
    let mut st = path([Class::Private, Class::Public]);
    st.known = [true, false];
    Config {
        name: "e2e_promote",
        paths: vec![lan, path([Class::Public, Class::Public]), st],
        start: [Some(1), Some(1)],
        toggles: vec![(0, BOTH)],
        ..promote_lan()
    }
}

/// Public path (0) and a routed private path (1) known only to `a`. `a`'s
/// probe triggers a check on `b`, teaching `b` the path so both promote.
pub fn one_sided() -> Config {
    let mut st = path([Class::Private, Class::Public]);
    st.known = [true, false];
    Config {
        name: "one_sided",
        paths: vec![path([Class::Public, Class::Public]), st],
        start: [Some(0), Some(0)],
        ..promote_lan()
    }
}

/// Like [`one_sided`], with `a` sending twice so its second packet can cross
/// `b`'s reply on the old path, exercising the path-clock echo rule.
pub fn one_sided_busy() -> Config {
    Config {
        name: "one_sided_busy",
        sends: [2, 1],
        ..one_sided()
    }
}

/// Starts on the public path while the LAN comes up during active traffic.
pub fn lan_opens() -> Config {
    let mut lan = path([Class::OnLink, Class::OnLink]);
    lan.up = [false, false];
    Config {
        name: "lan_opens",
        paths: vec![lan, path([Class::Public, Class::Public])],
        toggles: vec![(0, BOTH)],
        ..promote_lan()
    }
}

/// Starts on the LAN, which fails in the `a -> b` direction only while the
/// public path remains healthy.
pub fn one_way() -> Config {
    Config {
        name: "one_way",
        start: [Some(0), Some(0)],
        toggles: vec![(0, A)],
        ..promote_lan()
    }
}

/// `a` leaves the home LAN for another network and sees a network change: both
/// home paths (0, 1) fail, and `b`'s public address becomes reachable over a
/// new path (2) that `b` observes as a new address for `a`.
pub fn leave_lan() -> Config {
    Config {
        name: "leave_lan",
        paths: vec![
            path([Class::OnLink, Class::OnLink]),
            path([Class::Public, Class::Public]),
            unknown(path([Class::Public, Class::Public])),
        ],
        start: [Some(0), Some(0)],
        moves: vec![Move {
            side: A,
            gone: vec![0, 1],
            alias: Some((1, 2)),
            seen: true,
        }],
        ..promote_lan()
    }
}

/// Like [`leave_lan`], but `a` receives no network change event and must
/// recover through liveness detection alone.
pub fn leave_lan_unseen() -> Config {
    let mut c = leave_lan();
    c.name = "leave_lan_unseen";
    c.moves[0].seen = false;
    c
}

/// Unnoticed NAT rebind for `a`: `a`'s outbound traffic shifts to a new source
/// address (1) while `b`'s packets to the old address (0) are dropped.
pub fn rebind() -> Config {
    Config {
        name: "rebind",
        paths: vec![
            path([Class::Public, Class::Public]),
            unknown(path([Class::Public, Class::Public])),
        ],
        start: [Some(0), Some(0)],
        moves: vec![Move {
            side: A,
            gone: vec![0],
            alias: Some((0, 1)),
            seen: false,
        }],
        ..promote_lan()
    }
}

/// Like [`rebind`], but follower `b` rebinds and leader `a` follows.
pub fn rebind_follower() -> Config {
    Config {
        name: "rebind_follower",
        moves: vec![Move {
            side: B,
            gone: vec![0],
            alias: Some((0, 1)),
            seen: false,
        }],
        ..rebind()
    }
}

/// Both sides sit behind filtering NATs on a public path, idle past NAT
/// timeouts, and then resume: `a` sends a punch request through the lighthouse
/// to reopen pinholes without path death. `b` sends once after idle to keep
/// exhaustive search tractable (~23M states vs. >150M with two sends).
pub fn idle_resume() -> Config {
    Config {
        name: "idle_resume",
        paths: vec![natted(true)],
        start: [Some(0), Some(0)],
        public: [Some(0), Some(0)],
        quick: true,
        idles: 1,
        sends: [2, 1],
        horizon: Duration::from_secs(90),
        ..promote_lan()
    }
}

/// Both sides behind filtering NATs; `b` moves to a new network and notifies
/// `a` via punch request so `a` punches toward `b`'s new address.
pub fn nat_move() -> Config {
    Config {
        name: "nat_move",
        paths: vec![natted(true), unknown(natted(false))],
        start: [Some(0), Some(0)],
        public: [Some(0), Some(0)],
        quick: true,
        moves: vec![Move {
            side: B,
            gone: vec![0],
            alias: Some((0, 1)),
            seen: true,
        }],
        ..promote_lan()
    }
}

/// Like [`nat_move`], with one lost punch request so `a`'s NAT does not learn
/// `b`'s new address from it.
pub fn nat_move_lost_punch() -> Config {
    Config {
        name: "nat_move_lost_punch",
        punch_losses: 1,
        ..nat_move()
    }
}

/// Both sides behind filtering NATs rebind simultaneously without noticing:
/// neither punches, so the old path dies and a rehandshake discovers the new
/// addresses.
pub fn cross_move_unseen() -> Config {
    Config {
        name: "cross_move_unseen",
        paths: vec![natted(true), unknown(natted(false)), unknown(natted(false))],
        moves: vec![
            Move {
                side: A,
                gone: vec![0],
                alias: Some((0, 1)),
                seen: false,
            },
            Move {
                side: B,
                gone: vec![0],
                alias: Some((0, 2)),
                seen: false,
            },
        ],
        quick: false,
        ..nat_move()
    }
}

/// Like [`idle_resume`], with one lost punch request.
pub fn idle_resume_lost_punch() -> Config {
    Config {
        name: "idle_resume_lost_punch",
        punch_losses: 1,
        ..idle_resume()
    }
}

/// The only direct path fails in both directions while a relay is available;
/// both sides fall back to the relay.
pub fn relay_fallback() -> Config {
    Config {
        name: "relay_fallback",
        paths: vec![path([Class::Public, Class::Public])],
        relay: true,
        start: [Some(0), Some(0)],
        toggles: vec![(0, BOTH)],
        ..promote_lan()
    }
}

/// Starts on the relay while a NAT-filtered direct path has closed pinholes;
/// promotion sends a punch request and transitions both sides to direct.
pub fn promote_relay() -> Config {
    Config {
        name: "promote_relay",
        paths: vec![natted(false)],
        relay: true,
        start: [None, None],
        public: [Some(0), Some(0)],
        ..promote_lan()
    }
}

/// Like [`promote_lan`], except `a`'s `remote_allow_list` denies `b`'s LAN
/// address so the tunnel stays on the public path.
pub fn denied_lan() -> Config {
    Config {
        name: "denied_lan",
        paths: vec![
            PathCfg {
                denied: [true, false],
                ..path([Class::OnLink, Class::OnLink])
            },
            path([Class::Public, Class::Public]),
        ],
        ..promote_lan()
    }
}

/// Two public paths (IPv4 and IPv6), starting on IPv4: the leader promotes to
/// IPv6 (preferred over IPv4 within the same class).
pub fn promote_v6() -> Config {
    Config {
        name: "promote_v6",
        paths: vec![
            PathCfg {
                v6: true,
                ..path([Class::Public, Class::Public])
            },
            path([Class::Public, Class::Public]),
        ],
        ..promote_lan()
    }
}

/// `a` is isolated to relay-only mode: the tunnel remains on the relay even
/// though the LAN works.
pub fn isolated() -> Config {
    Config {
        name: "isolated",
        isolated: [true, false],
        relay: true,
        start: [None, None],
        ..promote_lan()
    }
}

/// Wraps `c` with one torn timer-read pass during a receive to verify liveness
/// holds under concurrent stamp updates.
fn torn(name: &'static str, c: Config) -> Config {
    Config { name, torn: 1, ..c }
}

/// An on-path injector races a forged copy of one packet from a LAN address.
/// This is an accepted threat-model risk: a raced copy can divert the remote
/// until the peer sends another packet, leaving traffic pointed at the injector
/// if none follows.
pub fn injector() -> Config {
    Config {
        name: "injector",
        injector: Some([Class::OnLink, Class::OnLink]),
        races: 1,
        ..promote_lan()
    }
}

/// Malicious `b` spoofs data and probes from a victim address that `a` treats
/// as on-link. `a` must never send tunnel data to the victim and may send at
/// most a small bounded number of probe/reply packets per lie.
pub fn liar() -> Config {
    Config {
        name: "liar",
        injector: Some([Class::OnLink, Class::OnLink]),
        liar: Some(B),
        lies: 1,
        ..promote_lan()
    }
}

/// Wraps `c` with `b` as the path-selection leader.
fn led_by_b(name: &'static str, c: Config) -> Config {
    Config {
        name,
        leader: B,
        ..c
    }
}

pub fn all() -> Vec<Config> {
    vec![
        promote_lan(),
        promote_lan_lossy(),
        promote_hub(),
        chase(),
        crossing(),
        tie(),
        one_sided(),
        one_sided_busy(),
        lan_opens(),
        e2e_promote(),
        one_way(),
        leave_lan(),
        leave_lan_unseen(),
        rebind(),
        rebind_follower(),
        idle_resume(),
        nat_move(),
        nat_move_lost_punch(),
        cross_move_unseen(),
        idle_resume_lost_punch(),
        relay_fallback(),
        promote_relay(),
        denied_lan(),
        promote_v6(),
        isolated(),
        led_by_b("denied_lan_b", denied_lan()),
        torn("torn_one_way", one_way()),
        torn("torn_nat_move", nat_move()),
        torn("torn_relay_fallback", relay_fallback()),
        led_by_b("isolated_b", isolated()),
        led_by_b("promote_lan_b", promote_lan()),
        led_by_b("crossing_b", crossing()),
        led_by_b("tie_b", tie()),
        led_by_b("one_sided_b", one_sided()),
        led_by_b("e2e_promote_b", e2e_promote()),
        led_by_b("one_way_b", one_way()),
        led_by_b("nat_move_b", nat_move()),
        led_by_b("promote_relay_b", promote_relay()),
    ]
}

/// Accepted threat-model risks paired with the property each violates. Keeping
/// these checked ensures any change that closes or alters a known risk shows up
/// explicitly.
pub fn accepted() -> Vec<(Config, &'static str)> {
    vec![
        (injector(), "no black hole"),
        // Without a byte budget for unproven addresses, an untimed malicious
        // peer spoofing a victim address can exceed the victim traffic bound.
        (
            Config {
                timely: false,
                ..liar()
            },
            "bounded traffic",
        ),
    ]
}

/// Mutants targeting path machine rules ([`Mutant`]), each paired with a
/// scenario and the property that must catch it.
pub fn mutants() -> Vec<(Config, &'static str)> {
    vec![
        (
            injector().mutant("mutant_reply_proves_source", Mutant::ReplyProvesSource),
            "potential",
        ),
        (
            // Without punch requests, closed NAT holes are not reopened and
            // recovery falls back to path death and rehandshake.
            idle_resume().mutant("mutant_no_punch", Mutant::NoPunch),
            "quick",
        ),
        (
            denied_lan().mutant("mutant_probe_denied", Mutant::ProbeDenied),
            "isolation",
        ),
        (
            // Without the echo check, the leader follows the follower's reply
            // to its earlier packet back onto the abandoned path while ongoing
            // traffic sustains the chase.
            one_sided_busy().mutant("mutant_no_echo", Mutant::NoEcho),
            "potential",
        ),
    ]
}
