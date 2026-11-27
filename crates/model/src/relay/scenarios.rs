//! Scenarios for the relay model and the mutants that must be caught.

use std::time::Duration;

use super::{B, BUDGET, Config, Mutant, R};
use crate::Cfg;

/// Both hops up; `a` sends two relayed packets and `b` sends one.
pub fn basic() -> Config {
    Config {
        name: "relay_basic",
        sends: [2, 1],
        losses: 0,
        dups: 0,
        relay_restarts: 0,
        end_restarts: [0, 0],
        drops: [0, 0],
        moves: [0, 0],
        hops: [true, true],
        liar: None,
        lies: 0,
        flood: 0,
        timely: true,
        horizon: Duration::from_secs(2),
        mutants: Vec::new(),
    }
}

/// Like [`basic`], with one dropped packet and one duplicated packet.
pub fn lossy() -> Config {
    Config {
        name: "relay_lossy",
        losses: 1,
        dups: 1,
        ..basic()
    }
}

/// `R` initially lacks a tunnel to `b`: `a` receives an unreachable notice
/// until the `R-b` hop comes up.
pub fn unreachable() -> Config {
    Config {
        name: "relay_unreachable",
        sends: [2, 0],
        hops: [true, false],
        ..basic()
    }
}

/// `R` restarts once, dropping and re-establishing both hop tunnels.
pub fn relay_restart() -> Config {
    Config {
        name: "relay_restart",
        relay_restarts: 1,
        ..basic()
    }
}

/// `b` restarts once, resetting its hop tunnel to `R` and the inner session.
pub fn end_restart() -> Config {
    Config {
        name: "relay_end_restart",
        end_restarts: [0, 1],
        ..basic()
    }
}

/// The `R-b` hop tunnel drops and is re-established once.
pub fn hop_drop() -> Config {
    Config {
        name: "relay_hop_drop",
        drops: [0, 1],
        ..basic()
    }
}

/// `b`'s NAT rebinds, leaving `R` without a direct path to `b` until `R` follows.
pub fn nat_move() -> Config {
    Config {
        name: "relay_nat_move",
        moves: [0, 1],
        ..basic()
    }
}

/// Malicious `b` sends relayed packets to `a`, itself, `R`, a missing peer, and
/// an outsider, plus a spoofed relayed packet to `a` over a direct tunnel.
pub fn liar() -> Config {
    Config {
        name: "relay_liar",
        sends: [1, 0],
        liar: Some(B),
        lies: 3,
        ..basic()
    }
}

/// Malicious `R` stamps wrong sender addresses on `b`'s packets and injects
/// false unreachable notices to `a`.
pub fn lying_relay() -> Config {
    Config {
        name: "relay_lying_relay",
        sends: [1, 1],
        liar: Some(R),
        lies: 2,
        ..basic()
    }
}

pub fn all() -> Vec<Config> {
    vec![
        basic(),
        lossy(),
        unreachable(),
        relay_restart(),
        end_restart(),
        hop_drop(),
        nat_move(),
        liar(),
        lying_relay(),
    ]
}

/// Mutants targeting each relay rule, paired with the property that must catch
/// each one.
pub fn mutants() -> Vec<(Config, &'static str)> {
    vec![
        (
            // Relay stamps the destination instead of the sender, making `b`'s
            // packets appear to come from `b` itself.
            basic().mutant("relay_mutant_stamp_destination", Mutant::StampDestination),
            "no foreign effects",
        ),
        (
            // Without the network check, a liar targeting an outsider makes `R`
            // initiate a handshake to an outside address.
            liar().mutant("relay_mutant_no_network_check", Mutant::NoNetworkCheck),
            "no foreign effects",
        ),
        (
            // `R` forwards to `b` even though its hop session has no working direct path.
            nat_move().mutant(
                "relay_mutant_forward_without_path",
                Mutant::ForwardWithoutPath,
            ),
            "no foreign effects",
        ),
        (
            // Flood of `2 * BUDGET + 1` exceeds the per-sender budget even
            // when two adjacent 1-second windows overlap; `NoBudget` removes
            // that limit and violates bounded traffic.
            Config {
                flood: 2 * BUDGET + 1,
                lies: 1,
                ..liar()
            }
            .mutant("relay_mutant_no_budget", Mutant::NoBudget),
            "bounded traffic",
        ),
        (
            // `a` is never notified that `R` cannot reach `b`.
            unreachable().mutant("relay_mutant_no_notice", Mutant::NoNotice),
            "unreachability",
        ),
        (
            // Without the notice rate limit, repeated packets to an unreachable
            // peer each elicit a notice.
            liar().mutant("relay_mutant_no_notice_gate", Mutant::NoNoticeGate),
            "bounded traffic",
        ),
        (
            // `a` accepts a relayed packet arriving over a non-relay direct tunnel.
            liar().mutant("relay_mutant_any_relay", Mutant::AnyRelay),
            "authenticity",
        ),
        (
            // `a` accepts `b`'s packet despite a mismatched relay sender stamp.
            lying_relay().mutant("relay_mutant_no_stamp_check", Mutant::NoStampCheck),
            "authenticity",
        ),
        (
            // `a` ignores the unreachable hold and remains on `R`.
            unreachable().mutant("relay_mutant_no_hold", Mutant::NoHold),
            "unreachability",
        ),
    ]
}
