//! Scenarios for the whole-peer model (session and path machine hand-offs) and
//! the mutants that must be caught.

use std::time::Duration;

use clawbula_machines::path::Class;

use super::{Config, Mutant, PathCfg};
use crate::Cfg;

fn private() -> PathCfg {
    PathCfg {
        class: [Class::Private; 2],
        known: [true, true],
    }
}

/// One known direct path: `a` sends two packets and `b` sends one (crossing
/// handshakes), followed by one late packet each after settling.
pub fn basic() -> Config {
    Config {
        name: "peer_basic",
        paths: vec![private()],
        relay: false,
        leader: 0,
        sends: [2, 1],
        late: [1, 1],
        losses: 0,
        deaths: Vec::new(),
        revive: false,
        rebinds: Vec::new(),
        rekeys: [0, 0],
        lifetime: Duration::from_secs(180),
        timely: true,
        horizon: Duration::from_secs(120),
        mutants: Vec::new(),
    }
}

/// The only direct path fails and later recovers: the path machine requests a
/// rehandshake from the session machine, and the new session restores the path.
pub fn death() -> Config {
    Config {
        name: "peer_death",
        sends: [1, 0],
        late: [1, 1],
        deaths: vec![0],
        revive: true,
        horizon: Duration::from_secs(180),
        ..basic()
    }
}

/// Like [`death`], without subsequent traffic: the path machine alone triggers
/// the rehandshake, which succeeds if the path recovers before retries expire.
pub fn death_idle() -> Config {
    Config {
        name: "peer_death_idle",
        late: [0, 0],
        ..death()
    }
}

/// The only direct path fails permanently while a relay is available: the path
/// machine falls back to the relay without rehandshaking.
pub fn death_relay() -> Config {
    Config {
        name: "peer_death_relay",
        relay: true,
        revive: false,
        ..death()
    }
}

/// `a` rekeys while `b`'s address rebinds, exercising session promotion and
/// peer address changes in any order.
pub fn rekey_rebind() -> Config {
    Config {
        name: "peer_rekey_rebind",
        sends: [1, 0],
        late: [1, 1],
        rekeys: [1, 0],
        rebinds: vec![(1, 0)],
        horizon: Duration::from_secs(150),
        ..basic()
    }
}

/// Rekeying over a path that may drop one packet.
pub fn rekey_lossy() -> Config {
    Config {
        name: "peer_rekey_lossy",
        sends: [1, 0],
        late: [1, 1],
        rekeys: [1, 0],
        losses: 1,
        ..basic()
    }
}

pub fn all() -> Vec<Config> {
    vec![
        basic(),
        death(),
        death_idle(),
        death_relay(),
        rekey_rebind(),
        rekey_lossy(),
    ]
}

/// Mutants targeting each session/path hand-off, paired with the property that
/// must catch each one.
pub fn mutants() -> Vec<(Config, &'static str)> {
    vec![
        (
            // Without path-triggered rehandshakes, an idle tunnel never
            // recovers until new data is sent.
            death_idle().mutant("peer_mutant_no_rehandshake", Mutant::NoRehandshake),
            "works",
        ),
        (
            // Without handshake news, the path machine never regains a remote
            // address and every packet triggers another handshake.
            death().mutant("peer_mutant_no_handshake_news", Mutant::NoHandshakeNews),
            "no storm",
        ),
        (
            // A responder that received Msg1 over the relay probes the
            // initiator on the answered session before the initiator installs it.
            death_relay().mutant("peer_mutant_early_first_round", Mutant::EarlyFirstRound),
            "invariants",
        ),
    ]
}
