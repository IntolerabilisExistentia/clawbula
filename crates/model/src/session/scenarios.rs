//! Scenarios for the session model and the mutants that must be caught.

use std::time::Duration;

use super::{Config, Mutant};
use crate::Cfg;

/// `a` sends two packets and `b` sends one (crossing handshakes), followed by
/// one late packet each after settling.
pub fn basic() -> Config {
    Config {
        name: "session_basic",
        sends: [2, 1],
        late: [1, 1],
        losses: 0,
        dups: 0,
        restarts: [0, 0],
        cuts: 0,
        no_path: [0, 0],
        rekeys: [0, 0],
        clocks: [0, 0],
        lifetime: Duration::from_secs(180),
        timely: true,
        horizon: Duration::from_secs(80),
        mutants: Vec::new(),
    }
}

/// Like [`basic`], with up to two dropped packets and one duplicate.
pub fn lossy() -> Config {
    Config {
        name: "session_lossy",
        losses: 2,
        dups: 1,
        ..basic()
    }
}

/// `a`'s initial packets and confirmation test request may be lost while `b`
/// stays idle on the new session.
pub fn lossy_idle() -> Config {
    Config {
        name: "session_lossy_idle",
        sends: [2, 0],
        losses: 2,
        ..basic()
    }
}

/// Both sides trigger time-based rekeys in any order (crossing rekeys).
pub fn rekey() -> Config {
    Config {
        name: "session_rekey",
        sends: [1, 0],
        rekeys: [1, 1],
        ..basic()
    }
}

/// `b` restarts once; each side sends two late packets so the first may hit a
/// stale session.
pub fn restart() -> Config {
    Config {
        name: "session_restart",
        sends: [1, 0],
        late: [2, 2],
        restarts: [0, 1],
        horizon: Duration::from_secs(120),
        ..basic()
    }
}

/// Like [`restart`], with `b`'s wall clock 2 minutes behind `a`'s so `b`'s
/// first post-restart handshake carries an older timestamp than `a`'s session.
pub fn restart_skew() -> Config {
    Config {
        name: "session_restart_skew",
        clocks: [120_000, 0],
        ..restart()
    }
}

/// A full path outage during which either side's path machine may report no
/// remaining path, triggering simultaneous rehandshakes.
pub fn outage() -> Config {
    Config {
        name: "session_outage",
        sends: [1, 1],
        late: [2, 2],
        cuts: 1,
        no_path: [1, 1],
        horizon: Duration::from_secs(120),
        ..basic()
    }
}

/// `a` rekeys around a path outage so the new session may initially reach only
/// one side.
pub fn rekey_outage() -> Config {
    Config {
        name: "session_rekey_outage",
        sends: [1, 0],
        rekeys: [1, 0],
        cuts: 1,
        horizon: Duration::from_secs(120),
        ..basic()
    }
}

/// Short session lifetime so sessions expire during the run.
pub fn expiry() -> Config {
    Config {
        name: "session_expiry",
        sends: [1, 0],
        late: [1, 1],
        lifetime: Duration::from_secs(30),
        horizon: Duration::from_secs(80),
        ..basic()
    }
}

pub fn all() -> Vec<Config> {
    vec![
        basic(),
        lossy(),
        lossy_idle(),
        rekey(),
        restart(),
        restart_skew(),
        outage(),
        rekey_outage(),
        expiry(),
    ]
}

/// Mutants targeting each session rule, paired with the property that must
/// catch each one.
pub fn mutants() -> Vec<(Config, &'static str)> {
    vec![
        (
            lossy_idle().mutant("session_mutant_no_confirm_repeat", Mutant::NoConfirmRepeat),
            // A lost confirmation reply leaves the dead-peer timer armed,
            // triggering extra rehandshakes so the tunnel fails to settle.
            "progress",
        ),
        (
            basic().mutant("session_mutant_both_yield", Mutant::BothYield),
            "progress",
        ),
        (
            // `b` starts a round while `a`'s answered handshake is still pending.
            basic().mutant("session_mutant_no_round_wait", Mutant::NoRoundWait),
            "safe deletion",
        ),
        (
            // `a` rekeys before `b` has confirmed `a`'s previous session.
            rekey().mutant("session_mutant_no_round_wait_rekey", Mutant::NoRoundWait),
            "safe deletion",
        ),
        (
            // Drops the answered peer session while `a` (which completed it
            // during the outage) is still sending on it.
            rekey_outage().mutant("session_mutant_drop_displaced", Mutant::DropDisplaced),
            "fresh primary",
        ),
        (
            rekey_outage().mutant("session_mutant_orphan_early", Mutant::OrphanEarly),
            "safe deletion",
        ),
        (
            outage().mutant("session_mutant_never_give_up", Mutant::NeverGiveUp),
            "bounded traffic",
        ),
    ]
}
