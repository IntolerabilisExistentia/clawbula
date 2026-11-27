//! Budgeted integration tests for the session model. Timely searches are
//! exhaustive except for [`TRUNCATED`]. Run `model session` for larger
//! searches.

#[macro_use]
mod common;

use clawbula_model::Search;
use clawbula_model::session::scenarios;

/// State budget per search.
const STATES: usize = 1_500_000;
const WALK: usize = 50_000;
/// Scenarios whose timely DFS exceeds `STATES` (`model session` completes
/// `session_lossy` at 24M states and explores 150M states of `session_outage`
/// without violation).
const TRUNCATED: [&str; 2] = ["session_lossy", "session_outage"];

fn scenario(name: &str) {
    let runs = [
        (true, Search::Dfs, STATES, 0),
        (false, Search::Random(1), WALK, 0),
    ];
    common::scenario(scenarios::all(), name, 1, !TRUNCATED.contains(&name), &runs);
}

fn mutant(name: &str) {
    common::mutant(scenarios::mutants(), name, 1, STATES);
}

each!(scenario:
    session_basic,
    session_lossy,
    session_lossy_idle,
    session_rekey,
    session_restart,
    session_restart_skew,
    session_outage,
    session_rekey_outage,
    session_expiry,
);

each!(mutant:
    session_mutant_no_confirm_repeat,
    session_mutant_both_yield,
    session_mutant_no_round_wait,
    session_mutant_no_round_wait_rekey,
    session_mutant_drop_displaced,
    session_mutant_orphan_early,
    session_mutant_never_give_up,
);
