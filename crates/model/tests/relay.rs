//! Budgeted integration tests for the relay model. Run `model relay` for
//! larger searches.

#[macro_use]
mod common;

use clawbula_model::Search;
use clawbula_model::relay::scenarios;

/// State budget per search (sufficient for exhaustive timely DFS).
const STATES: usize = 1_500_000;
const WALK: usize = 50_000;

fn scenario(name: &str) {
    let runs = [
        (true, Search::Dfs, STATES, 0),
        (false, Search::Random(1), WALK, 0),
    ];
    common::scenario(scenarios::all(), name, 1, true, &runs);
}

fn mutant(name: &str) {
    common::mutant(scenarios::mutants(), name, 1, STATES);
}

each!(scenario:
    relay_basic,
    relay_lossy,
    relay_unreachable,
    relay_restart,
    relay_end_restart,
    relay_hop_drop,
    relay_nat_move,
    relay_liar,
    relay_lying_relay,
);

each!(mutant:
    relay_mutant_stamp_destination,
    relay_mutant_no_network_check,
    relay_mutant_forward_without_path,
    relay_mutant_no_budget,
    relay_mutant_no_notice,
    relay_mutant_no_notice_gate,
    relay_mutant_any_relay,
    relay_mutant_no_stamp_check,
    relay_mutant_no_hold,
);
