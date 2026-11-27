//! Budgeted integration tests for the path model. Run `cargo xtask model` for
//! exhaustive searches.

#[macro_use]
mod common;

use clawbula_model::{Cfg, Opts, Search, check, scenarios};

/// State budget per scenario search, sized for debug-build `cargo test`.
const STATES: usize = 200_000;
/// Larger budget for mutants, some of which only fail deep in a DFS.
const MUTANT_STATES: usize = 1_500_000;

fn scenario(name: &str) {
    let runs = [
        (true, Search::Dfs, STATES, 0),
        (false, Search::Random(1), STATES, 0),
    ];
    common::scenario(scenarios::all(), name, 2, false, &runs);
}

fn mutant(name: &str) {
    common::mutant(scenarios::mutants(), name, 2, MUTANT_STATES);
}

/// Verifies that each accepted threat-model risk in `scenarios::accepted`
/// still produces its expected counterexample.
fn accepted(name: &str) {
    let (cfg, expect) = scenarios::accepted()
        .into_iter()
        .find(|(c, _)| c.name == name)
        .expect("accepted risk");
    let search = if cfg.timely() {
        Search::Dfs
    } else {
        Search::Random(1)
    };
    let opts = Opts {
        search,
        threads: 2,
        max_states: MUTANT_STATES,
        max_depth: 0,
    };
    let r = check(cfg, opts);
    match r.violations.iter().find(|(p, _)| *p == expect) {
        Some((_, trace)) => println!("{name}: shown ({expect}):\n{trace}"),
        None => panic!("{name}: {expect} not shown in {} states", r.states),
    }
}

each!(scenario:
    promote_lan,
    promote_lan_lossy,
    promote_hub,
    chase,
    tie,
    one_sided,
    one_sided_busy,
    lan_opens,
    e2e_promote,
    one_way,
    leave_lan,
    leave_lan_unseen,
    rebind,
    rebind_follower,
    idle_resume,
    nat_move,
    nat_move_lost_punch,
    idle_resume_lost_punch,
    relay_fallback,
    promote_relay,
    crossing,
    promote_lan_b,
    crossing_b,
    tie_b,
    one_sided_b,
    e2e_promote_b,
    one_way_b,
    nat_move_b,
    promote_relay_b,
);

each!(accepted: liar, injector);

each!(mutant:
    mutant_reply_proves_source,
    mutant_no_punch,
);
