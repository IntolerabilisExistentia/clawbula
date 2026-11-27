//! Shared helpers for model integration tests.

use clawbula_model::{Cfg, Opts, Search, check};

/// Search specification: `(timely, search_strategy, max_states, max_depth)`
/// where `0` means unbounded.
pub type Run = (bool, Search, usize, usize);

/// Generates one `#[test]` function per scenario or mutant name.
macro_rules! each {
    ($check:path: $($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                $check(stringify!($name));
            }
        )*
    };
}

fn find<T>(all: Vec<T>, name: &str, name_of: impl Fn(&T) -> &'static str) -> T {
    all.into_iter()
        .find(|c| name_of(c) == name)
        .unwrap_or_else(|| panic!("no scenario or mutant {name}"))
}

/// Verifies that scenario `name` has no violations in every run (and that
/// timely searches are exhaustive when `complete` is true).
pub fn scenario<C: Cfg>(all: Vec<C>, name: &str, threads: usize, complete: bool, runs: &[Run]) {
    let cfg = find(all, name, C::name);
    for &(timely, search, max_states, max_depth) in runs {
        let opts = Opts {
            search,
            threads,
            max_states,
            max_depth,
        };
        let r = check(cfg.clone().timed(timely), opts);
        println!(
            "{name} timely={timely} {search:?}: {} states, {} unique, depth {}, {}",
            r.states,
            r.unique,
            r.depth,
            if r.complete { "complete" } else { "truncated" }
        );
        if timely && complete {
            assert!(r.complete, "{name}: the timely search is complete");
        }
        if let Some((p, trace)) = r.violations.first() {
            panic!("{name}: {p} violated (timely={timely} {search:?}):\n{trace}");
        }
    }
}

/// Verifies that mutant `name` violates its expected property within
/// `max_states` (untimed mutants use random walks because DFS stays shallow).
pub fn mutant<C: Cfg>(all: Vec<(C, &'static str)>, name: &str, threads: usize, max_states: usize) {
    let (cfg, expect) = find(all, name, |c| c.0.name());
    let opts = Opts {
        search: if cfg.timely() {
            Search::Dfs
        } else {
            Search::Random(1)
        },
        threads,
        max_states,
        max_depth: 0,
    };
    let r = check(cfg, opts);
    match r.violations.iter().find(|(p, _)| *p == expect) {
        Some((_, trace)) => println!("{name}: caught ({expect}):\n{trace}"),
        None => panic!(
            "{name}: not caught, expected {expect}; found {:?}",
            r.violations.iter().map(|v| v.0).collect::<Vec<_>>()
        ),
    }
}
