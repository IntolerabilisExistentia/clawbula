//! CLI entry point for `cargo xtask model`: runs Stateright checks across the
//! path, peer, relay, and session models, or serves the interactive explorer.

use std::process::ExitCode;

use clawbula_model::{peer, relay, runs, scenarios, session};

const USAGE: &str = "\
usage: model [check] [SCENARIO...] [--timely | --untimed]
             [--dfs | --random SEED] [--seeds N]
             [--threads N] [--states N] [--depth N]
       model serve SCENARIO [--untimed] [--addr HOST:PORT]
       model list
       model peer ...    (a whole peer: both machines; `model peer --help`)
       model relay ...   (the relay rules; `model relay --help`)
       model session ... (the session machine; `model session --help`)

check (the default) runs the path machine (PeerPath of clawbula-core) in every
scenario (or the named ones), each with and without the timing assumption, and
every mutant, which it must catch; it prints the counterexamples and fails
when a result differs from what is expected (see `model list`). Without a
search option it runs complete depth-first searches under the timing
assumption (for a mutant, up to 20000000 states), and without it random walks
from --seeds seeds (4) plus a depth-first search bounded at depth 60. --states
bounds each search (default: none for complete searches, 2000000 for the
others). serve opens stateright's web explorer (default http://localhost:3000)
to step through a scenario.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("peer") => peer::main(&args[1..]),
        Some("relay") => relay::main(&args[1..]),
        Some("session") => session::main(&args[1..]),
        _ => clawbula_model::cli(
            &args,
            USAGE,
            60,
            0,
            runs(
                scenarios::all(),
                [scenarios::mutants(), scenarios::accepted()].concat(),
            ),
        ),
    }
}
