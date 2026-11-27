//! Protocol invariant checkers shared by the state-space models
//! (`crates/model`) and randomized exploration tests (`node/explore_tests.rs`).
//! Each checker records observed events and validates invariants independently
//! of the state-machine rules, deriving `Clone + Eq + Hash` so models can embed
//! it in their state.

pub mod path;
pub mod relay;
pub mod session;
