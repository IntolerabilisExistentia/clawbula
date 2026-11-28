# Commits

- **One commit per logical feature:** Keep history uncluttered (squashed-branch style); fold fixes into the feature commit rather than adding churn.
- **Conventional Commits:** Use standard types plus `proof(scope?): ...` for verification and proof changes.

# Verification Discipline

Kani checks each harness in isolation and has no kernel checking how harnesses compose. When changing proofs or models, audit the seams:

- **Coverage:** If you split a proof into parts or cases, their union must cover 100% of the original.
- **Stubs:** Every precondition assumed by a callee must be asserted by its caller's stub; every postcondition assumed by a stub must be proved by the callee, sharing the same predicate in code.
- **Inputs & symmetry:** Harness inputs and fixtures must be at least as general as production; any symmetry reduction must be an exact automorphism of the code under test.
- **Observers & non-vacuity:** Never silently drop outputs before asserting on them. Every harness with assumptions needs `kani::cover!` (covering real branches, not just `true`).
- **Kani iteration:** Always set `--harness-timeout` and target specific `--harness` names while iterating.

# Concurrency Discipline

Data-path workers share state lock-free without Loom; correctness relies on Lipton-reducible boundaries:

- **Contracts on data, not call sites:** Document ownership and monotonicity on the shared type/field itself rather than scattering mover comments at every call site.
- **No multi-word unlocked races:** Any multi-field invariant read lock-free must be published as an immutable snapshot (`ArcSwap`), packed into one atomic word, or protected against torn reads and regression.
- **Monotonicity & lock order:** Prefer `fetch_max` / monotonic CAS so stale workers cannot regress newer state, and preserve the lock order in `crates/core/src/node/mod.rs`.
- **Commit points:** Document non-obvious atomic commit points (the non-mover in a lock-free sequence) with why reordering across them is safe.
