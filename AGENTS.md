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
