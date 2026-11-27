# Open work

## Verification

- **Restore disabled `crates/model` scenarios:** `chase_busy` and `cross_move` were excluded from `cargo xtask model` after acknowledgement tracking expanded their search space past 20 minutes; bring them back via state reduction or cheaper search, and investigate why `e2e_promote` with two sends can finish off-LAN.
- **Cross-peer isolation proof:** Prove that processing an event for one peer cannot mutate another peer's state machines (lifting the per-peer proofs to the full node).
- **Broader Kani coverage:** Add Kani proofs for path keys, handshake ordering, core relay/rate-limit rules, fixed-size collections in `crates/machines/src/path` (alloc-free machines), and non-vacuity witnesses ensuring proof assumptions are satisfiable by reachable states.

## Protocol

- **Post-v1 version diagnostics and upgrades:** When a protocol bump is eventually needed, try failed message 1s against older version keys (without replying) for clearer diagnostics, and decide whether rolling dual-version sessions are worth supporting.

## Performance

- **Benchmark `obfuscation.pad_data`:** Measure throughput impact with data padding enabled (especially interaction with TUN/UDP offloads).
