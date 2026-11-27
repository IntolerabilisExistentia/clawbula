# Known issues

Known behavioral caveats, platform limits, and formal verification boundaries. For planned work, see [TODO.md](TODO.md).

## Behavior and platform limits

- **Two loose per-destination NATs with no lighthouse:** If both peers sit behind loose routers that allocate mappings per destination, use static addresses, and have no lighthouse, a NAT rebind can leave the leader on a mapping that closes 30 s later, causing periodic rehandshakes and roughly 4.6 s of leader data lost every ~45 s (`path_tests::a_leader_stays_on_a_reflection_whose_mapping_closes`). With a lighthouse present, the tunnel stays on the relay without drops (`punch_tests::per_destination_routers_stay_on_the_relay`).
- **Displaced sessions under extreme loss (~50% each way):** Once `current` is proven, a `previous` session is dropped after `ALTERNATE_SILENCE` (`Tunnel::check_slot`). Under ~50% bidirectional loss with sporadic traffic, a displaced session the peer is still using can expire before the peer switches, dropping packets until the next handshake. Not observed at <= 30% loss.
- **Three-session slot cap:** Keeping at most three sessions per peer (`current`, `previous`, `next`) means a packet reordered across two back-to-back session switches is dropped (~2 in 11.7M packets across 10,000 randomized simulation seeds).
- **32-bit MIPS and PowerPC are not supported:** Peer timers, packet counters, and relay budgets use 64-bit atomics, which Rust does not provide on 32-bit MIPS/PowerPC targets.
- **Operational requirements:** Peers must keep clocks within 5 minutes of each other (run NTP; large runtime clock jumps may require a restart), hold unexpired certificates, and share either a reachable lighthouse or a configured static address.

## Formal verification boundaries

The formal models (`crates/spec`, `crates/model`, `crates/spec/proverif`) verify the real `crates/machines` code and protocol handshake, with the following explicit boundaries:

- **Shared vs. mirrored node glue:** `crates/spec` executes the real `crates/machines` path/session machines and shared `machines::node` decision functions, while mirroring per-action I/O glue and handshake check ordering alongside `crates/core`. Where the abstract world differs (e.g. a relay is either available for a whole run or absent, and direct message 1s go only to configured addresses), the spec does not cover those `crates/core`-only paths.
- **Bounded collection refinements:** Kani proves that the node's concrete collections refine the spec's abstract sets for 2-3 peer addresses (`crates/spec/src/model.rs`); that larger address sets change no decisions is not formally proved.
- **Concurrency:** Kani does not model multi-threading. Atomicity of per-peer steps against worker threads is enforced by code structure (per-peer lock + single immutable snapshot read per packet) rather than mechanically proved.
- **Outage recovery:** Recovery from arbitrary fault states (`crates/spec/src/outage.rs`) is structured as single-step lemmas. Kani proves the session/path machine lemmas (`crates/spec/src/proofs/outage.rs`, except the keepalive's machine part), while the member glue (`lemma_search`) and end-to-end recovery (`check::outage`, `explore_tests::outage`) are verified by bounded/randomized search.
- **Handshake ProVerif models:** ProVerif verifies secrecy, authentication, forward secrecy, and outsider/malicious-member leakage bounds. It does not prove single-session-per-message-1 uniqueness within a boot, responder hiding as an observational equivalence, or low-order curve points (which the CA never signs).
