# Local verification on December 13, 2026

These checks used local mock services and synthetic data. They do not establish production readiness.

The working tree was based on `69cdd9b41b05933cb7e7cc90a4957a8a275e2392`. Both builds identify themselves as 1.0.0. Distinguish the local builds by hash. The earlier [Windows CI failure](https://github.com/JCOS-Labs/open-immune-rail/actions/runs/49142901159) occurred when running the demo after the tests. This revision increases the Windows executable stack size and checks the debug and release commands separately.

| Windows artifact | SHA-256 |
|---|---|
| Previously published executable retained locally | `82aef87904ca3d11bfd4ac17d254bf974fa5a6a13a959d15cd6b805192362418` |
| Unreleased optimized executable under target/verification/release | `71684cdb55e198318ae76931693f642e32a83180b2ed1ec18c47445bae08dc3f` |

The [machine-readable run](evidence/2026-12-13-windows.json) includes the binary hashes, temporary-ledger outcomes, all round times and ten recovery measurements. The [local verifier](examples/verify_local.py) reproduces the procedure described in the [README](README.md). Measurements vary by machine. The JSON is a test record, with no independent timestamp or external signature.

## Results during route isolation

The [continuity example](crates/immune-router/examples/continuity.rs) performs 12 rounds in each of four stages. Each round submits an authenticated write, a guest write from the same apparent IP and an unrelated read concurrently. The mock application independently checks the application credential. The example compares its complete stored write map to the expected map after each round.

| Stage | Accepted saves | Correct reads | Guest outcome | Round p50 | Round p95 and p99 |
|---|---:|---:|---|---:|---:|
| Direct to mock app | 12 | 12 | 12 refused by application | 125 µs | 1,489 µs |
| Normal proxy | 12 | 12 | 12 refused by application | 241 µs | 1,380 µs |
| One route isolated | 12 | 12 | 12 diverted | 253 µs | 495 µs |
| Route restored | 12 | 12 | 12 refused by application | 252 µs | 454 µs |

Every intended write appeared once. No guest write reached storage. Two policy events verified in the local chain. Activating the split took 8.717 ms and restoring it took 8.516 ms in this run. Those transitions are separate from request timings. At 12 samples the nearest-rank p95 and p99 are both the largest observation. These are small loopback checks, insufficient for a latency or availability commitment.

## False positives and recovery

* **Photo browsing.** A standalone observer on a temporary loopback port evaluated 24 distinct numeric image records from one synthetic client, followed by a summary. Before the correction, seven images and the summary were marked for diversion. After grouping identifier segments, all 25 were allowed on debug and release. The regression test also exercises UUID filenames and verifies that a split for one record stays separate from another. The separate multi-operation burst check still fires. The change can reduce sensitivity to unusual activity within one collection. Real false-positive and miss rates remain unknown.
* **Response marker and recovery.** Ten optimized Windows demos passed all seven scenarios. Median elapsed time was about 26.9 ms, range 25.71–28.36 ms. The timer spans the first request, withholding the matched body, a readiness check, the switch and receipt of headers for the next request. The demo also checks the actual Green JSON. No guarantee follows about sub-millisecond recovery, database consistency or requests in progress.
* **Manual switch.** On Windows and Linux the local command interface refused the old toggle, selected Green once, left Green active on a duplicate request and restored Blue on explicit instruction. Existing callers must send the new target field. This privileged operation still requires independent verification of the chosen destination.
* **History.** The verifier created a temporary two-event ledger across separate processes. It accepted an earlier matching checkpoint, refused to overwrite an export and refused an older ledger against the newer checkpoint. Independent immutable storage and detection of every failed append remain open work.
* **Build checks.** On Windows with Rust 1.100.0, all 25 workspace tests passed with all targets and the lockfile. The debug demo also passed all seven stages. Checks covered observation, isolation of the external decoy request, control authorization, key continuity and a failed standby readiness check. Changed Rust files passed formatting checks. Compose and Caddy configuration validated offline. The Linux image (`sha256:b0c96550c16ba107370588dac159091649ca68ff2fb0aa0d81c81349d2aaef30`) ran all seven scenarios without external networking, writable root filesystem or extra capabilities. Live Caddy or Compose traffic, interactive terminal input, hosted CI and macOS remain unverified here.

## Untested conditions

Use the [testing checklist](TESTING.md) before deployment. Priority cases are authorized sessions on shared networks, mobile uploads beyond the buffer limit, reconnects and retries, live events, simultaneous workload and overload, an unavailable detector, independent recovery and proof that standby data is current. Test loss of the logging destination, retention of checkpoints off host and resource limits under sustained activity. No trial here tested malware coverage, real feed quality, distributed traffic floods or unknown vulnerabilities.
