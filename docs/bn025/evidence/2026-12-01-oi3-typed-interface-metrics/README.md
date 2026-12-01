# OI-3 typed interface metric intelligence corrective evidence (2026-12-01)

Status: CORRECTED REVIEW_READY focused evidence, not merge readiness and not canonical L0-L4 validation.

Environment: rustc 1.95.0; trusted shared build lane `/home/arjuna/.cache/bonsai-ci/build-lane`; prebuilt lbug bundle `2b38794b29bd`; integration base `88e38dd77e4257f8005d37990480ea672769c86a`.

Current corrective results:

- `scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- cargo test -p bonsai --lib --offline --profile ci interface_metrics -- --nocapture` — PASS, 13 passed/0 failed in 1.58s after 6m21s compile; final wall 311s; earlier compile wall 396.19s, peak RSS 6,648,060 KiB. Covers authority replacement, suppression, structured qualification, lifecycle invalidation, same-timestamp contradiction, deterministic replay, speed as-of/finalization, eviction and resource bounds.
- Focused warm-binary graph/write-coordinator filters — PASS: typed_interface 4/4, invalid_interface_counter 1/1, metric_authority 1/1, authority withdrawal execution-time suppression 1/1, critical execution authority revalidation 1/1.
- Resource workload measured: 8,411 updates in 367ms (22,874 updates/s), active series 64, pending samples 234, duplicate bookkeeping 426, invalid-interval bookkeeping 0, approximate retained processor state 231,038 bytes, evictions 7,838, current/peak RSS sampler reading 142,434,304 bytes. These are measured bounded-processor figures, not enterprise-scale throughput claims.
- `cargo test -p bonsai --test gnmi_subscription_e2e --offline --profile ci distributed_subscription_evidence_reaches_verified_coverage -- --nocapture` — PASS, 1 passed/0 failed in 5.25s. Real mock-gNMI subscriber path through authenticated ingest, write coordinator, typed processor and graph. Exact evidence included full-range u64 values, RX delta 1,250,000,000 over 1s→11s at rate 1,000,000,000 bit/s and utilization 1.0 at 1Gbps; TX delta 625,000,000 and utilization 0.5; explicit withdrawal invalidated only RX; replacement session execution_generation 2 established a fresh baseline and finalized 30s→35s interval with delta 312,500,000, rate 500,000,000 bit/s and utilization 0.5; critical Ethernet1/2 oper-state remained `up`.
- `cargo fmt --all` and `git diff --check` — PASS.

Superseded/failed attempts are preserved in `/tmp/oi3-gnmi-e2e*.log` during development: the first harness attempt lost withdrawal ordering through concurrent one-shot RPCs; after ordering correction it exposed a real graph dispatch defect in which non-critical counter deletes classified as Ignored bypassed the typed processor. That defect was corrected in `src/graph/mod.rs`. A replacement-session test correction then accounted for interval finalization latency and bits/second units.

Not executed: canonical L0-L4 gates, live-device/lab acceptance, browser acceptance, long-horizon retention/soak measurement. This evidence does not claim universal telemetry durability, complete historical metric retention or production-scale throughput.
