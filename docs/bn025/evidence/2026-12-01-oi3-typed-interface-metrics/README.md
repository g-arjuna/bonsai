# OI-3 typed interface metric intelligence evidence (2026-12-01)

Status: REVIEW_READY focused evidence, not merge readiness and not canonical L0-L4 validation.

Environment: rustc 1.95.0 (59807616e 2026-04-14); trusted shared build lane `/home/arjuna/.cache/bonsai-ci/build-lane`; prebuilt lbug bundle `2b38794b29bd`; base/HEAD before candidate `88e38dd77e4257f8005d37990480ea672769c86a` (PR #105 merge).

Executed checks:

- `CARGO_BUILD_JOBS=2 scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- cargo test --profile ci -p bonsai --lib interface_metrics --offline` — PASS, 14 passed/0 failed. Covers exact u64 extraction, invalid/non-numeric evidence, duplicates, event-time rates, reset/wrap qualification, unknown discontinuity, replay ordering, session replacement, excessive gaps, unsupported native counters, bounded series state, speed-qualified directional utilization, and the lossless graph integration matched by the filter.
- `... cargo test --profile ci -p bonsai --lib typed_interface --offline` — PASS, 2 passed/0 failed. Covers graph-persisted exact counter evidence, legacy INT64 absence for unrepresentable values, BN-025 speed semantics and directional utilization.
- `... cargo test --profile ci -p bonsai --lib invalid_interface_counter --offline` — PASS, 1 passed/0 failed. Invalid evidence is explicit and does not project zero.
- `... cargo test --profile ci -p bonsai --lib bgp_batch_write_produces_session_edges_and_state --offline` — PASS, 1 passed/0 failed. Risk-linked production batch-write regression.
- `... cargo test --profile ci -p bonsai --lib critical_interface_replay_is_idempotent_by_source_position --offline` — PASS, 1 passed/0 failed. OI-1/OI-2 replay fencing regression.
- `... cargo test --profile ci -p bonsai --lib stale_critical_interface_observation_cannot_overwrite_newer_projection --offline` — PASS, 1 passed/0 failed. OI-1/OI-2 stale-projection fencing regression.
- `cargo fmt --check` — PASS.
- `git diff --check` — PASS.
- `cd python && uv run --no-sync python -m py_compile generated/bonsai_service_pb2.py generated/bonsai_service_pb2_grpc.py` — PASS. Stubs were regenerated with grpcio-tools/protobuf 1.80.0/6.31.1 to match the existing checked-in generation era; the large diff also catches up pre-existing proto drift unrelated to OI-3.
- `cd ui && npm run build` — PASS, Vite production build in 5.92 s.

Build/resource rows were appended to `docs/build-times/runs.csv`. Peak process-tree RSS was not captured for the compile; this is explicitly not represented as a resource measurement.

Not executed: canonical L0-L4 gates, live-device/lab replay, browser acceptance, long-horizon retention/soak measurement. Those remain GATE_READY work after independent semantic review.
