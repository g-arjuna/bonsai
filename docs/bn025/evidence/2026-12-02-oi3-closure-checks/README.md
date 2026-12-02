# OI-3 final closure checks — 2026-12-02

Scope: narrow closure checks requested after independent review of PR #106. This is not a redesign of the OI-3 metric architecture.

## Base and implementation

- Branch: `feat/bn025-typed-interface-metric-intelligence`
- Prior reviewed implementation: `8c058a0ece14aec687a1e1008971dcb2cd00016d`
- Prior evidence publication: `15352447f90aacd077516102645137e88a566625`
- Integration base: `88e38dd77e4257f8005d37990480ea672769c86a`
- Closure implementation SHA: recorded after commit in `implementation-sha.txt`

## Closure check 2.1 — cross-metric scoped interface ownership

Finding: the accepted per-metric authority fence was necessary but not sufficient for the legacy graph identity model. A legacy `Interface` node is keyed by management address plus interface name; without an interface-level owner, scoped subject A could own `interface.receive_octets.v1` while scoped subject B silently owned `interface.transmit_octets.v1` in the same persisted typed document.

Narrow correction: `src/interface_metrics.rs` now applies a fail-closed interface-level ownership fence inside `merge_metric_output_json()` before per-metric merge effects. The persisted document records `interface_ownership` with exactly one canonical scoped subject. Evidence for another scoped subject is suppressed with an explicit typed-persistence issue. No multi-tenant graph migration was introduced.

Regression executed:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci scope -- --test-threads=2
```

Result: PASS, 29 passed / 0 failed / 1109 filtered. Includes `graph::tests::typed_interface_ownership_fence_prevents_cross_metric_scoped_subject_sharing`, which establishes receive-octets evidence for scoped subject A and verifies that transmit-octets evidence for scoped subject B cannot share the owned interface document.

## Closure check 2.2 — dropped eviction notices and persisted freshness

Finding: bounding pending eviction notices is correct, but the global `bonsai_interface_metric_eviction_notice_drops_total` coverage-loss counter does not identify which persisted measurement was invalidated. Persistence alone therefore cannot prove present authority after a dropped notice, core restart, inactive source, or authority withdrawal without a subsequent metric observation.

Narrow correction: the persisted typed metric JSON now carries an explicit `consumer_eligibility_contract` plus per-sample/per-interval eligibility qualification. Persisted current samples are `last_known_unvalidated`; finalized intervals may be used as historical event-time measurements; invalidated rows are `invalidated_not_current`; other rows are ineligible for positive current-state reasoning. Consumers must revalidate exact authority/session/continuity before using last-known evidence as present authority. No universal freshness scheduler or durable numeric journal was introduced.

Regression executed:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci interface_metrics_ -- --test-threads=2
```

Result: PASS, 29 passed / 0 failed / 1109 filtered. Includes:

- `interface_metrics_persisted_eligibility_is_conservatively_last_known`
- `interface_metrics_delayed_eviction_fence_does_not_beat_newer_current_evidence`

Additional risk-linked graph regressions executed:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci critical_interface_ -- --test-threads=2
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci typed_interface_metrics -- --test-threads=2
```

Results: PASS, 4 passed / 0 failed and 1 passed / 0 failed respectively.

## Canonical validation disposition

The closure correction changed production merge/persistence behavior. Under the task instruction, the prior canonical evidence is not reused as proof for the corrected implementation. A fresh canonical L0–L3 run must be executed against the frozen closure SHA before merge. At the time of this file's initial publication that run is NOT_EXECUTED.
