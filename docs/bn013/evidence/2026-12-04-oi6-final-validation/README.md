# OI-6 corrected final validation evidence — 2026-12-04

Validated implementation content: `b288c1b04d248ef0b5cf51f3ae9c4ac23204a2c5`.
Published pre-gate evidence head and canonical gate source snapshot:
`e37d4e5f58af558fefe04477a9f8ee20b09a7939`.
Integration base: `d411470bdba458c0007feb9134ce166a27a41d70`.

The evidence head is an evidence-only descendant of the validated implementation.
`git diff --name-only b288c1b..e37d4e5` touches only `docs/bn013/evidence/...`
and `docs/build-times/runs.csv`; it introduces no production, test, fixture or
runtime-configuration changes.

## Focused validation on the corrected tree

| Surface | Result | Measurements | Raw evidence |
|---|---:|---|---|
| OI-6 consolidated integration binary (`--test-threads=2`) | **PASS — 16/16** in 162.02 s | wall 162.16 s; peak RSS 2,769,256 KiB; exit 0 | `oi6-focused-final3.log`, `oi6-focused-final3.exitcode` |
| Native-route regression (`bn006_native_routes`) | **PASS — 24/24** in 5.75 s | total wall 530.21 s after 8m32s compile; peak RSS 3,220,880 KiB; exit 0 | `native-routes-regression.log`, `native-routes-regression.exitcode` |
| OI-4/OI-5 temporal library regression (`temporal_`) | **PASS — 41/41** in 12.45 s | total wall 411.03 s; peak RSS 7,248,596 KiB; exit 0 | `temporal-library-regression.log`, `temporal-library-regression.exitcode` |
| Downstream analytical containment (`observability_tests`) | **PASS — 5/5** in 0.00 s | total wall 8.15 s; peak RSS 120,376 KiB; exit 0 | `analytical-containment-regression.log`, `analytical-containment-regression.exitcode` |
| OI-5 authenticated authorization/API regression (`bn013_oi5_api`) | **PASS — 5/5** in 8.59 s | total wall 473.49 s after 7m36s compile; peak RSS 3,907,020 KiB; exit 0 | `oi5-authorization-regression.log`, `oi5-authorization-regression.exitcode` |
| Formatting (`cargo fmt --all -- --check`) | **PASS** | exit 0; empty output | `cargo-fmt-check.log`, `cargo-fmt-check.exitcode` |

The focused OI-6 suite covers foreign projection isolation, HTTP/MCP retrieval,
semantic receipt negatives, contradictory-evidence preservation, typed metric
revision mismatch, native temporal/population/recursive negative controls,
restricted-key matrix, legacy schema handling, deterministic identity,
concurrent idempotence, capacity/population/cancellation behavior, oversized
response omission and request validation negatives.

## Correction and integrity bookkeeping

- `pregate-integrity-checklist.md` records the required pre-gate control
  checklist with implementation source locations and named regressions. No
  additional correctness defect was found; no feature expansion was made.
- `review-correction-regression-map.md` maps the prior independent-review
  findings to corrections and named regression coverage.
- Earlier intermediate outputs are deliberately preserved: `oi6-focused-final.log`
  used a stale pre-completion binary, `oi6-focused-final2.log` exposed the
  capacity regression later corrected, and `oi6-capacity-diagnostic.log` is
  retained diagnostic evidence. They are not represented as final passing
  evidence. Earlier harness corrections are preserved in
  `../2026-12-04-oi6-focused-validation/correction-history.md`.
- The native-route regression log was initially committed while compilation was
  still active. The committed log has now been replaced by the complete final
  output, with exit code, test count, wall time and peak RSS recorded above.

## Canonical validation

Canonical trusted-local L0-L3 was launched only after all focused rows above
passed. The exact invocation is:

```bash
CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted \
  --shared-target-dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native \
  l0 l1 l2 l3
```

At the time this bookkeeping update was written the canonical run was still in
progress; it is not evidence of a pass. Final disposition must be taken from
`canonical-gate-l0-l3.raw.txt` and `canonical-gate-l0-l3.exitcode` after process
exit. Docker container resource samples are preserved in
`canonical-docker-stats.log`. L4 remains NOT_EXECUTED.
