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

Canonical trusted-local L0-L3 uses the required invocation:

```bash
CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted \
  --shared-target-dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native \
  l0 l1 l2 l3
```

### Attempt 1 — failed, preserved

Source snapshot `e37d4e5f58af558fefe04477a9f8ee20b09a7939` (validated
implementation content `b288c1b04d248ef0b5cf51f3ae9c4ac23204a2c5`) completed
L0 PASS and L1 PASS. The full Bonsai library suite passed 1204/1204 with 12
established ignores, but L2 failed in
`tests/bn005_closeout.rs::advertised_tools_have_an_explicit_role_and_scope_support_matrix`
because the newly advertised MCP tool `query_failure_investigations` lacked an
explicit test-side policy classification. L3 was NOT_EXECUTED. Exit 1 after
1985 s. Raw evidence is preserved as
`canonical-gate-l0-l3.attempt1-failed.raw.txt`,
`canonical-gate-l0-l3.attempt1-failed.exitcode`,
`canonical-docker-stats.attempt1-failed.log` and
`canonical-host-memory.attempt1-failed.log`; it is not represented as a pass.
Independent reproduction is in `bn005-policy-reproduction.log` and
`bn005-policy-reproduction.exitcode` (exit 101).

### Correction and final attempt — PASS

`bn005-policy-failure-classification.md` classifies the attempt-1 failure as a
test-side classification omission, not flaky behavior and not a production
authorization bypass. The smallest correction was committed as frozen
implementation `41da155c7534e8f4f673856e32a2095de349f8c2`: one test-only line
classifying `query_failure_investigations` with the other device-bound MCP
tools. Risk-linked regressions passed before relaunch: exact matrix test 1/1
and complete BN-005 closeout 11/11 (`bn005-policy-correction-focused.*`,
`bn005-policy-correction-full.*`). No production, fixture or runtime
configuration content changed.

Canonical L0-L3 then passed against exact source snapshot/implementation
`41da155c7534e8f4f673856e32a2095de349f8c2`:

- Gate outcomes: **L0 PASS, L1 PASS, L2 PASS, L3 PASS**, exit 0.
- Wall time: **2921 s** (`48:41.02`); start `2026-12-04T12:44:43Z`, end
  `2026-12-04T13:33:24Z`.
- Rust target executions: **2051 passed / 0 failed / 18 ignored** across 63
  result lines. The focused IGP filter accounts for the 1177 filtered-out
  library tests in that one filtered execution; they subsequently run in the
  complete library suite.
- Python suites: **4 passed**, **61 passed / 25 skipped**, and
  **316 passed / 3 skipped / 1 deselected / 8 warnings** (381 passes total,
  28 skips, 1 deselection). Skips are established environment-sensitive skips,
  not counted as passes.
- BN-005 closeout inside canonical L2: **11/11 PASS**, including
  `advertised_tools_have_an_explicit_role_and_scope_support_matrix`.
- Docker container peak sampled memory: **5.953 GiB** (6,242,173 KiB), below
  the 24 GiB container limit. Minimum sampled host MemAvailable was
  25,864,576 KiB. The `/usr/bin/time` maximum RSS of 42,460 KiB is only the
  outer wrapper process and is not represented as the compiler/container peak.
- Machine-readable summary: `canonical-summary.json`; complete raw output:
  `canonical-gate-l0-l3.raw.txt`; exit file:
  `canonical-gate-l0-l3.exitcode`; resource samples:
  `canonical-docker-stats.log`, `canonical-host-memory.log`.
- `canonical-runner-epilogue-note.md` discloses the runner bookkeeping defect
  that required manual transcription of the already-completed raw `rc=0` into
  the exitcode sidecar. It did not affect the completed gate.

L4 remains **NOT_EXECUTED**. Live operational qualification remains
**NOT_ESTABLISHED**.
