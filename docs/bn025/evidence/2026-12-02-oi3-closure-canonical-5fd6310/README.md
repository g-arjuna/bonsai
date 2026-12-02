# OI-3 closure canonical evidence — frozen implementation 5fd6310

Scope: final narrow OI-3 closure implementation for cross-metric scoped interface ownership and conservative persisted metric freshness. This evidence does not claim L4/live acceptance or a general metrics/correlation platform.

## Frozen identity

- Frozen implementation SHA: `5fd631063861c71d220cf2a4ad174977dfbe2d54`
- Branch: `feat/bn025-typed-interface-metric-intelligence`
- Remote branch SHA at canonical start: `5fd631063861c71d220cf2a4ad174977dfbe2d54`
- Integration base / origin/main at canonical start: `88e38dd77e4257f8005d37990480ea672769c86a`
- Preflight: PASS, `preflight_failures=0` after explicitly using a detached frozen-SHA checkout; the first branch-name-only check failure is preserved in this directory's superseded-attempt note below.

## Executed canonical command

```bash
/usr/bin/time -v scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Trusted lane: prebuilt Ladybug bundle `2b38794b29bd4307f5945da07637e9a9866944ebf3a06b0c74633b60cae58031`, sccache mandatory and active, mold, ci profile, `CARGO_BUILD_JOBS=2`, one lane owner.

## Gate outcome

```text
l0 PASS
l1 PASS
l2 PASS
l3 PASS
ALL REQUESTED GATES PASSED
exit status 0
```

L4/live qualification: NOT_EXECUTED.

## Measurements and counts

- Wall time from `/usr/bin/time -v`: 26:54.22 (1614 seconds)
- Peak RSS: 6,833,692 KiB
- Swaps: 0
- Complete bonsai library: 1126 passed, 0 failed, 12 ignored
- L2: 592 passed, 0 failed, 2 ignored across 38/38 targets
- L3: 82 passed, 0 failed, 1 ignored across 14/14 targets
- Python/browser output: 4 passed; 62 passed/24 skipped; 316 passed/3 skipped/1 deselected

See `test-count-summary.txt`, `canonical-time.txt`, `environment.txt`, `sccache-stats-after.txt` and the complete gate log.

## Superseded/failed attempts

- The first closure preflight invocation failed only `branch_matches` because validation intentionally used a detached checkout of the frozen implementation while the task branch carried an evidence-metadata amendment. The preflight script was corrected to accept either that exact detached frozen checkout or the task branch; the second invocation passed with `preflight_failures=0`. No source/test/gate definition was changed for this correction.
- A direct non-lane `cargo check` was started before the closure edits were complete and was terminated before use; it is not evidence.
