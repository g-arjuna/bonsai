# BN-026 PR #104 canonical L0-L3 evidence

## Frozen identity

- Frozen implementation SHA: `532f0130c241dbb507fc37869dfad1609faba1d7`
- Branch at execution: `feat/bn026-cspf-sr-resolution`
- Integration base / resulting main after PR #103 merge: `f9008dd2f5d2801d6803b2befd7829ad396b1801` (`origin/main` during execution)
- Integrated PR #103 head: `a9eb5c7a00d24f1bb5d8e00bfe3cb0f9c8e65f12`
- Observed merge-base: `a9eb5c7a00d24f1bb5d8e00bfe3cb0f9c8e65f12`
- Content check: `git diff a9eb5c7a00d24f1bb5d8e00bfe3cb0f9c8e65f12 origin/main` was empty before the run; the merge commit introduced no additional content beyond the approved PR #103 head.
- Preflight: PASS, `preflight_failures=0`; see `preflight.txt` and `preflight-script.sh`.

## Executed command

```bash
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Trusted lane identity:

- Lane/target directory: `/home/arjuna/.cache/bonsai-ci/build-lane`
- lbug mode: prebuilt native bundle
- Verified bundle ID: `2b38794b29bd4307f5945da07637e9a9866944ebf3a06b0c74633b60cae58031`
- Cargo profile: `ci`
- `CARGO_BUILD_JOBS=2`
- rustc wrapper: sccache (mandatory wrapper present and active)
- linker: mold
- toolchain: cargo/rustc 1.95.0
- one heavyweight Cargo owner: build-lane flock acquired before execution

## Gate outcome

| Tier | Outcome |
|---|---|
| L0 source checks | PASS |
| L1 compile/static validation | PASS |
| L2 required behavioral tests | PASS |
| L3 cross-component integration | PASS |
| L4 lab/deployment acceptance | NOT_EXECUTED (not requested and not implied by L0-L3) |

Final gate summary:

```text
  l0   PASS
  l1   PASS
  l2   PASS
  l3   PASS
ALL REQUESTED GATES PASSED
```

Canonical process exit status: `0` (`canonical-exit.txt`).

## Test counts

These are actual executed test-invocation counts parsed from `canonical-gates-l0l3.log`. The focused `igp::tests` invocation is a subset subsequently included in the full library invocation, so totals are invocation counts rather than distinct-test deduplication.

| Suite/target group | Result |
|---|---:|
| Focused `cargo test -p bonsai --lib ... igp::tests` | 38 passed / 0 failed / 1 ignored / 987 filtered |
| Full `bonsai` library | 1014 passed / 0 failed / 12 ignored |
| RustyBMP crates and their unit/integration/doc targets | 135 passed / 0 failed / 2 ignored |
| L2 required integration population, 38 targets | 580 passed / 0 failed / 2 ignored |
| L3 cross-component integration population, 14 targets | 82 passed / 0 failed / 1 ignored |
| `tests/test_frr_igp_capture.py` | 4 passed |
| root Python `tests/` | 86 passed |
| Python SDK `python/tests/` | 318 passed / 1 skipped / 1 deselected / 8 warnings |

No Rust test failures occurred. Ignored tests remained ignored; skips/deselections were not counted as passes.

## Resource and wall-time measurements

Measured by `/usr/bin/time -v` around the complete trusted-lane gate invocation:

- Wall-clock elapsed: `33:01.93` (1982 seconds; `canonical-wall-seconds.txt`)
- Maximum resident set size: `8,108,000 KiB` (about 7.73 GiB)
- CPU use: user `3429.37 s`, system `493.32 s`, about 197% CPU
- Exit status: `0`
- Post-run host memory available: about 31.0 GiB; disk available about 133 GiB
- No OOM event or swap-out was reported by `/usr/bin/time` (`Swaps: 0`)

sccache was active. Its post-run counters showed 140 compile requests, 3 executed compilations, 0 cache hits, 3 Rust cache misses, and 137 non-cacheable calls whose reason was `crate-type`; this is evidence of wrapper use, not a claim of cache effectiveness for this cold/changed-code run.

## Evidence artifacts and integrity

- Canonical stdout/stderr: `canonical-gates-l0l3.log`
- Canonical exit status: `canonical-exit.txt`
- Canonical wall seconds: `canonical-wall-seconds.txt`
- Preflight output: `preflight.txt`
- Preflight executable specification: `preflight-script.sh`
- This summary: `CANONICAL_EVIDENCE.md`

SHA-256 at publication preparation time. Only insignificant trailing spaces were stripped from blank `sccache` statistic lines in `preflight.txt` before publication so repository whitespace checks remain clean; no semantic preflight content was changed:

```text
8be99235e2eb57255f3d29f7d30b628c4a4d69008e090a6b7df0802aa8b3183b  canonical-gates-l0l3.log
7e612d67cfebe697611ffad88501e007ffacccb581138d473081a275da47153f  preflight.txt
```

The repository-wide `*.log` ignore rule applies to `canonical-gates-l0l3.log`; the log is intentionally force-added as named closure evidence. No broad generated-artifact inclusion is implied.

## Test-side-effect restoration

Several pre-existing tracked benchmark/evidence JSON files are rewritten as a side effect of unrelated scenario tests. Because the pre-run tracked tree was clean, those test-generated changes were restored byte-for-byte after the canonical run and before evidence publication:

- `docs/merger/evidence/2026-10-13-bn004/bn004-investigator-benchmark-report.json`
- `docs/merger/evidence/2026-10-11/a11-a12-scenario-benchmark-report.json`
- `docs/merger/evidence/2026-10-11/b17-b18-evidence-bundle/manifest.json`
- `docs/merger/evidence/2026-10-11/b17-b18-evidence-bundle/results.json`

Their restoration does not alter the canonical execution log or the measured result.

## Boundary

This evidence validates the frozen implementation for canonical L0-L3 only. It does not execute or imply L4/live/containerlab acceptance, production deployment qualification, autonomous operation, or owner merge acceptance.
