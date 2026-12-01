# OI-1/OI-2 critical interface receipt residual-closure canonical evidence

Scope: provenance-bearing gNMI interface oper-state observations only,
acquired through the remote collector-only deployment path. This evidence does
not claim universal telemetry durability, complete historical retention,
multi-tenant graph identity, exactly-once downstream processing, L4/live
acceptance or production readiness.

## Frozen identity

- Frozen implementation SHA: `f95b9ffb8283e92fcef3834eb1c9e2abc8f3af22`
- Branch: `feat/bn008-operational-evidence-durable-receipt`
- Verified integration base from independent review: `f860aca0ce3b3c75b7fe99151bc953acff7b60bf`
- `origin/main` at preflight/gate start: `16fba004f1815bec1900c08830a0a1d6f041fc11`
- Observed merge-base: `f860aca0ce3b3c75b7fe99151bc953acff7b60bf`
- Base stability note: `origin/main` advanced from the verified base to
  `16fba00` before the gate only through documentation changes
  (`BONSAI_BACKLOG.md` and `docs/architecture/NOKIA_SR_SKILLS_RESEARCH_2026-12-01.md`).
  The advance contains no Rust, protocol, configuration, CI or test changes,
  so the observed merge-base remained the verified implementation base.
- Preflight: PASS, `preflight_failures=0`; see `preflight.txt` and
  `preflight-script.sh`.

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

```text
L2 required integration targets: 38/38 result lines; passed=591 failed=0 ignored=2 filtered=0
L3 required integration targets: 14/14 result lines; passed=82 failed=0 ignored=1 filtered=0
Complete bonsai library: passed=1082 failed=0 ignored=12 filtered=0
Focused igp::tests pre-pass: passed=38 failed=0 ignored=1 filtered/not-run=1055
Python/browser output: 4 passed in 0.16s
Python/browser output: 62 passed, 24 skipped in 1.86s
Python/browser output: 316 passed, 3 skipped, 1 deselected, 8 warnings in 18.51s
```

No Rust test failures occurred. Ignored tests remained ignored; skips,
deselections and filtered tests were not counted as passes.

## Pre-freeze focused verification

These focused populations were executed before freeze on the residual-corrected
implementation binary. The final explicit stale-admission-boundary consolidation
was then compiled exactly as `f95b9ffb8283e92fcef3834eb1c9e2abc8f3af22`;
canonical L0-L3 is the authoritative same-SHA complete validation. Details and
superseded attempts are in `superseded-attempts.txt` and `focused-logs/`.

| Population | Result |
|---|---:|
| Write-coordinator critical execution tests | 5 passed / 0 failed |
| Graph/SQLite residual filters | 4 passed / 0 failed |
| BN-021g focused residual filters | 10 passed / 0 failed |
| Complete `bn021g_collector_trust_foundation` | 42 passed / 0 failed / 0 ignored |
| Exact frozen SHA `cargo check -p bonsai --lib --profile ci --offline` | PASS in 54.83 s |

Complete BN-021g direct binary execution before freeze took 117.31 s test time /
117.40 s wall, peak RSS 1,113,552 KiB.

## Resource and wall-time measurements

Measured by `/usr/bin/time -v` around the complete trusted-lane gate invocation:

- Wall-clock elapsed: 27:36.18 (1656 seconds; `canonical-wall-seconds.txt`)
- Maximum resident set size: 7,594,140 KiB
- CPU use: user 3,328.93 s, system 428.11 s, about 226% CPU
- Exit status: 0
- No OOM event or swap-out was reported by `/usr/bin/time` (`Swaps: 0`)

sccache was active; exact counters are in `preflight.txt`. Cache effectiveness
is not overstated for this changed-code run.

## Evidence artifacts and integrity

- Canonical stdout/stderr: `canonical-gates-l0l3.log`
- Canonical exit status: `canonical-exit.txt`
- Canonical wall seconds: `canonical-wall-seconds.txt`
- `/usr/bin/time -v`: `canonical-time.txt`
- Test-count extraction: `test-count-summary.txt`
- Preflight output: `preflight.txt`
- Preflight executable specification: `preflight-script.sh`
- Focused logs: `focused-logs/`
- Complete BN-021g pre-freeze log: `bn021g-complete.log`
- Environment: `environment.txt`
- Superseded attempts: `superseded-attempts.txt`

SHA-256 sums for immutable evidence artifacts (computed before this README was
written; the README itself is not part of the hashed input set):

```text
17a86ee1e7493963c11ecde67b186b9ac7bab3565262d79a9f223889120fb5f4  bn021g-complete.log
a60cefce29516307daf70f112275e1503e65d75d6b50aeed13810c524a230280  bn021g-complete-time.txt
9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa  canonical-exit.txt
c4f2bf3381f56df374400376e9805da35ade49235d89e0881f78c0eca9b8530c  canonical-gates-l0l3.log
831ee9dfea5f88e481be2c9602500d4d82476b1c5dcee36d434cbbc34fc66fc2  canonical-start-epoch.txt
0609f91dd4f6ed88ce9d2b73c00b8536e42f88b2424a3bbc568aea8d2d79efbd  canonical-time.txt
340fd46047478c53c266ffc066953848ef96370426f4467ceadb1c616d017154  canonical-wall-seconds.txt
6a11669fab8afc783cc6d658b585eb3139f15493d012520cdb5031177588126e  environment.txt
ff83d63f265ea1e2f153afce656e72ee7e1760503f830fae950acd69503031b4  implementation-commit-stat.txt
6dccdc561dd3fdc9f29a23f2ad6c4d63304ce13e992aff2d5547ff14a3c13444  pr-diffstat-vs-mergebase.txt
798d6446acf8de870c0c12ea5ff5de0b07103bdbb55eac9808a711c77304fca1  preflight-script.sh
19da4d5c555464d7e3e9073c6f9225033261a01af06ee8f8b4c122e9ba272dd3  preflight.txt
9502ad20a242e1fc0254c7b863b7998b79e8e3509ecf20f1ff6813f075e8ee99  superseded-attempts.txt
117455958dcdd5b03913b76be8eb35b0c1f875e1912085b80648e6ee18cee983  test-count-summary.txt
c37cb5affbcb79fcb04b57cfbd8584522525df55e5012efa8546d9d36c9074ba  focused-logs/bn021g-focused.log
b205a6f7495a60321491c50b4e76cc4ebae37ffcb1ae4a1f797e3cc2c9873312  focused-logs/library-residual.log
8507808e8fa8fd92af323db3b72a9a17d4d737939c00155ffce391dfa5b34b2d  focused-logs/write-coordinator.log
```

The repository `*.log` ignore rule has a narrow pre-existing exception for
`docs/bn008/evidence/**/*.log`; no broad generated-artifact inclusion is implied.

## Test-side-effect restoration

The L3 workflow suites rewrote four older tracked benchmark/evidence JSON files
under `docs/merger/evidence/2026-10-11` and `docs/merger/evidence/2026-10-13-bn004`.
Those files were restored with `git restore` immediately after the gate and were
not included in the publication commit. The restoration does not alter the test
results recorded in the canonical log.

## Boundary

This evidence validates the frozen implementation for canonical L0-L3 only. It
does not execute or imply L4/live/containerlab acceptance, production deployment
qualification, autonomous operation, or owner merge acceptance.
