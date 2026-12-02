# OI-4 deterministic event-time correlation canonical evidence

Scope: bounded deterministic event-time association of verified critical
physical-interface lifecycle transitions with qualified typed interface metric
intervals. This evidence does not claim causal RCA, restart-safe correlation
state, end-to-end exactly-once correlation, complete incident lifecycle
management, generalized multi-protocol correlation, positively authenticated
syslog/SNMP corroboration, enterprise-scale performance qualification,
L4/live acceptance or production readiness.

## Frozen identity

- Frozen implementation SHA: `001682562c9a90e015ca9c37cce54d02957588d9`
- Branch: `feat/bn013-deterministic-event-time-correlation`
- Verified integration base / observed merge-base: `e33bbebe240ac686adf908c452ea25d8c083f4c9`
- `origin/main` at preflight and gate start: `e33bbebe240ac686adf908c452ea25d8c083f4c9`
- Base advance before canonical validation: none
- PR: #107
- Preflight: PASS, `preflight_failures=0`; see `preflight-output.txt` and `preflight-script.sh`

Freeze lineage note: the implementation content was frozen in three successive
commits — `79cbdb2` (corrected implementation + evidence docs), `f0d5362`
(test-only BN-005 scope-aware contract alignment), `02abc1d` (build-time
measurement rows) and `0016825` (rustfmt of the same test file). No production
source changed after `79cbdb2`; the canonical cycle below validates the final
frozen SHA end to end. The superseded first canonical attempt on `79cbdb2`
(L0–L2 PASS, L3 FAIL on the superseded BN-005 denial assertion) is preserved in
`superseded-canonical-attempt-79cbdb2.log` and `superseded-attempts.txt`.

## Executed canonical command

```bash
/usr/bin/time -v scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Trusted lane identity:

- Lane/target directory: `/home/arjuna/.cache/bonsai-ci/build-lane`
- lbug mode: prebuilt native bundle (content-verified at preflight)
- Cargo profile: `ci`
- `CARGO_BUILD_JOBS=2`
- rustc wrapper: sccache configured and active; never bypassed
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

## Canonical test counts

```text
Complete bonsai library: 1155 passed / 0 failed / 12 ignored / 0 filtered (102.84s)
L2 required population (38 integration targets + focused igp::tests pre-pass
  + complete library + rbmp crates): 49 result lines, combined
  1920 passed / 0 failed / 17 ignored
L3 cross-component integration (14 targets): 82 passed / 0 failed / 1 ignored
Python/browser output: 4 passed in 0.17s
Python/browser output: 62 passed, 24 skipped in 2.40s
Python/browser output: 316 passed, 3 skipped, 1 deselected, 8 warnings in 19.35s
```

No Rust test failures occurred. Ignored tests remained ignored; skips,
deselections and filtered tests were not counted as passes. Per-tier detail is
in `test-count-summary.txt`. The scope-aware BN-005 detection-filtering
regression passed inside the canonical L3 population.

## Focused OI-4 verification on the same implementation content

| Population | Result |
|---|---:|
| library `event_time_correlation` filter | 24 passed / 0 failed |
| library combined focused filters (incl. typed_metric_interval_broadcast, stable_detection_identity, observability_tests, write_coordinator) | 35 passed / 0 failed |
| `tests/event_time_correlation_resource.rs` complete | 2 passed / 0 failed |
| `tests/gnmi_subscription_e2e.rs` complete | 6 passed / 0 failed |
| `tests/bn005_deployment_and_scope_hardening.rs::test_bn005_strict_scope_parsing_default_deny_and_readonly_transactions` | 1 passed / 0 failed |

The production-path regression verifies `finalization=event_time_progress`
under continuous metric traffic, idempotent episode replay, authorized viewer
query, scoped positive/negative authorization and unauthenticated 401. The
focused populations executed against the same implementation content as the
frozen SHA (test-only formatting/contract-alignment deltas do not alter the
correlation implementation). Focused logs are in `focused-logs/`.

## Canonical resource and wall-time measurements

Measured by `/usr/bin/time -v` around the complete trusted-lane gate
invocation (`canonical-time.txt`):

- Wall-clock elapsed: 32:09.96 (1,930 seconds; `canonical-wall-seconds.txt`)
- Maximum resident set size: 7,350,024 KiB
- CPU use: user 3,570.93s, system 497.49s
- Exit status: 0

Post-freeze focused execution of the OI-4 integration binaries at the frozen
SHA (`focused-logs/oi4-integration-binaries-frozen*.log`):

- `tests/event_time_correlation_resource.rs`: 2 passed / 0 failed
- `tests/gnmi_subscription_e2e.rs` complete binary: 6 passed / 0 failed in 129.39s
- Wall 2:46.71, peak RSS 3,078,156 KiB, exit 0

Correlator workload measurements (synthetic bounded workloads, not enterprise
throughput claims) are recorded in
`../2026-12-02-oi4-deterministic-correlation/resource-verification.md`: the
controlled 640-input workload completes in tens of milliseconds within all
configured bounds, and the repeated-pressure/slow-consumer regression verifies
every retained population stays within its configured cap with explicit
coverage and output-capacity loss accounting.

## Corrective closure represented by the frozen implementation

The frozen implementation closes the residual OI-4 review findings within the
existing architecture:

- Bounded event-time finalization independent of interface inactivity;
  processing-idle fallback is labeled incomplete coverage, never current-state
  proof. Episode lifecycle distinguishes finalized association, witnessed
  recovery, historically open failure and current operational state.
- Revision-aware metric evidence lifecycle: only positively eligible finalized
  typed intervals plus explicit invalidation/lifecycle revisions are consumed;
  provisional evidence never suppresses finalized corroboration; graph emission
  reflects committed accepted merge effects, not attempted projections.
- Authority/continuity preservation: authority epoch/instance, session/
  execution generation and collector ordering retained; ordering never resolves
  by device-clock rollback or fingerprint sort; missing lifecycle is
  unqualified, not a witnessed transition.
- Honest relationship semantics: prior/subsequent compatible UP is not
  contradictory; temporal overlap alone is metric context; only the narrow
  deterministic zero-rate rule qualifies positive corroboration; per-episode
  time ranges describe only evidence actually associated.
- Complete retained-state accounting across active evidence, unresolved
  evidence, pending outputs, duplicate/finalization bookkeeping, subject keys
  and variable-length strings; oversized evidence explicitly rejected.
- Explicit broadcast/capacity/output coverage-loss propagation; detection
  persistence failure bounded-retried through the write coordinator without
  blocking critical receipt infrastructure.
- Idempotent stable-episode persistence: identical replay returns the existing
  detection id; contradictory content for the same identity fails closed.
- Association-only downstream interpretation: no incident-root promotion, no
  auto-investigation, no remediation routing, no double-counting with legacy
  interface_down rows; incident grouping labeled temporal-proximity candidate.
- Fail-closed scoped detection authorization: /api/detections is scope-aware,
  restricted read keys evaluate the route and receive only exact
  canonical-device episode matches; legacy rows and foreign/alias scopes fail
  closed.

## Evidence artifacts and integrity

- Canonical stdout/stderr: `canonical-gates-l0l3.log`
- Canonical exit status: `canonical-exit.txt`
- Canonical wall seconds: `canonical-wall-seconds.txt`
- `/usr/bin/time -v`: `canonical-time.txt`
- Test-count extraction: `test-count-summary.txt`
- Preflight output: `preflight-output.txt`
- Preflight executable specification: `preflight-script.sh`
- Focused logs: `focused-logs/`
- Environment: `environment.txt`
- sccache final counters: `sccache-stats-after.txt`
- Superseded canonical attempt (79cbdb2, L3 FAIL on superseded BN-005 denial contract): `superseded-canonical-attempt-79cbdb2.log`, `superseded-attempts.txt`
- Implementation commit stat: `implementation-commit-stat.txt`
- PR diffstat versus merge-base: `pr-diffstat-vs-mergebase.txt`

SHA-256 sums for immutable evidence artifacts (computed before this README was
written; the README itself is not part of the hashed input set) are in
`SHA256SUMS.txt`.
