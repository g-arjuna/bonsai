# OI-4 residual closure canonical evidence

Scope: final narrow residual closure of the accepted OI-4 deterministic
event-time correlation architecture. This evidence does not claim causal RCA,
restart-safe correlation state, end-to-end exactly-once correlation, complete
incident lifecycle management, generalized multi-protocol correlation,
enterprise-scale performance qualification, L4/live acceptance or production
readiness.

## Frozen identity

- Corrected implementation SHA: `59ba099a2358de613c2545a2b1951c01a11dd427`
- Branch: `feat/bn013-deterministic-event-time-correlation`
- Integration base / `origin/main` at validation start: `e33bbebe240ac686adf908c452ea25d8c083f4c9`
- PR: #107, open non-draft and mergeable at validation time
- Superseded frozen implementation whose earlier canonical evidence is not reused here: `001682562c9a90e015ca9c37cce54d02957588d9`
- Preflight: PASS, `preflight_failures=0`; see `preflight-output.txt`

The implementation delta closes only the owner-specified residuals:
authority-qualified event-time fences and qualified zero-rate corroboration;
post-commit critical operational publication; subject coverage-loss and
retained-byte closure; and fail-closed scoped detection collision behavior.

## Executed canonical command

```bash
/usr/bin/time -v scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Trusted lane: prebuilt verified lbug bundle, sccache active, mold linker,
`ci` cargo profile, `CARGO_BUILD_JOBS=2`, one heavyweight Cargo owner.

## Canonical outcome

| Tier | Outcome |
|---|---|
| L0 source checks | PASS |
| L1 compile/static validation | PASS |
| L2 required behavioral tests | PASS |
| L3 cross-component integration | PASS |
| L4 lab/live acceptance | NOT_EXECUTED |

Final summary: `l0 PASS; l1 PASS; l2 PASS; l3 PASS; ALL REQUESTED GATES PASSED`.
Canonical process exit status: `0`.

## Canonical counts

```text
L2 required population: 49 Rust result lines, combined 1926 passed / 0 failed / 17 ignored / 1134 filtered out
Complete bonsai library inside L2: 1161 passed / 0 failed / 12 ignored / 0 filtered out
Focused igp::tests pre-pass inside L2: 38 passed / 0 failed / 1 ignored / 1134 filtered out
L3 cross-component integration: 14 result lines, 82 passed / 0 failed / 1 ignored
Python/browser outputs: 4 passed; 62 passed + 24 skipped; 316 passed + 3 skipped + 1 deselected
```

The L2 population overlaps the complete library, focused IGP pre-pass,
RustyBMP populations and integration targets; do not treat those overlapping
populations as independent unique tests. Ignored/skipped/deselected/filtered
tests are not counted as passes. Detail: `test-count-summary.txt`.

## Focused residual verification before canonical freeze

All focused verification below ran against implementation content committed as
`59ba099a2358de613c2545a2b1951c01a11dd427`; exact logs are incorporated in the
commit evidence and build-times records rather than claiming canonical rerun
separately.

- `event_time_correlation::tests::`: 28 passed / 0 failed.
- `critical_oper_status_publication_waits_for_successful_graph_commit`: 1 passed / 0 failed.
- `same_external_device_in_distinct_episode_scopes_fails_closed_for_speaker_scope`: 1 passed / 0 failed.
- Complete library pre-canonical run: 1161 passed / 0 failed / 12 ignored.
- `tests/event_time_correlation_resource.rs`: 2 passed / 0 failed.
- `tests/gnmi_subscription_e2e.rs`: 6 passed / 0 failed.
- `cargo check -p bonsai --lib --offline`: PASS.

A cargo invocation with two independent test-name filters was invalid Cargo
usage and was superseded by separate successful filters; it is not counted as
a product failure or a pass.

## Residual closure outcomes

1. **Event-time fences across authority replacement:** finalized boundaries and
   event-time progress are authority-domain qualified. A verified replacement
   execution with a lower device clock is not permanently fenced by an obsolete
   execution; unpositioned evidence uses the explicit zero authority domain and
   cannot share verified fences. Late-evidence protection remains active within
   the applicable authority/continuity domain.
2. **Metric corroboration qualification:** zero-rate corroboration is restricted
   to qualified traffic-rate measurements with compatible subject, authority,
   continuity, time domain, units, semantic family, coverage and validity.
   Zero errors/discards and incompatible executions remain context, not positive
   corroboration.
3. **Critical lifecycle publication:** critical oper-status compatibility
   publication is staged post-commit. A rolled-back graph transaction does not
   publish projection-qualified evidence; retry publishes exactly once after a
   successful commit.
4. **Resource and scope closure:** lower-priority capacity rejection marks
   affected-subject coverage loss; retained-byte accounting includes empty
   subject shells and bookkeeping; same external device identity colliding in
   distinct canonical scopes fails closed for speaker-scoped detection reads.

## Canonical resource measurements

Measured by `/usr/bin/time -v` around the complete trusted-lane invocation:

- Wall-clock elapsed: 32:06.67 (1926.67 seconds)
- Maximum resident set size: 7,952,708 KiB
- User CPU: 3,533.90 seconds; system CPU: 504.41 seconds
- Exit status: 0

These are validation-resource measurements, not enterprise-scale performance
claims.

## Artifacts

- Canonical stdout/stderr: `canonical-gates-l0l3.log`
- Exit/wall/time: `canonical-exit.txt`, `canonical-wall-seconds.txt`, `canonical-time.txt`
- Count extraction: `test-count-summary.txt`
- Preflight: `preflight-output.txt`, `preflight-script.sh`
- Environment/cache: `environment.txt`, `sccache-stats-after.txt`
- Identity/diffstat: `implementation-commit-stat.txt`, `pr-diffstat-vs-mergebase.txt`

SHA-256 sums for immutable evidence artifacts are in `SHA256SUMS.txt` (the
README itself is not included in the hashed input set).
