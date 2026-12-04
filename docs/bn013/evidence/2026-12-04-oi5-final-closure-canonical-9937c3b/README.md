# BN-013/BN-026 OI-5 corrected final closure canonical evidence (2026-12-04)

## Round identities

- Previously reviewed implementation: `a879965df930ce4f73e613a4585f67abde84071a`
- Main integration update incorporated before correction: PR #109 merge `c6857f8efcab6448ece5ec2aa5e26c376c9dd977` through branch merge `2a7a40c7d00b0b68898d503316be57b796cfa454`
- OI-5 residual production correction: `6be666e1d724ef5fd993f91245e058c7d19eed07`
- BN-005 test-isolation correction and **frozen validated implementation**: `9937c3b952493671fc396680640e1b5395b1a1c6`
- Gate source snapshot: `9937c3b952493671fc396680640e1b5395b1a1c6` into `/tmp/bonsai-ci-src.xysjoj` (ephemeral trusted-local gate snapshot)
- Documentation/evidence publication head: recorded by the commit that adds this directory; exact diff boundary is `9937c3b952493671fc396680640e1b5395b1a1c6..<publication-head>`

## Exact diff boundaries

- Previous reviewed implementation: `a879965df930ce4f73e613a4585f67abde84071a`
- Prior evidence/publication commits and PR #109 integration: `a879965df930ce4f73e613a4585f67abde84071a..2a7a40c7d00b0b68898d503316be57b796cfa454`
- OI-5 residual production correction: `2a7a40c7d00b0b68898d503316be57b796cfa454..6be666e1d724ef5fd993f91245e058c7d19eed07`
- BN-005 test-isolation correction: `6be666e1d724ef5fd993f91245e058c7d19eed07..9937c3b952493671fc396680640e1b5395b1a1c6`
- Final canonical-validated implementation: `9937c3b952493671fc396680640e1b5395b1a1c6`
- Documentation/evidence publication: `9937c3b952493671fc396680640e1b5395b1a1c6..<publication-head>`

## Canonical gate invocation

```bash
CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted \
  --shared-target-dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native \
  l0 l1 l2 l3
```

Trusted-local containerized gate; shared build lane flock held for the run;
prebuilt lbug native bundle verified host-side and in-container. The gate was
allowed to complete without interruption, restart or duplication; exactly one
heavyweight build owner was maintained.

## Dispositions

| Tier | Disposition |
|------|-------------|
| L0 (formatting/policy) | PASS |
| L1 (compilation) | PASS |
| L2 (integration targets + bonsai lib + rbmp crates) | PASS |
| L3 (cross-component integration + python suites) | PASS |
| Full gate exit status | 0 — `ALL REQUESTED GATES PASSED` |
| L4 | NOT_EXECUTED (not part of this milestone boundary) |

- Wall time: 2446 s (~40.8 min), start epoch 1796353274, end epoch 1796355720.
- Rust test execution rows: 2050 passed / 0 failed / 18 ignored across 63
  `test result` lines. This is an aggregate of target executions across the
  canonical tiers, not a unique-test count; ignored tests are pre-existing
  long-running/soak tests excluded by the established gate contract.
- Python suites: 316 passed / 3 skipped / 1 deselected (21.60 s) and
  61 passed / 25 skipped (3.72 s); skipped population is pre-existing
  environment-dependent tests per established gate contract.
- Peak RSS was not separately instrumented by this gate harness invocation;
  host resource policy was enforced through `CARGO_BUILD_JOBS=2` and the
  shared-lane single-owner lock, and no OOM event occurred.
- Raw output: `canonical-gate-l0-l3.raw.txt` (complete canonical stdout/stderr).

## Failed candidate preservation

The first canonical attempt against production correction
`6be666e1d724ef5fd993f91245e058c7d19eed07` failed in L2. Raw output is
preserved unchanged in `failed-candidate-6be666e-l2.raw.txt`. The actual
failure was:

```text
query_deadline_and_request_cancellation_stop_engine_workers ... FAILED
assertion `left == right` failed at tests/bn005_closeout.rs:412
left: 1
right: 0
test result: FAILED. 10 passed; 1 failed
```

The test uses the process-wide `active_diagnostic_queries()` counter. Another
test in the same binary (`shared_explorer_runner_bounds_serialized_unicode_rows`)
also executes explorer-runner queries, so concurrent test scheduling could
make the counter observation nonzero even when the cancelled query lifecycle
under test had completed. The failure evidence is preserved as a test-isolation
failure, not hidden or rerun-to-green.

## BN-005 test-isolation correction

Commit `9937c3b952493671fc396680640e1b5395b1a1c6` makes a test-only correction
in `tests/bn005_closeout.rs`: the two tests that can affect the shared
process-wide diagnostic-query counter share one `tokio::sync::Mutex` and hold
it for their complete query lifecycle. No cancellation, deadline,
worker-termination or resource-bound assertion was weakened; no production
code was changed to make the test pass; no sleeps, retries, ignores or longer
deadlines were added.

The canonical run above passed `bn005_closeout` 11/11 including both affected
tests. As bounded supporting evidence, the already-compiled canonical test
binary was then executed three additional times on the host with normal test
concurrency (`--test-threads 4`), without recompilation. All three complete
binary repetitions passed 11/11; output is in
`bn005-repeat/repeat-3.txt`. This repetition is supporting evidence only and
is not represented as proof that every possible scheduling race is impossible.

## Production corrections included in the validated candidate

Commit `6be666e1d724ef5fd993f91245e058c7d19eed07` contains the final OI-5
production correction on top of the PR #109 integration merge:

- hard worker analysis-admission deadline enforcement before analysis
  admission, including an in-flight fence so admitted analyses cannot be
  expired underneath themselves;
- compare/write terminal expiry against the exact scanned pending-state
  content instead of unconditional state overwrite;
- malformed discovery admission accounting through
  `Oi5MalformedDiscoveryAccounting`, a bounded admission ceiling and explicit
  `StateCeilingNotAdmitted` disposition rather than direct failed-closed
  writes that could crowd out the admitted population;
- targeted regression coverage for those lifecycle/accounting behaviors.

## PR #109 integration confirmation

The validated candidate includes main PR #109: merge commit
`2a7a40c7d00b0b68898d503316be57b796cfa454` has parents
`19293dfd1492cbaf039a93e757132daef8960482` and
`c6857f8efcab6448ece5ec2aa5e26c376c9dd977`, and `c6857f8` is an ancestor of
`9937c3b952493671fc396680640e1b5395b1a1c6`.

## BN-026 matrix verification

The expanded BN-026 coverage matrix remains structurally valid. Focused
verification before publication:

```bash
.venv/bin/pytest tests/test_bn026_igp_protocol_coverage.py
```

Result: 3 passed / 0 failed. The matrix expansion to 60 entries is part of
the PR #109 content incorporated into the validated candidate; this OI-5
closure does not upgrade any protocol implementation disposition.

## Accepted limitations (unchanged)

- FRR OSPFv2 only; manual/API-triggered IGP acquisition; no continuous
  automatic acquisition scheduler.
- Unknown remote clock alignment where provenance is insufficient; BMP
  bracketing without proven uninterrupted continuity.
- No installed-route, LFIB or forwarding verification; no measured
  service-impact claim; no operator UI; no enterprise-scale benchmark.
- Physical database compaction remains outside the logical retention
  guarantee; evidence evicted from the detection retention surface cannot be
  reconstructed.
- Cross-protocol causal qualification is authority-unproven for all capture
  classes in this milestone (no durable authority-generation keys); terminal
  reconciliation results are immutable and are not automatically revised by
  later evidence.
- Central configuration/UI integration for retention runtime overrides is
  deferred to the backlog (environment overrides remain interim).
