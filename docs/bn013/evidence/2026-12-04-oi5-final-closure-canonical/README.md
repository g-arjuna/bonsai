# BN-013/BN-026 OI-5 final closure canonical evidence (2026-12-04)

## Round identities

- Reviewed production SHA: `e7d252ab88e12540d1e77fadbc1fac66d578b632`
- Prior published evidence head: `50e8ea027f18cdd615c2f8e9f57beed291d0d65d`
- **Frozen validated implementation SHA: `a879965df930ce4f73e613a4585f67abde84071a`**
- Integrated main at engagement start: `5d55b2263f10b0c9788affc1fb230cab4b641661`
- Gate source snapshot: `a879965df930ce4f73e613a4585f67abde84071a` into
  `/tmp/bonsai-ci-src.R1n2k3` (ephemeral gate snapshot; raw log records it).

## Canonical gate invocation

```bash
CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted \
  --shared-target-dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native \
  l0 l1 l2 l3
```

Trusted-local containerized gate; shared build lane flock held for the run;
prebuilt lbug native bundle `2b38794b29bd` verified host-side and in-container.
No source changes during validation; exactly one canonical cycle was executed
against this SHA.

## Dispositions

| Tier | Disposition |
|------|-------------|
| L0 (formatting/policy) | PASS |
| L1 (compilation) | PASS |
| L2 (38 integration targets + bonsai lib + rbmp crates) | PASS |
| L3 (14 integration targets + python suites) | PASS |
| Full gate exit status | 0 — `ALL REQUESTED GATES PASSED` |
| L4 | NOT_EXECUTED (not part of this milestone boundary) |

- Wall time: 2946 s (~49.1 min), start 1796305961 end 1796308907 (epoch s).
- Rust test population: 2049 passed / 0 failed / 18 ignored across 64
  test-result lines (ignored population is pre-existing long-running/soak
  tests excluded by the established gate contract, not new skips).
- Python suites: 316 passed / 3 skipped / 1 deselected (19.10 s) and
  61 passed / 25 skipped (2.63 s); skipped population is pre-existing
  environment-dependent tests per established gate contract.
- Peak RSS: not separately instrumented by the gate harness in this run;
  host resource policy was enforced via `CARGO_BUILD_JOBS=2` on the shared
  lane and no OOM events occurred.
- Raw output: `canonical-gate-l0-l3.raw.txt` (complete, including per-tier
  compilation and test output).

## Focused pre-freeze regression matrix (same implementation content)

Executed on the build lane (`--profile ci`) immediately before freeze:

- `cargo test -p bonsai --lib temporal_ --offline`: 40 passed / 0 failed,
  including conditional reclamation reactivation/index-reference race,
  pending-scan rotation beyond the first page with retry-before-limit,
  pending admission ceiling, missing-baseline deadline expiry, BMP bounded
  record scanning, coverage-summary exhaustion global uncertainty fallback,
  terminal-state conditional reclamation, fixture-backed production
  retention/episode/reconciliation/restart path.
- `cargo test -p bonsai --test bn013_oi5_api --offline`: 5 passed / 0 failed,
  including restricted tenant/VRF key scope enforcement, revoked binding and
  conflicting operational scope fail-closed behavior, foreign-device crowding
  prefiltering, unregistered-device/missing-authority fail-closed behavior.

## Residual defect corrections in the frozen SHA

1. Conditional reclamation: `delete_config_item_if_exact_class` replaced by
   `delete_config_item_if_contract` (`src/graph/mod.rs`) validating id, class,
   version, content, disabled state and active index reference inside one
   serialized graph write transaction; applied to snapshot tombstones and
   terminal reconciliation states. Tombstone admission accounting is
   conservative (overcount on crash fails closed).
2. Durable scheduling: bounded paging over the full admitted pending
   population, retry eligibility before the scheduling limit, explicit
   pending admission ceiling with fail-closed overload, deadline terminal
   dispositions for missing baseline/after-capture/evicted evidence, and
   retryable read-failure backoff distinguished from confirmed eviction.
3. Revision lifecycle: narrowed to finalized snapshot-pair reconciliation.
   Terminal results are immutable; BMP journal byte length is not used as
   evidence identity; revision semantics are exposed in the query API.
   Automatic evidence-triggered terminal revision is deferred to the backlog.
4. Authority fencing: live-acquisition captures lack durable authority
   generation keys in this milestone, so cross-protocol causal qualification
   is explicitly authority-unproven while analytical observations (including
   positive capture/receipt temporal ordering) are retained. Query-time
   binding fencing is preserved; restricted keys, revoked bindings and
   conflicting scopes fail closed.
5. Coverage accounting: bounded global fallback
   (`GLOBAL_GAP_EVICTION_SCOPE_KEY`) preserves uncertainty when scope-specific
   eviction accounting is exhausted; historical comparisons overlapping lost
   accounting remain uncertain.
6. Resource ceilings: genuinely bounded BMP record scanning; whole-response
   byte ceiling including pending entries with explicit truncation and
   bounded-query limitation signaling.

## Accepted limitations (carried forward, honestly represented)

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
  later evidence (automatic revision processing is deferred to the backlog).
- Central configuration/UI integration for retention runtime overrides is
  deferred to the backlog (environment overrides remain interim).

Prior evidence rounds, including `2026-12-04-oi5-residual-closure`, are
preserved unchanged.
