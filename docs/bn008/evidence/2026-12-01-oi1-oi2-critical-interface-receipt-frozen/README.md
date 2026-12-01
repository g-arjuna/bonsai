# OI-1/OI-2 frozen critical interface receipt corrective validation

Scope: provenance-bearing gNMI interface oper-state observations only,
acquired through the remote collector-only deployment path. This evidence does
not claim universal telemetry durability, complete historical retention,
multi-tenant graph identity, exactly-once downstream processing, canonical
L0-L3 acceptance or live operational acceptance.

## Source identity

- Branch: `feat/bn008-operational-evidence-durable-receipt`
- Integration base / merge-base: `f860aca0ce3b3c75b7fe99151bc953acff7b60bf`
- Frozen implementation commit: `1a7f4b4b0579d9336c0ac680fdb639ba26803f3f`
- First corrective implementation commit in this session: `86b4fbe3b2ba85b7c999d7e23b2d788415da0442`
- Follow-up test-only corrective commit: `1a7f4b4b0579d9336c0ac680fdb639ba26803f3f`
- Evidence commit: recorded by the commit containing this file
- Canonical L0-L3: NOT_EXECUTED
- L4/live qualification: NOT_EXECUTED

`1a7f4b4` changes only `tests/gnmi_selective_acquisition.rs` relative to
`86b4fbe` (the second reconnect wait was aligned with the production bounded
exponential backoff). No production source changed in that follow-up commit.
During the final broad test executions, documentation/evidence files were
uncommitted but no Rust production or Rust test source differed from the
frozen implementation commit except the already committed test-only correction.
The full test populations below were executed after `1a7f4b4` was committed.

All Cargo commands used the trusted shared lane, CI profile,
`CARGO_BUILD_JOBS=2`, offline Cargo and prebuilt Ladybug bundle
`2b38794b29bd`. Environment details are in `environment.txt`.

## Results

### Focused post-commit frozen checks

The already compiled library test binary for the frozen implementation content
was executed directly after commit:

```bash
/home/arjuna/.cache/bonsai-ci/build-lane/ci/deps/bonsai-07724355d9f0da6c \
  critical_interface --test-threads=2
/home/arjuna/.cache/bonsai-ci/build-lane/ci/deps/bonsai-07724355d9f0da6c \
  delayed_stale_sequence_does_not_redefine_lifecycle_predecessor --nocapture
```

Result: PASS. Four previously failed graph tests passed, and the exact delayed
lifecycle regression passed. Aggregate wall 8.90 s; maximum RSS 1,755,608 KiB.
Logs: `focused-logs/postcommit-critical-interface.log`,
`focused-logs/postcommit-delayed-lifecycle.log`,
`focused-logs/postcommit-focused-time.txt`.

The four previously failed tests were:

- `critical_interface_delete_projects_explicit_withdrawal` — PASS
- `critical_interface_replay_is_idempotent_by_source_position` — PASS
- `ordinary_and_critical_interface_evidence_share_one_graph_entity` — PASS
- `stale_critical_interface_observation_cannot_overwrite_newer_projection` — PASS

### Focused warmed library populations

Commands had the form:

```bash
scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci \
  <filter> -- --test-threads=2
```

Aggregate wall: 87.60 s; max RSS 1,547,828 KiB. Logs are under
`focused-logs/`.

| Filter | Result |
|---|---:|
| `critical` | 28 passed / 0 failed / 1060 filtered |
| `observation_receipt` | 4 passed / 0 failed / 1084 filtered |
| `atomic_admission` | 3 passed / 0 failed / 1085 filtered |
| `replay` | 16 passed / 0 failed / 1072 filtered |
| `projection` | 6 passed / 0 failed / 1082 filtered |
| `authority` | 20 passed / 0 failed / 1068 filtered |

These substring filters include adjacent pre-existing risk-linked tests; that
is visible in the logs.

### Complete library test binary

```bash
/usr/bin/time -v -o full-library-time.txt \
  scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci -- \
  --test-threads=2 --nocapture
```

Result: PASS.

- Wall: 624.88 s
- Compile: 4m44s
- Test execution: 333.16 s
- Counts: **1076 passed / 0 failed / 12 ignored / 0 measured / 0 filtered**
- Maximum RSS: 6,623,692 KiB
- Exit status: 0
- Log: `full-library-test.log`

The 12 ignored tests are explicit pre-existing live/resource-gated tests, not
critical receipt regressions counted as passes.

### Complete BN-021g collector trust integration binary

```bash
/usr/bin/time -v -o bn021g-time.txt \
  scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test -p bonsai --test bn021g_collector_trust_foundation \
  --offline --profile ci -- --test-threads=1 --nocapture
```

Result: PASS.

- Wall: 129.87 s (warm reuse)
- Compile: 17.34 s
- Test execution: 106.01 s
- Counts: **36 passed / 0 failed / 0 ignored / 0 measured / 0 filtered**
- Maximum RSS: 2,618,544 KiB
- Exit status: 0
- Logs: `bn021g-full.log`, `bn021g-time.txt`

This population includes durable acceptance, exact duplicate, immutable-field
conflict (payload, source event time, collector receipt time, structured gNMI
path and delete semantics), same-position conflicting identity, baseline /
transition / reconnect lifecycle, delayed stale evidence retention, canonical
target and external identity enforcement, replay revocation suppression and
authority restoration behavior.

### Complete gNMI selective-acquisition integration binary

```bash
/usr/bin/time -v -o gnmi-selective-time.txt \
  scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test -p bonsai --test gnmi_selective_acquisition \
  --offline --profile ci -- --test-threads=1 --nocapture
```

Result: PASS.

- Wall: 384.59 s
- Compile: 5m42s
- Test execution: 36.52 s
- Counts: **22 passed / 0 failed / 0 ignored / 0 measured / 0 filtered**
- Maximum RSS: 3,039,228 KiB
- Exit status: 0
- Logs: `gnmi-selective-full.log`, `gnmi-selective-time.txt`

The real mock-gNMI producer regression
`critical_durable_admission_failure_degrades_only_affected_producer_session`
passed. It exercises positive-update and explicit-delete durable admission
failure, affected-session failure lifecycle, no false uninterrupted synchronized
coverage, bounded reconnects with fresh session identities, unrelated-session
continuity and exact successful admission accounting. The focused pre-run log
is retained as `gnmi-producer-focused.log`.

## Superseded failed attempts

See `superseded-attempts.txt`. Three real failed attempts were observed and
corrected: the absent-row authority-state validation failure, the projection
completion SQL parameter mismatch, and the producer regression reconnect
deadline defect. The complete original logs for those superseded attempts were
overwritten in the temporary evidence directory by later same-path passing
logs and are not fabricated here.

## Behavioral limitations explicitly retained

- Remote collector-only durability scope; combined-mode local acquisition is
  outside the durability claim.
- Canonical graph projection uses the existing `management-address:interface`
  entity. Scoped evidence identity is preserved, but conflicting same-address
  scoped subjects cannot currently be represented as independent current-state
  graph authorities and are suppressed rather than merged or duplicated.
- Authority ordering uses core-owned authority epoch/instance, verified
  collector-session generation and execution generation before collector-local
  transport epoch/sequence. Collector-local epochs are not compared across
  independent authority domains.
- Legacy graph rows are the narrow explicit all-zero `legacy` shape. Partial,
  negative, contradictory, unexpectedly typed or unreadable authority metadata
  fails closed.
- Positive receipt retention is fail-closed and bounded, but no safe long-term
  reclamation exists; SQLite page/WAL growth is not independently bounded.
- Projection recovery is bounded and fair, but startup replay is only an
  initial bounded pass and may coexist with live ingestion under source-position
  and authority fencing.
- Downstream alarm, detection, correlation, broadcast and SSE consumers remain
  best-effort; end-to-end exactly-once downstream events are not claimed.
- L4/live qualification and physical power-loss qualification remain
  NOT_EXECUTED.
