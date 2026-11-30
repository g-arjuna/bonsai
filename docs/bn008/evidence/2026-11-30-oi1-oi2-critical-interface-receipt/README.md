# OI-1/OI-2 critical interface receipt corrective validation

Scope: provenance-bearing gNMI interface oper-state observations only,
acquired through the remote collector-only deployment path. This is not
universal telemetry durability, whole-product historical retention,
exactly-once downstream processing or live operational acceptance.

## Tested repository state

- Branch: `feat/bn008-operational-evidence-durable-receipt`
- Integration base: `f860aca0ce3b3c75b7fe99151bc953acff7b60bf`
- Initial implementation commit: `d5bd492`
- Corrected implementation commit under validation: `3c7155e9e6e057c10623c3e37fb1b5737b970ac8`
- Evidence commit: recorded by the follow-up evidence commit that contains this file
- Canonical L0-L3: NOT_EXECUTED for this increment
- L4/live qualification: NOT_EXECUTED

The validation commands were run against the working tree immediately before
it was committed as `3c7155e9e6e057c10623c3e37fb1b5737b970ac8`; no source file
changed between the test run and that commit. This evidence commit changes
documentation/evidence only.

## Final corrected validation results

All commands used the trusted shared build lane, prebuilt Ladybug bundle
`2b38794b29bd`, offline Cargo, CI profile and mold/sccache configuration.
`CARGO_BUILD_JOBS=2` was used for the initial full-library compile. The lane
serialized heavyweight Cargo ownership.

### Full library test binary

Command:

```bash
CARGO_BUILD_JOBS=2 scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  cargo test -p bonsai --lib --offline --profile ci -- --test-threads=2 --nocapture
```

Result: PASS.

- Compile: `Finished ci profile ... in 5m 47s`
- Test execution: 288.01 s
- Segment-sum wall time: approximately 635 s (compile plus test execution;
  the command was not wrapped in `/usr/bin/time`)
- Counts: **1060 passed / 0 failed / 12 ignored / 0 measured / 0 filtered**
- Test binary: `/home/arjuna/.cache/bonsai-ci/build-lane/ci/deps/bonsai-07724355d9f0da6c`
- Monitored aggregate rustc peak RSS for the final library compile:
  **6,553,228 KiB**
- Full log: `full-library-test.log`

The 12 ignored tests are pre-existing explicit live/resource-gated tests in
the wider library population, not skipped critical-receipt regressions. One
intentional write-lock-poison test printed panic text from a controlled
negative test while the test itself passed; the final result remained zero
failures.

### Complete BN-021g collector trust integration binary

Command:

```bash
/usr/bin/time -v -o /tmp/oi-measure/bn021g-time.txt \
  scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  cargo test -p bonsai --test bn021g_collector_trust_foundation --offline --profile ci -- \
  --test-threads=1 --nocapture
```

Result: PASS.

- Wall time: **8m42.80s** (`522.80 s`)
- Compile: `Finished ci profile ... in 6m 54s`
- Test execution: 100.24 s
- Counts: **35 passed / 0 failed / 0 ignored / 0 measured / 0 filtered**
- Maximum resident set size reported by `/usr/bin/time`: **2,641,100 KiB**
- Exit status: 0
- Logs: `bn021g-full.log`, `bn021g-time.txt`

This was the complete integration binary, including the pre-existing
collector identity, transport-principal, revocation, capability, assignment,
canonical telemetry and lifecycle tests in addition to the new critical
receipt tests. The critical coverage included durable acceptance, exact
idempotent duplicate, contradictory same-position rejection, unauthorized or
noncanonical target denial, structured-gNMI-path rejection, malformed critical
payload terminal rejection, replay suppression after revocation and restored
inventory-owned metadata when authority is legitimately restored.

### Focused regression filters using the warmed corrected binary

Commands had the form:

```bash
/usr/bin/time -f 'wall_seconds=%e max_rss_kib=%M exit=%x' -o <time-file> \
  scripts/ci/build-lane.sh --lbug-native ~/.cache/bonsai-ci/lbug-native -- \
  cargo test -p bonsai --lib --offline --profile ci <filter> -- --test-threads=2
```

Results:

| Filter | Counts | Test execution | Wall incl. Cargo/lane | Max RSS |
|---|---:|---:|---:|---:|
| `critical` | 25 passed / 0 failed / 1047 filtered | 6.40 s | 15.53 s | 1,514,048 KiB |
| `observation_receipt` | 3 passed / 0 failed / 1069 filtered | 1.98 s | 10.03 s | 120,500 KiB |
| `collector_queue` | 2 passed / 0 failed / 1070 filtered | 0.05 s | 10.58 s | 120,572 KiB |
| `replay` | 15 passed / 0 failed / 1057 filtered | 5.48 s | 14.51 s | 1,465,328 KiB |
| `projection` | 4 passed / 0 failed / 1068 filtered | 4.68 s | 12.80 s | 1,224,008 KiB |
| `drain_retains` | 11 passed / 0 failed / 1061 filtered | 3.47 s | 11.74 s | 954,804 KiB |

Logs and per-command timing files are in `focused-logs/`; a consolidated
summary is `focused-summary.txt`. Some substring filters also select adjacent
pre-existing tests, which is visible in the logs and is not hidden.

## Risk-linked behavior covered by the final full/focused populations

The final corrected populations passed tests covering, among other things:

- collector epoch allocation restart ordering and corrupt epoch-state fail-closed behavior;
- journal-first critical admission before volatile fanout;
- failed durable admission not publishing through a separate broadcast tap;
- monotonic collector positions across grouped updates;
- critical append byte-bound backpressure;
- expired critical evidence retained rather than silently evicted;
- collector queue restart replay and acknowledgement;
- expired-record checkpoint holes;
- checksum corruption fail-closed behavior;
- corrupt acknowledgement fail-closed behavior;
- generationed compaction rejecting a stale batch acknowledgement;
- missing checkpointed generation fail-closed behavior;
- orphaned rewritten generation ignored until checkpoint publication;
- torn final record rejection;
- legacy generation-zero queue readability/migration;
- exact v7 durable, duplicate and terminal dispositions;
- retained batches for aggregate accounting mismatch, impossible counts,
  protocol-version skew, outcomes without critical records, legacy core
  without outcomes, missing outcomes, duplicate outcome identity, unknown or
  malformed outcomes, outcome-count contradictions, router overload and
  retryable core failure;
- SQLite receipt identity idempotence and conflict non-overwrite;
- atomic admission quota enforcement and concurrent row-quota enforcement;
- delayed valid evidence preserved as `stale_evidence` without becoming
  current state;
- bounded atomic terminal-rejection admission and cheap exact retry;
- store reopen recovery and durable replay ordering;
- projection-completion control of replay eligibility;
- graph projection replay idempotence by source position;
- stale critical observation fencing;
- unpositioned legacy update suppression after positioned evidence;
- explicit withdrawal projection;
- scoped critical interface identities sharing a management address;
- physical-interface/subinterface subject separation;
- typed-fact replay conferring no authority and superseded subscription
  execution replay fencing.

## Crash/consistency matrix disposition

The implementation uses generationed queue data files, atomic v2 checkpoints
and checksummed v2 records. Representative deterministic recovery states were
tested as listed above. In particular, tests covered a torn final record,
corrupt acknowledgement, missing checkpointed generation, orphaned rewritten
generation, stale-generation batch acknowledgement, core acceptance before
collector checkpoint advancement, restart replay, legacy migration and byte
bound exhaustion.

Not every filesystem syscall boundary in the requested ten-point crash matrix
was individually fault-injected (for example before temporary-file creation,
mid temporary-file write and immediately after temporary-file synchronization).
Those remain **not individually exercised**. Physical power-loss durability is
also **not tested**. The evidence therefore supports process-crash and logical
restart consistency for the tested states, not a complete power-loss or
filesystem-fault-injection proof.

## Protocol compatibility disposition

Validated executable behavior:

| Producer/core case | Result |
|---|---|
| v7 collector + v7 core | Explicit per-record `durably_accepted`, `duplicate_already_durable` or `terminal_rejection`; checkpoint advances only after exact complete accounting |
| v7 collector + legacy/no-outcome core | Critical batch retained; no false durable acceptance |
| malformed/contradictory outcomes | Entire critical batch retained; no checkpoint retirement |
| legacy aggregate success/reject behavior | Existing batch accounting regressions passed |
| legacy collector + v7 core | Not independently executable in this single current-source test binary; the additive protobuf outcome field is wire-compatible and ignored by old generated consumers, but no separate old-binary test was run |

The compatibility claim is therefore narrow: exact v7 behavior and safe v7
collector behavior toward a legacy/no-outcome core are executable evidence;
old-binary interoperability is a protobuf compatibility inference plus the
unchanged legacy aggregate tests, not a separately versioned binary matrix.

## Resource/control measurements harvested

From `ingest::tests::critical_admission_control_workload_is_bounded_and_measurable`
inside the final full-library run:

```text
critical_control_workload observations=200 elapsed_ms=2150 append_per_sec=93.0 queue_bytes=58357 rss_before=2682703872 rss_after=2683965440
```

Interpretation:

- Workload: 200 synthetic critical observations.
- Wall time: 2.150 s.
- Admission append rate: approximately 93 observations/s in this correctness
  control, not a throughput benchmark.
- Queue bytes after workload: 58,357 bytes.
- Process RSS before/after: 2,682,703,872 / 2,683,965,440 bytes
  (delta about 1.23 MiB); the large baseline RSS is the shared full-library
  test process, not queue evidence size.
- Peak rustc RSS during final full-library compile: 6,553,228 KiB.
- Complete BN-021g integration command max RSS: 2,641,100 KiB.
- No OOM events occurred. Available memory remained above roughly 32 GiB
  during sampled heavyweight compile points.

Database bytes, SQLite WAL bytes, projection-unavailable soak time and
long-running core-unavailable queue growth were **not separately harvested**.
The tests verify fail-closed/bounded behavior but do not establish an
enterprise-scale performance or long-duration operational claim.

## Failed/interrupted attempts preserved

Earlier attempts are not counted as validation:

1. Initial pre-correction graph-focused compile failed with E0308 because
   new tests passed `&str` where `read_events_history` expects
   `Option<String>` (test fixture defect).
2. First pre-correction BN-021g critical integration compile failed with
   E0599 because a SQLite lifecycle helper was added while a compile was
   already in progress (stale intermediate build/test synchronization).
3. Corrective library compile attempts initially failed with E0425 because
   schema migration/test code called nonexistent `add_column_if_missing`;
   the existing helper is `alter_add_column` (compilation defect, corrected).
4. Several full-library compile attempts were intentionally abandoned or
   superseded because source corrections were made while compilation was in
   progress. None is counted as a pass or a product-behavior failure.
5. Pre-correction focused results against initial implementation `d5bd492`
   are superseded by the corrected results above and must not be represented
   as validation of `3c7155e`.

## Explicit non-results

- Canonical L0-L3: NOT_EXECUTED.
- L4/live qualification: NOT_EXECUTED.
- Physical power-loss durability: NOT_EXECUTED.
- Complete syscall-level crash fault-injection matrix: NOT_EXECUTED.
- Separate legacy-binary protocol matrix: NOT_EXECUTED.
- Long-running projection-unavailable/core-unavailable soak: NOT_EXECUTED.
- Downstream exactly-once alarm/correlation/event processing: not claimed.
