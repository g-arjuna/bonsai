# OI-4 resource verification (corrected implementation)

The controlled workload uses 32 devices × 4 interfaces = 128 independent exact interface subjects. Per subject it injects one metric interval, one opening DOWN, one exact duplicate DOWN, one closing UP and one unresolved subject candidate (640 input records total). Corroboration deliberately arrives before the opening transition. This is a bounded synthetic workload, not an enterprise-scale performance claim. Pre-correction measurements are superseded and preserved in git history.

## Executed measurements on the corrected implementation

Test source: `tests/event_time_correlation_resource.rs`. Both regressions executed through the trusted shared lane (`--profile ci`, one cargo owner):

```text
test result: ok. 2 passed; 0 failed
```

Controlled workload measurement:

```text
input=640
episodes=128
pre_finalize_active_groups=128
pre_finalize_retained_evidence=384
pre_finalize_retained_bytes=394238
post_finalize_pending_outputs=128
post_finalize_retained_evidence=0
post_drain_active_groups=0
post_drain_pending_outputs=0
post_drain_retained_evidence=0
post_drain_retained_bytes=147047
duplicates=128
late=0
unresolved=128
coverage_lost=0
workload wall=21 ms
```

Pre-finalize and post-drain retained bytes are within the 16 MiB configured structural estimate. The post-drain nonzero byte estimate is the bounded unresolved/candidate residue plus duplicate/finalization bookkeeping; exact-subject evidence is removed at finalization. Retained bytes are the honest analytical estimate including active evidence, unresolved evidence, pending outputs, duplicate/finalized bookkeeping, subject keys, emitted episode bookkeeping and variable-length strings — the increase over the superseded measurement is the corrected complete accounting, not growth.

Repeated pressure / slow consumer measurement (`bounded_populations_survive_repeated_pressure_and_slow_consumer`, config deliberately tightened: 8 subjects, 4 evidence/subject, 8 pending outputs, 128 duplicate ids, 8 finalized watermarks, 64 KiB retained budget, 1 KiB max evidence):

```text
active_subjects=0
retained_evidence=0
retained_bytes=48639            (within 64 KiB budget)
unresolved_retained=32          (within 128 bound)
pending_outputs=8               (at the 8 cap; overflow counted, not unbounded)
duplicate_identities=128        (at the 128 cap)
finalized_watermarks=8          (at the 8 cap)
duplicates=200
unresolved_inputs=200
coverage_lost=428               (explicit capacity loss)
output_capacity_loss=24         (explicit output-capacity loss)
rejected=1                      (oversized evidence explicitly rejected)
```

Assertions enforced: continuous traffic finalized at least one episode through the production periodic pass while capacity pressure was explicit coverage loss; every population stayed within its independent bound; duplicate replay within the finite horizon was suppressed; oversized evidence was rejected rather than truncated into authoritative exactness; pending-output saturation was counted as output-capacity loss rather than silent dropping.

## Enforced production/default bounds after sanitization

```text
association horizon: 10 s
allowed event-time lateness: 2 s
maximum exact active subjects: 4096
maximum evidence records/subject: 128
maximum unresolved evidence records: 2048
maximum duplicate evidence identities: 65536 (finite replay-deduplication horizon)
maximum finalized subject watermarks: 4096
maximum pending outputs: 1024
maximum one evidence record: 256 KiB
maximum one output episode: 1 MiB
maximum retained estimated bytes: 16 MiB
idle finalization fallback: 30 s (effective fallback never below horizon+lateness)
```

The byte bound is a conservative structural estimate, not a promise of exact allocator use. Capacity exhaustion never merges unrelated subjects; it records coverage loss and evicts deterministic lower-priority evidence after comparing the incoming evidence against the same retention priority. Finalized-watermark eviction discards late-evidence protection after the configured finite horizon; stable detection identity still prevents multiplied publication of unchanged episode content. Broadcast lag in production is propagated as explicit correlation input coverage loss on the affected generation/open subjects.

## GNU-time compile measurements

Compilation of the two integration test binaries after correction: wall 1:48.27 warm-lane increment (plus the initial 7m21.63s full compile preserved in `docs/build-times/runs.csv`); GNU-time maximum RSS for the compile process tree 2,646,768 KiB; no swaps. Library test compilation for the corrected implementation: wall 6:06.18, maximum RSS 6,658,636 KiB, no swaps. These are compile-process measurements, not runtime correlator memory. The resource test executable workload itself completed in milliseconds with test executable RSS in the MiB range; no sustained production throughput is claimed from this small synthetic workload.
