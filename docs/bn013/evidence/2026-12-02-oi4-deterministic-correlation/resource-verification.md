# OI-4 resource verification

The controlled workload uses 32 devices × 4 interfaces = 128 independent exact interface subjects. Per subject it injects one metric interval, one opening DOWN, one exact duplicate DOWN, one closing UP and one unresolved subject candidate (640 input records total). Corroboration deliberately arrives before the opening transition. This is a bounded synthetic workload, not an enterprise-scale performance claim.

## Final measured integration resource regression

Test source: `tests/event_time_correlation_resource.rs`, regression `controlled_workload_reports_pre_and_post_finalize_bounds`. Compile used the trusted shared lane once for both integration binaries:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test \
  --test event_time_correlation_resource --test gnmi_subscription_e2e \
  --profile ci --offline --no-run
```

Compile result: PASS in 7m21.63s; GNU-time maximum RSS for the compile process tree 2,646,964 KiB; no swaps. The compiled resource test executable was then executed directly:

```text
/usr/bin/time -v \
  /home/arjuna/.cache/bonsai-ci/build-lane/ci/deps/event_time_correlation_resource-8faed43f55aff8f8 \
  --exact --nocapture
```

Measured output:

```text
input=640
episodes=128
pre_finalize_active_groups=128
pre_finalize_retained_evidence=384
pre_finalize_retained_bytes=226248
post_finalize_pending_outputs=128
post_finalize_retained_evidence=0
post_drain_active_groups=0
post_drain_pending_outputs=0
post_drain_retained_evidence=0
post_drain_retained_bytes=54576
duplicates=128
late=0
unresolved=128
coverage_lost=0
workload wall=3 ms
test result: 1 passed; 0 failed
test executable maximum RSS=5836 KiB
swaps=0
exit=0
```

Pre-finalize retained bytes are below the 16 MiB configured structural estimate. The post-drain nonzero byte estimate is the bounded unresolved/candidate residue; exact-subject evidence is removed at finalization. RSS is GNU `time` maximum RSS for the test executable process, not an allocator-exact measurement.

The library workload regression `controlled_resource_workload_is_bounded_and_reportable` independently printed:

```text
input=640 episodes=128 active_groups=0 pending_outputs=0 retained_evidence=0 \
retained_bytes=51632 duplicates=128 late=0 ambiguous=128 coverage_lost=0 wall_ms=3
```

Its exact-subject behavior is the same; the small retained-byte difference is measurement composition in the two regressions, not unbounded growth.

## Capacity, duplicate, replay and lateness behavior

Focused regression `duplicates_replay_late_and_resource_bounds_are_explicit` uses `max_evidence_per_subject=3`; inserting a fourth corroborating metric deterministically evicts lower-priority metric evidence, preserves opening lifecycle evidence, increments coverage loss and still emits an explicitly coverage-limited episode. Evidence at or before the finalized event-time watermark is classified `Late` and cannot rewrite emitted output; a genuinely later transition opens a later episode. Stable-ID duplicates are suppressed for exact evidence and unresolved/candidate evidence within the bounded duplicate-bookkeeping horizon.

Enforced production/default bounds after sanitization:

```text
association horizon: 10 s
maximum exact active subjects: 4096
maximum evidence records/subject: 128
maximum unresolved evidence records: 2048
maximum pending outputs: 1024
maximum retained estimated bytes: 16 MiB
idle finalization: 30 s
```

The byte bound is a conservative structural estimate, not a promise of exact allocator use. Capacity exhaustion never merges unrelated subjects; it records coverage loss and evicts deterministic lower-priority evidence. Broadcast lag in production is counted separately as explicit correlation input coverage loss.
