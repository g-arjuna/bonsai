# OI-4 semantic verification matrix

Verification binary: trusted shared build lane, `--profile ci`, sccache/mold, one heavyweight Cargo owner.

| Scenario | Regression | Result |
|---|---|---|
| A normal corroboration | `normal_corroboration_is_one_qualified_association_without_causation` | PASS: one exact canonical-subject association; metric reference is supporting evidence; no causal claim |
| B out-of-order arrival | `out_of_order_arrival_has_equivalent_final_membership` | PASS: complete episode equality, not just equal episode count |
| C independent simultaneous failures | `simultaneous_failures_on_distinct_interfaces_do_not_merge` | PASS: separate interface episodes; no address-only merge |
| D unresolved subject | `unresolved_subject_is_never_wildcard_promoted` | PASS: unresolved candidate retained separately and never promoted by uniqueness |
| E scope isolation | `scope_isolation_prevents_cross_scope_association` | PASS: equivalent interface/metric evidence in another scope does not corroborate |
| F reconnect baseline | `reconnect_baseline_does_not_create_witnessed_failure` | PASS: no fabricated witnessed UP→DOWN episode |
| G metric discontinuity | `metric_discontinuity_is_not_zero_traffic_or_failure_attribution` | PASS: invalid/unavailable interval is explicit measurement discontinuity, never zero traffic or cause |
| H repeated transitions | `repeated_transitions_are_distinct_episodes` | PASS: UP→DOWN→UP→DOWN produces separate recovered/subsequent episodes |
| I contradictory evidence | `contradictory_evidence_is_preserved_not_overruled_by_arrival_order` | PASS: incompatible state evidence is preserved as contradictory |
| J duplicate/replay/resource pressure | `duplicates_replay_late_and_resource_bounds_are_explicit` and `controlled_resource_workload_is_bounded_and_reportable` | PASS: stable-ID duplicates suppressed; post-finalization evidence classified Late; deterministic bounded eviction records coverage loss |

Exact command:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane \
  --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- \
  env CARGO_BUILD_JOBS=2 cargo test --lib event_time_correlation \
  --profile ci --offline -- --nocapture
```

Observed final result: `11 passed; 0 failed; 1138 filtered out` after compiling the library test target in 6m46s (total GNU-time wall 6m54.90s, maximum RSS 6,723,368 KiB, no swaps). The final compile includes the regression proving duplicate suppression also applies to unresolved/candidate evidence.
