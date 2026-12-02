# OI-4 semantic verification matrix

Verification binary: trusted shared build lane, `--profile ci`, sccache/mold, one heavyweight Cargo owner. Results below are for the corrected implementation; the pre-correction 11-test matrix is superseded and preserved in git history.

## Corrected focused regression inventory (library `event_time_correlation` filter)

| Scenario | Regression | Result |
|---|---|---|
| Continuous traffic finalization | `continuous_metric_traffic_finalizes_without_subject_inactivity` | PASS: bounded event-time progress finalizes an eligible association while the interface keeps producing measurements; no inactivity required |
| Lateness contract | `delayed_evidence_inside_lateness_joins_and_outside_is_late` | PASS: evidence inside allowed lateness joins; later evidence is Late and cannot rewrite the immutable association |
| Idle fallback honesty | `idle_fallback_is_explicitly_incomplete_not_current_state` | PASS: processing-time fallback output is explicitly `processing_idle_fallback_incomplete_event_time_coverage`, never current-state proof |
| Post-finalization recovery | `recovery_after_finalized_open_association_is_not_retroactive_or_current_down` | PASS: late recovery does not rewrite a finalized historically open episode and does not imply the interface remains DOWN |
| Provisional/finalized lifecycle | `provisional_is_not_finalized_corroboration_and_exact_replay_deduplicates` | PASS: provisional intervals are not finalized corroboration; exact replay deduplicates |
| Explicit invalidation | `explicit_metric_invalidation_is_a_lifecycle_revision_not_duplicate` | PASS: typed invalidation is a legitimate lifecycle revision, not a duplicate |
| Preceding UP | `up_preceding_down_is_prior_compatible_state_not_contradiction` | PASS: UP before DOWN is compatible history, not contradiction |
| Subsequent UP after recovery | `up_after_recovery_is_subsequent_compatible_state` | PASS |
| Genuine contradiction | `overlapping_exact_up_is_genuine_contradiction` | PASS: only genuinely incompatible overlapping state is contradictory |
| Nonzero metric context | `nonzero_metric_is_temporal_context_not_positive_corroboration` | PASS: temporal overlap alone is context, not corroboration |
| Narrow zero-rate corroboration | `zero_rate_covering_witnessed_failure_is_narrow_qualified_corroboration` | PASS: only a finalized valid zero-rate interval covering the complete witnessed failure interval is positive corroboration |
| Reconnect baseline | `reconnect_baseline_up_is_uncertainty_not_witnessed_recovery` | PASS: reconnect baseline qualifies uncertainty, is not witnessed recovery |
| Authority ordering over device clock | `replacement_session_ordering_uses_authority_not_device_clock` | PASS: device timestamps do not supersede authority-generation ordering |
| Obsolete session high timestamp | `obsolete_session_higher_timestamp_does_not_close_newer_failure` | PASS |
| Same-timestamp ordering | `same_timestamp_down_up_is_unknown_order_not_fingerprint_resolved` | PASS: ambiguous ordering remains unknown, never fingerprint-resolved |
| Missing lifecycle | `missing_lifecycle_is_rejected_not_witnessed_transition` | PASS: empty lifecycle cannot manufacture a witnessed transition |
| Withdrawal while open | `withdrawal_while_open_is_not_operational_recovery` | PASS: withdrawal is lifecycle context, not witnessed recovery |
| Unresolved subject | `unresolved_subject_is_never_wildcard_promoted` | PASS |
| Repeated transitions | `repeated_transitions_are_distinct_episodes` | PASS |
| Per-episode time ranges | `receipt_time_range_describes_only_episode_evidence` | PASS: observation/receipt ranges describe only evidence actually associated with each episode |
| Broadcast loss propagation | `broadcast_loss_is_propagated_to_open_episode_coverage` | PASS: known input loss is explicit episode coverage loss |
| Typed conversion contract | `typed_metric_conversion_preserves_finalized_lifecycle_and_revision_contract` | PASS: conversion consumes only positively eligible finalized intervals plus explicit invalidation/lifecycle evidence |
| Processing-delay determinism | `same_retained_evidence_is_deterministic_across_processing_delays` | PASS: same retained evidence produces equivalent output independent of processing delays |
| Resource accounting | `resource_accounting_includes_bookkeeping_and_bounds_oversized_evidence` | PASS: retained-byte accounting includes bookkeeping; oversized evidence explicitly rejected |

Exact corrected-implementation result: `24 passed; 0 failed` (library filter `event_time_correlation`, plus `typed_metric_interval_broadcast`, `stable_detection_identity`, `observability_tests` and `write_coordinator` focused filters: combined 35 passed; 0 failed).

## Graph accepted-effect and persistence regressions

| Regression | Result |
|---|---|
| `typed_metric_interval_broadcast_reflects_committed_accepted_effects` | PASS: emission corresponds to accepted persisted merge effects; exact retransmission never fabricates new interval identities; provisional→finalized progression emits lifecycle revisions; explicit invalidation documents are legitimate discontinuity evidence |
| `typed_interface_metric_write_failure_retry_repairs_projection_and_eviction_notice` | PASS: injected post-processor/pre-persistence fault produces no broadcast; successful retry emits exactly one accepted effect |
| `stable_detection_identity_replay_is_idempotent_and_conflict_is_rejected` | PASS: same stable episode identity + same content is an idempotent no-op returning the existing id, including after reopen; contradictory content for the same identity is rejected, not overwritten |

## Downstream interpretation regressions

| Regression | Result |
|---|---|
| `legacy_and_oi4_representations_are_not_independent_failures` | PASS: one witnessed DOWN is not double-counted as two independent failures |
| `simultaneous_unrelated_failures_are_temporal_candidates_not_common_cause` | PASS: incident view is explicitly `temporal_proximity_candidate_not_causal` |
| `association_only_evidence_produces_no_incident_or_root` | PASS: OI-4 episodes never become incident roots |

## Superseded correction-cycle findings (preserved, not counted as passing evidence)

- The first committed-emission regression asserted no re-emission on exact retransmission and failed: retransmission deliberately re-projects for write-failure repair and the persisted explicit discontinuity document's `last_outcome`/`reason` metadata is revised to `duplicate_sample`. The regression was corrected to assert the actual contract — no fabricated identities, emissions subset of accepted persisted state — and the noise characteristic is documented as a known limitation rather than hidden.
- The first resource pressure regression asserted continuous-traffic finalization using only `record()` input arrival and failed because production finalization is explicitly the periodic scheduling pass; the regression now drives `process_periodic`, the actual production method.
- Two intermediate production-path harness revisions injected continuous traffic on unusable leaf names: first on octet leaves whose assertions depend on fixed latest-interval state, then on the SR Linux `out-packets` leaf name inside an OpenConfig-profile path (the OpenConfig transmit-packets leaf is `out-pkts`), which the typed processor correctly never recognized. Those attempts are harness corrections, not evidence. The first corrected production-path execution finalized through the processing-time idle fallback (`processing_idle_fallback_incomplete_event_time_coverage`) because the test traffic stalled at event-time 21s, before the 34.5s finalization boundary. That outcome is honest for stalled sources. The regression was extended with continuous metric traffic past the boundary to prove event-time finalization without inactivity.
