# OI-5 residual integration closure evidence

Scope: BN-013/BN-026 draft PR #108 residual correctness and integration closure
after independent review disposition CHANGES_REQUIRED against production SHA
`101dc5e9f074ccbe7d8f0fa9c26541d2e867b9a7`. This is fixture-backed focused
development evidence only. It is not canonical L0-L3 validation, L4/live router
qualification, enterprise-scale benchmarking, independent review clearance or
merge authorization.

## Frozen identity

- Integration base / merge-base: `5d55b2263f10b0c9788affc1fb230cab4b641661`
- Reviewed production SHA: `101dc5e9f074ccbe7d8f0fa9c26541d2e867b9a7`
- Prior published evidence head: `728de3f641c40ee82b8bd1aa0feee7d7acabbb63`
- Corrected production implementation SHA: `e7d252a` (full verification executed against this exact tree)
- Published PR head: `3406d451e084d81acb1122e209e6e92d5c75e281` (adds evidence/STATUS/BACKLOG documentation only; no production/test change after verification)
- Branch/PR: `feat/bn013-temporal-topology-evidence-reconciliation`, draft PR #108 (open/draft)
- Canonical L0-L3: NOT_EXECUTED
- L4/live lab: NOT_EXECUTED

History was not rewritten; all corrections are additive normal commits.

## Residual corrections implemented in this round

### 1. Clock-domain correction (P0)

- `OperationalEpisode` now carries `core_received_time_range_ns` and
  `durable_admission_time_range_ns` in addition to device event time and remote
  collector receipt time. `CriticalObservationMetadata` propagates collector
  receipt time and core durable admission time through ingestion, the write
  coordinator and SQLite admission receipts (`ObservationReceiptAdmission::
  DurablyAccepted` carries `core_received_at_ns`/`durable_accepted_at_ns`).
- `episode_observation_boundary_ns()` selects the core durable admission time as
  the comparison boundary, falls back to core ingest receipt, and only then to
  collector receipt with an explicit `core_durable_episode_receipt_boundary`
  missing prerequisite. Remote collector receipt skew (ahead or behind) no
  longer moves the comparison boundary.
- Clock uncertainty is evaluated separately at the before-to-episode and
  episode-to-after margins; `ClockAlignment::Unknown` preserves evidence but
  suppresses positive temporal/causal qualification. No uncertainty values are
  invented; where the evidence contract cannot establish alignment the result
  stays honestly unknown.
- Episode coverage, qualification, lifecycle and finalization are validated;
  partial/known-loss episodes cannot become positively qualified causal-chain
  evidence. Synthetic control and historical-replay populations are explicitly
  excluded from operational authority (`operational_authority_not_acquired_by_
  synthetic_control`, `current_operational_authority_not_acquired_by_historical_replay`).
- Regression coverage: remote clock ahead/behind, delayed delivery/replay,
  unknown alignment, positively established shared clock, receipt-boundary
  uncertainty, incomplete episode coverage, synthetic/replay authority isolation
  (`clock_domain_boundaries_are_core_durable_not_remote_collector_receipt`,
  `unknown_clock_alignment_preserves_evidence_but_suppresses_causal_qualification`,
  `stale_baseline_episode_outside_interval_and_authority_replacement_are_not_causally_qualified`).

### 2. Durable fair worker scheduling (P0)

- `spawn_temporal_reconciliation_worker` now combines deterministic ascending
  cursor pagination over persisted OI-4 detection rows
  (`read_detection_rule_page`, cursor = (fired_at,id)) with a durable recovery
  queue scan of enabled `oi5_temporal_reconciliation_state` ConfigItems.
- Terminal states are written with `enabled=false` and leave the recovery queue;
  unchanged terminal work does not consume an analysis permit because the
  evidence-key match short-circuits before permit acquisition.
- Per-episode `in_flight` fencing plus per-canonical-subject active-subject
  round-robin (`fair_state_order`) prevents one high-rate device from
  indefinitely starving others; concurrency stays bounded by the semaphore.
- Awaiting-after-capture uses bounded retry/backoff (`retry_count`,
  `next_retry_at_ns`); missing episode rows transition to terminal
  `expired_analysis_window` rather than vanishing.
- Discovery is recoverable but not lossless across detection retention eviction;
  that boundary is explicit in the cursor documentation.
- Regression coverage: `fair_state_order_interleaves_high_rate_and_other_devices`,
  `durable_discovery_cursor_pages_more_than_latest_sweep_population`
  (> MAX_EPISODES_PER_SWEEP episodes, multi-page recovery).

### 3. Incident isolation (P0)

- The legacy incident reducer excludes both `interface_operational_episode`
  and `oi5_temporal_topology_reconciliation`.
- The investigation trigger skips OI-5 analytical detections explicitly, and
  the write coordinator treats the OI-5 rule as association-only for playbook
  auto-proposal.
- Regression coverage: `simultaneous_unrelated_failures_are_temporal_candidates_not_common_cause`
  plus existing OI-4/OI-5 double-counting prevention tests in observability.

### 4. Scope and authority fencing (P0)

- The query handler revalidates current authority:
  `operational_scope_currently_authorized` requires an active collector binding
  for the exact canonical inventory device identity in the episode's operational
  scope, matching the target's collector identity; the evidence is fail-closed
  when the binding store is unavailable or no positive binding exists.
- Authenticated HTTP integration tests (`tests/bn013_oi5_api.rs`): authorized
  device discovery of result+pending state, foreign-device crowding beyond the
  original scan ceiling, foreign evidence isolation, unbound-scope fail-closed,
  unregistered device 404.
- Remaining limitation: tenant/VRF-scoped restricted-key behavior is enforced
  by the existing `native_cli_scope_allows` middleware contract but the
  matrix of restricted API-key shapes is not exhaustively re-tested here.

### 5. Temporal snapshot selection (P1)

- `select_before_after` now filters unusable candidates before ranking:
  wrong scope/namespace, non-retained eviction state, partial coverage,
  incomplete declared scope and incompatible authority/synthetic pairing are
  skipped rather than permanently obscuring eligible candidates. Before/after
  captures must be distinct in capture and batch identity and share authority
  generation.
- Regression coverage: `unusable_nearest_capture_does_not_obscure_eligible_before_after_candidate`.

### 6. Retention coverage and durability gaps (P1)

- Retention rejection/oversize/conflict/partial acquisition paths record
  coverage-gap evidence; gap eviction beyond the ceiling leaves bounded
  scope-qualified eviction accounting (`coverage_gap_evictions`) so a dropped
  gap is distinguishable from an interval with no known gaps.
- `read_temporal_snapshot` verifies descriptor/content integrity: snapshot
  identity derivation, capture/batch identity, canonical scope, content digest,
  evidence revision, exact serialized byte accounting, and exact index
  association; contradictions fail closed. This is integrity checking, not
  cryptographic acquisition authenticity.
- Regression coverage: `evicted_coverage_gaps_leave_scope_qualified_uncertainty_accounting`,
  `tampered_population_content_is_rejected_instead_of_trusting_declared_digests`.

### 7. Persistence footprint maintenance (P1)

- Periodic maintenance reclaims expired snapshots/tombstones/terminal states
  independent of new capture arrivals; index accounting is validated. Logical
  record reclamation is bounded; physical Ladybug database file reclamation is
  not claimed.
- Fixture-backed measurement (`fixture_backed_production_path_retention_episode_reconciliation_and_restart`):
  snapshot bytes before=15440 after=14127, retained total 29567, reconciliation
  wall ~32us, detection features 8700 bytes, state 1055 bytes, process RSS delta
  characterized per run (440 MiB first-run graph/cache initialization, ~0 on
  warm repeat) — the large first-run delta is graph initialization/cache, not
  per-reconciliation analytical allocation.

### 8. Reconciliation revision lifecycle (P1)

- `episode_evidence_key` binds episode semantics, coverage/qualification,
  relevant snapshot ids/revisions/eviction states, coverage-gap evidence
  revisions, BMP journal length and the analysis schema version. Terminal
  states are reused only for identical evidence keys; new relevant evidence
  produces a new analytical revision. Result revisions report their own
  lifecycle status in the API rather than the latest episode state.

### 9. BMP coverage qualification (P1)

- Positive control qualification requires verified-exporter (`vexp:`) identity
  resolved through the canonical session identity contract, valid session epoch,
  global/default peer scope, peer-up before the interval and continuing activity
  after, and no contradictory peer-down/termination/transport-disconnect.
- When continuity cannot be proven the disposition is
  `same_session_establishment_observed_before_and_activity_after_interval_continuity_unproven`;
  journal discontinuity, malformed records, missing epoch, exporter mismatch,
  cross-VRF evidence and scan exhaustion degrade to incomplete visibility.
  Journal scanning runs inside `spawn_blocking`, off the async executor.
- Regression coverage: `bmp_positive_stability_requires_mapped_session_coverage_and_is_not_route_proof`,
  `bmp_cross_vrf_epoch_and_legacy_attribution_do_not_establish_positive_default_control`,
  `bmp_unmapped_peer_or_peer_down_is_not_stable`.

### 10. Query completeness and API resource boundaries (P1)

- OI-5 rows key `device_address` by encoded canonical subject. The query now
  pre-filters in storage: exact reconciliation-id lookup, or exact canonical
  device identity via `read_detection_rule_for_device_identity` (ENDS WITH the
  NUL-separated device identity, exact because neither subject component may
  contain NUL) before ORDER BY/LIMIT. Foreign devices can no longer crowd out
  an authorized device's evidence.
- Pending states pre-filter with a bounded class+needle scan
  (`list_enabled_config_items_containing_bounded`) and exact subject filtering;
  pending-state query errors surface as errors rather than empty results.
  Responses carry a byte ceiling with explicit truncation.

### 11. Cross-source controls (P1)

- Positive causal qualification requires a positively linked consequence:
  an unchanged adjacency with an independent topology metric change yields
  `temporally_compatible_no_positively_linked_consequence_not_root_cause`.
  Logical reachability statements remain bounded by the logical-path semantic
  boundary; no forwarding/service-impact claim.
- Regression coverage: `cross_source_consequence_requires_linked_dependency_not_independent_topology_change`
  plus the existing parallel-link, partial-LSDB, unknown-clock and
  authority-replacement matrix.

## Verification

Focused commands, all on the trusted shared lane with prebuilt lbug:

1. `cargo test -p bonsai --lib temporal --profile ci -- --nocapture` —
   33 passed / 0 failed / 0 ignored / 1174 filtered; wall 394.01s including
   6m23s compile; peak RSS 6,715,592 KiB.
2. `cargo test -p bonsai --test bn013_oi5_api --profile ci -- --nocapture` —
   result recorded in `api-integration.txt` in this directory.
3. Full-library regression — recorded in `full-library.txt` in this directory
   when executed; canonical L0-L3 remain NOT_EXECUTED by engagement contract.

## Remaining limitations

- Discovery is recoverable but not lossless across detection retention
  eviction; episodes evicted from the bounded detection surface before state
  admission are accounted only through coverage-gap style evidence, not
  re-analyzable.
- Clock alignment cannot be positively established for remote collectors with
  the current evidence contract; `ClockAlignment::Unknown` is the honest
  default and suppresses positive temporal ordering qualification.
- BMP journal evidence establishes bracketing observations, not uninterrupted
  session coverage; continuity remains unproven by design.
- Restricted API-key authorization matrix (tenant/VRF-scoped keys) relies on
  the existing routing-scope middleware; the exhaustive key-shape matrix is not
  re-tested in this round.
- Physical Ladybug database file size is not bounded by logical record
  reclamation.
- OI-5 detections are visible through the intended query/evidence surfaces
  only; no operator UI is implemented in this backend slice (owning contract
  BN-030/BN-013 contextual evidence card).
