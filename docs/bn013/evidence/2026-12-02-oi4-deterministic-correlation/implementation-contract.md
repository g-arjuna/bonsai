# OI-4 deterministic event-time interface correlation contract

## Scope

Selected family: canonical physical-interface interruption/recovery evidence. Positive episode-opening evidence is limited to verified critical gNMI interface lifecycle transitions with exact scoped subject identity. Numeric context uses OI-3 typed interface metric intervals only with their serialized qualification. Syslog/SNMP candidate facts remain unverified candidates because this increment has no complete positively qualified exact interface-subject mapping for them; they are never wildcard-promoted.

Non-goals remain causal RCA, topology reconciliation, customer impact, universal streaming, AI conclusions and complete incident lifecycle management.

## Evidence identity, authority and lifecycle

`CorrelationEvidence` preserves stable evidence identity, typed evidence reference, revision/qualification state, semantic type, canonical scoped subject plus exact interface, source type, authority class, collector identity/epoch/sequence, authority epoch/instance, collector session generation, execution generation, continuity domain, source event time, receipt time where available, time quality, lifecycle, validity, coverage, optional reported state, interval bounds and structured detail.

An empty or unrecognized lifecycle is unqualified and cannot manufacture a witnessed transition. A nonempty scope/device identity alone is not sufficient authority: positive exact association also requires established authority/execution metadata. Device timestamps do not supersede authority-generation ordering. If ordering or continuity is unknown it remains unordered/unknown rather than being resolved by fingerprint ordering.

Typed metric references are interval or invalidation references, not durable `StateChangeEvent` identifiers. Provisional intervals are not authoritative finalized corroboration. Production conversion consumes only positively eligible finalized interval evidence and explicit invalidation/lifecycle evidence. Exact retransmission deduplicates by stable identity plus revision; provisional→finalized progression and explicit invalidation are legitimate lifecycle revisions, while contradictory immutable finalized content is rejected. Duplicate bookkeeping is bounded and has a finite replay horizon.

## Event-time contract

The implementation distinguishes:

- **Association horizon**: event-time half-window around the opening transition, or around the closing transition when a witnessed close exists.
- **Allowed event-time lateness**: additional event-time lateness after association end before the association becomes immutable.
- **Event-time progress boundary**: per-subject progress inferred from positively retained evidence event end times.
- **Association finalization**: production periodic event-time finalization once progress reaches `association_end + allowed_lateness`.
- **Processing-time idle fallback**: conservative fallback for inactive subjects; its output is explicitly incomplete event-time coverage and never proof of present operational state.
- **Operational recovery state**: only a witnessed transition closes an association as recovery; reconnect baselines qualify uncertainty but are not witnessed recovery.

Continuous metric traffic can therefore finalize an old eligible association without interface inactivity. The maximum received timestamp is not represented as proof of global source completeness; it is only the bounded local progress mechanism. Evidence later than the finalization fence is late for that immutable association. A later recovery cannot retroactively rewrite a finalized historically open episode and does not imply the interface remains DOWN forever.

A finalized association, a witnessed recovery, a historically open failure episode and current operational state are separate concepts. Idle fallback output is labeled `processing_idle_fallback_incomplete_event_time_coverage`.

## Relationship semantics

Relationship labels distinguish opening/closing witnessed transitions, prior/subsequent compatible state, temporal metric context, narrow qualified corroboration, genuine contradictory overlapping observation, unknown temporal ordering, measurement discontinuity, invalidation, withdrawal, unresolved evidence and unverified candidate context.

A preceding UP is compatible history, not contradiction. UP after witnessed recovery is subsequent compatible state. Temporal overlap alone does not corroborate failure. The only positive numeric corroboration rule in this increment is deliberately narrow: a finalized valid zero-rate interval covering the complete witnessed failure interval may be `qualified_zero_rate_corroboration`. Unavailable/invalid metrics are discontinuity evidence, never zero traffic. gNMI operational state and gNMI metric intervals from one acquisition lineage are distinct evidence families, not independent source confirmation.

Observation/receipt ranges are computed only over evidence actually associated with each episode.

## Coverage and delivery loss

Coverage states distinguish source completeness unknown, known broadcast input loss, evidence-capacity loss, retained-byte budget loss, output-capacity loss and detection persistence failure. Broadcast lag conservatively qualifies the correlation generation and currently open subjects without fabricating exact lost subjects. Best-effort correlation is not durable critical receipt delivery.

Detection publication uses bounded retry. Failure is counted and logged; correlation does not block critical receipt or graph projection infrastructure. Output episodes dropped by capacity are explicit output-capacity loss.

## Resource contract

One approximate retained-state budget covers active subject keys/evidence, unresolved evidence, pending output episodes, duplicate identity/revision bookkeeping, finalized-subject watermarks, emitted episode bookkeeping, variable-length strings and structural overhead. Independent count bounds also apply to active subjects, evidence/subject, unresolved evidence, duplicate identities, finalized watermarks and pending outputs.

Default sanitized bounds:

```text
association horizon:              10 s
allowed event-time lateness:       2 s
processing-time idle fallback:    30 s (effective value at least horizon+lateness)
active exact subjects:          4096
evidence records/subject:        128
unresolved evidence records:    2048
duplicate identities:          65536
finalized subject watermarks:   4096
pending output episodes:        1024
retained estimated bytes:       16 MiB
single evidence record:         256 KiB
single output episode:           1 MiB
```

Oversized evidence is rejected; it is not silently truncated into exact authoritative evidence. Retention prefers qualified lifecycle evidence over lower-priority numeric/candidate context. Capacity loss is coverage-limited evidence, not silent exactness. Finalized watermark eviction implements a finite late-data/replay-deduplication horizon; idempotent detection publication is the downstream protection for exact episode replay after that horizon.

The initial increment intentionally uses these fixed, documented defaults rather than adding a standalone configuration subsystem. They are constructed in one startup path and remain compatible with future centralized configuration work.

## Stable episode and detection identity

Episode identity is a stable hash of canonical subject, exact interface, opening evidence identity and opening event time. OI-4 uses that identity as the idempotent DetectionEvent publication identity. Exact replay returns the existing detection without duplicating nodes or graph relationships. Same identity with contradictory content is rejected rather than overwriting finalized evidence. Ordinary unrelated detections retain generated UUID behavior.

`fired_at` is detection publication time. The opening event timestamp is only structured episode evidence and must not become inferred occurrence time in downstream reasoning. `TRIGGERED_BY` is reserved for real `StateChangeEvent` nodes; typed metric interval references remain typed structured references in `features_json`.

## Downstream interpretation

`interface_operational_episode` is association-only evidence with `causal_conclusion=unresolved_no_root_cause_claimed`. It is excluded from legacy temporal incident grouping, cannot be promoted to a topology-degree or arrival-time root, does not auto-investigate, and does not auto-propose/auto-remediate. Legacy `interface_down` and OI-4 representations therefore are not counted as two independent incident failures by the incident reducer. This is a narrow consumer qualification, not a redesign of incident management.

Scoped API-key access to `/api/detections` is fail-closed for detection evidence without canonical scoped subject identity. OI-4 rows are visible to a restricted key only when the canonical device identity exactly matches the key speaker; VRF/tenant-only scopes do not infer detection ownership. Authentication alone is not treated as scoped authorization.
