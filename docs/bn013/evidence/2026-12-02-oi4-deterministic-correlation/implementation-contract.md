# OI-4 deterministic event-time interface correlation contract

## Scope

Selected family: canonical physical interface interruption/recovery evidence. Positive episode-opening evidence is limited to verified critical gNMI interface lifecycle transitions with exact scoped subject identity. Numeric corroboration uses OI-3 typed interface metric intervals only with their serialized qualification. Syslog/SNMP candidate facts are parsed only as unverified candidate evidence; because no authenticated syslog/SNMP ingress exists, they are never promoted to exact authoritative association in this increment.

Non-goals remain causal RCA, topology reconciliation, customer impact, universal streaming, AI conclusions and incident lifecycle management.

## Evidence dimensions

`CorrelationEvidence` preserves stable evidence identity, durable evidence reference, semantic type, canonical scoped subject plus exact interface, source type, authority class, source event time, receipt time where available, time quality, lifecycle, validity, coverage, optional reported state, interval bounds and structured detail. Exact duplicates are suppressed by stable evidence identity for exact and unresolved/candidate evidence within the bounded duplicate-bookkeeping horizon. Persisted metric interval references are used rather than copying raw counter samples.

## Deterministic association

Association membership is computed from source event time and exact canonical subject/interface identity. Processing time is used only for local idle scheduling/resource expiration. The configured association horizon is 10 seconds by default. Evidence lacking exact subject qualification is retained separately as unresolved/ambiguous evidence and never attaches by uniqueness or wildcard. Metric intervals overlap the expanded episode event-time interval. Invalid/unavailable intervals are measurement-discontinuity evidence, never zero-traffic or failure proof. Withdrawals and baselines are lifecycle context, not witnessed failures.

Episodes are deterministic same-subject temporal associations, not causes. `causal_conclusion` is fixed to `unresolved_no_root_cause_claimed`. Repeated `UP→DOWN→UP→DOWN` transitions produce separate episodes. Repeated DOWN notifications while already down are notification evidence, not new physical transitions.

## Finalization and replay boundary

`finalize_all` is deterministic for the same accepted evidence population independent of input order. Production uses bounded idle finalization because the module is deliberately not a distributed streaming framework. Once a subject is finalized through an event time, evidence at or before that event time is counted as late and cannot rewrite emitted output; genuinely later evidence can start later episodes. Correlation state is volatile and bounded; restart-safe correlation state and exactly-once output are explicitly not claimed.

## Resource bounds

Default sanitized bounds: 4096 exact subjects, 128 evidence records/subject, 2048 unresolved records, 1024 pending outputs, 16 MiB retained evidence estimate, 30 second idle finalization. Bounds evict deterministically, increment coverage loss and never merge unrelated subjects to save memory. Duplicate bookkeeping itself is explicitly bounded; replay beyond that bounded horizon is a documented limitation rather than an exactly-once claim. Operational metrics count input outcomes, lag, written episodes and write errors.
