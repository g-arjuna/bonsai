# OI-3 typed interface metric intelligence evidence lineage (2026-12-01)

Status: superseded corrective-review lineage. The final canonical evidence is
`../2026-12-01-oi3-typed-interface-metrics-canonical-8c058a0/` for frozen
implementation `8c058a0ece14aec687a1e1008971dcb2cd00016d`.

This directory originally summarized the intermediate corrected REVIEW_READY
candidate. That candidate established meaningful progress but still predated
the final persisted-authority, owner-aware eviction, speed-propagation,
event-time invalidation, resource-bound, legacy-authority, graph-write retry,
forwarding-mode and authorized-query closure. Do not use the older summary as
merge-readiness evidence.

Final focused pre-freeze results are preserved in the canonical evidence
directory:

- `interface_metrics` population: 28 passed / 0 failed.
- typed graph/write-coordinator population: 12 passed / 0 failed.
- forwarding-mode preservation: 1 passed / 0 failed across raw, debounced and
  summary mode in one parameterized regression.
- complete `bn021g_collector_trust_foundation`: 43 passed / 0 failed.
- complete `gnmi_subscription_e2e`: 6 passed / 0 failed.
- canonical L0–L3: PASS, exit 0, wall 31m57.57s, peak RSS 7,884,912 KiB.

The final bounded processor workload measured 8,411 updates in 730ms
(11,506 updates/second), active series 64, pending samples 184, duplicate
bookkeeping 320, invalid-interval bookkeeping 0, retained estimate 187,476
bytes and evictions 7,852. A distinct invalidation-heavy workload measured
360 updates in 29ms, active series 32, invalid-interval bookkeeping 16,
retained estimate 43,768 bytes, evictions 208 and zero dropped eviction
notices. RSS values printed by those tests are current-process sampler
readings, not independently established peak RSS.

L4/live acceptance remains NOT_EXECUTED.
