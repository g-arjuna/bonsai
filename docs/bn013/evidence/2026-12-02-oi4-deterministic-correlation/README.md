# OI-4 deterministic event-time correlation evidence

Branch: `feat/bn013-deterministic-event-time-correlation`
Integration base: `e33bbebe240ac686adf908c452ea25d8c083f4c9`

This directory is the corrected OI-4 evidence lineage. The pre-correction candidate (implementation `5d75a5308600d4e9ea40da258e38a0bdd1f86dee`, publication `9d2915616851ea7ecc1e0b792e56022abdf92787`, REVIEW_READY with 11 focused tests) is superseded; its artifacts remain in git history and the corrective differences are documented in each file. The frozen corrected implementation SHA is `001682562c9a90e015ca9c37cce54d02957588d9`; canonical L0–L3 PASS results are recorded in `../2026-12-02-oi4-canonical-corrected/`.

Files:

- `existing-correlation-audit.md` — production-path audit of the legacy coalescing implementation, consumers, identity/time/resource boundaries.
- `implementation-contract.md` — evidence dimensions, deterministic event-time association, lifecycle, replay and resource contract (updated to corrected semantics).
- `semantic-verification.md` — corrected regression inventory, accepted-effect/persistence/downstream regressions and preserved superseded findings.
- `production-integration.md` — acquisition→durable receipt/authority→committed effect→correlation→idempotent publication→scoped authorized query proof, including superseded failures.
- `resource-verification.md` — corrected controlled workload and repeated-pressure measurements with enforced bounds.
- `limitations.md` — explicit non-claims and remaining boundaries.

Focused corrected results (trusted shared lane, `--profile ci`, one cargo owner):

```text
library filters (event_time_correlation + typed_metric_interval_broadcast
  + stable_detection_identity + observability_tests + write_coordinator):
35 passed; 0 failed

tests/event_time_correlation_resource.rs:
2 passed; 0 failed

tests/gnmi_subscription_e2e.rs complete binary (post-freeze, frozen SHA):
6 passed; 0 failed in 129.39s

canonical L0–L3 on frozen SHA 001682562c9a90e015ca9c37cce54d02957588d9:
ALL REQUESTED GATES PASSED (exit 0, wall 32m09.96s, peak RSS 7,350,024 KiB)
```

The implementation is intentionally narrow: canonical physical-interface lifecycle evidence plus qualified typed interface metric intervals. It is deterministic evidence association with bounded event-time finalization, not causal RCA, full incident management or topology reconciliation.
