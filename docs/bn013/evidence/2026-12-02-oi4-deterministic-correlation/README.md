# OI-4 deterministic event-time correlation evidence

Implementation SHA: `5d75a5308600d4e9ea40da258e38a0bdd1f86dee`
Integration base: `e33bbebe240ac686adf908c452ea25d8c083f4c9`
Branch: `feat/bn013-deterministic-event-time-correlation`
State: REVIEW_READY draft candidate; canonical L0–L3 and L4 are NOT_EXECUTED.

Files:

- `existing-correlation-audit.md` — production-path audit of the legacy coalescing implementation, consumers, identity/time/resource boundaries.
- `implementation-contract.md` — evidence dimensions, deterministic event-time association, lifecycle, replay and resource contract.
- `semantic-verification.md` — acceptance scenarios A–J and exact focused test results.
- `production-integration.md` — acquisition→durable receipt/authority→correlation→authorized detection-query proof, including superseded failures.
- `resource-verification.md` — controlled workload measurements and enforced bounds.
- `limitations.md` — explicit non-claims and remaining boundaries.

Primary verification results on the implementation SHA:

```text
cargo test --lib event_time_correlation --profile ci --offline:
11 passed; 0 failed; 1138 filtered out

tests/event_time_correlation_resource.rs:
1 passed; 0 failed

tests/gnmi_subscription_e2e.rs::distributed_subscription_evidence_reaches_verified_coverage:
1 passed; 0 failed; 5 filtered out
```

The implementation is intentionally narrow: canonical physical-interface lifecycle evidence plus qualified typed interface metric intervals. It is deterministic evidence association, not causal RCA, full incident management or topology reconciliation.
