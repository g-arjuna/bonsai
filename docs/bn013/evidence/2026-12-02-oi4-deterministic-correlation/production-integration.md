# OI-4 production integration proof (corrected implementation)

Integration base: `e33bbebe240ac686adf908c452ea25d8c083f4c9` (`main`/`origin/main` when the branch was created). The frozen implementation SHA is recorded in `README.md` after canonical validation; pre-correction SHA `5d75a5308600d4e9ea40da258e38a0bdd1f86dee` is superseded.

## Production wiring

Production wiring is the existing graph-event boundary after acquisition authority/lifecycle processing:

```text
mock gNMI device stream
  → real GnmiSubscriber
  → collector in-process bus
  → CriticalObservationAdmission journal-first critical decoration/admission
  → bounded durable CollectorQueue
  → production run_core_forwarder
  → authenticated mTLS TelemetryIngest RPC
  → core collector authentication/session/plan/authority validation
  → existing graph write / write coordinator boundary
  → committed accepted graph effect
  → graph BonsaiEvent broadcast carrying critical_observation/typed qualification
  → deterministic event-time correlator (best-effort consumer, periodic event-time scheduling)
  → idempotent priority DetectionEvent write authority (write coordinator, bounded retry)
  → authorized and scope-filtered GET /api/detections surface
```

`src/server_startup.rs` starts the consumer only for a Core graph store and passes the existing write coordinator when present. Critical receipt durability never waits for correlation; broadcast lag is propagated as explicit coverage loss into open correlation subjects. Correlation output is derived best-effort evidence and does not inherit the durability claim of the original critical receipt.

## Executed production-path regression

Regression: `tests/gnmi_subscription_e2e.rs::distributed_subscription_evidence_reaches_verified_coverage` through the real mock-gNMI subscriber and production collector forwarder path. It does not invoke the correlator directly and does not bypass collector admission, queueing, authenticated ingest, authority validation or graph projection. Traffic shape: typed counter/speed observations before, during and after the witnessed Ethernet1/1 baseline → DOWN(20.5s) → UP(22.5s) lifecycle, including continuous counter samples at 31/36/41/46s so the source remains active while finalized intervals advance event-time progress beyond the 34.5s association boundary (closing 22.5s + horizon 10s + lateness 2s).

Verified production properties:

- `finalization == event_time_progress`: continuous metric traffic does not prevent bounded event-time finalization; no interface inactivity was required.
- `rule_id == interface_operational_episode`, canonical subject `dc-e2e\0test:device:e2e-dut`, interface `Ethernet1/1`, opening 20.5s, closing 22.5s.
- Opening witnessed-transition evidence referenced; at least one typed metric interval referenced as `temporal_metric_context*` or `qualified_zero_rate_corroboration`; `causal_conclusion == unresolved_no_root_cause_claimed`.
- Exact publication replay through `write_detection_with_identity` with the stable episode identity returns the existing detection id and does not multiply rows.
- Authorized viewer JWT retrieves the episode through `GET /api/detections`; unauthenticated request is 401.
- Scoped authorization positive/negative proof: a restricted routing key for the exact canonical device (`routing:read:speaker=test:device:e2e-dut`) can read the episode; a foreign-speaker key and a management-address-alias key receive no scoped OI-4 detection evidence. Legacy rows without canonical scoped subject identity fail closed for restricted keys.
- The authenticated session-replacement continuity checks (replacement baseline inside the new execution) continue to pass in the same regression.

## Superseded integration attempts (preserved, not counted as passing evidence)

- Pre-correction: the first conversion to the production forwarder failed with `path A never observed` because the harness did not enable the production zstd compression surface; the harness was corrected without weakening production compression/authentication.
- Correction cycle: the first corrected execution finalized through `processing_idle_fallback_incomplete_event_time_coverage` because injected traffic stalled at event-time 21s and never crossed the 34.5s event-time boundary. That outcome is the honest contract for a stalled source; the regression was extended with continuous traffic so the production-path proof demonstrates actual event-time finalization rather than the fallback.
- The first scoped-keys revision of the regression failed to compile (`http_router` moved by an earlier `oneshot`); fixed by cloning the router handle. No production code was changed for this harness correction.

## Syslog/SNMP corroboration disposition

Unchanged and deliberately honest: existing syslog/SNMP interface probes can map a unique candidate target/interface read-only, but the ingress remains unauthenticated/provisional and carries no canonical scope. OI-4 therefore accepts those facts only as unresolved candidate evidence and never uses them for positive exact association. Transport/exporter binding may authenticate narrower parts of a lineage, but no complete positively qualified exact interface mapping exists in this increment; fabricating one or promoting candidate evidence would violate the canonical-identity requirement. gNMI lifecycle evidence and gNMI metric intervals are distinct evidence families sharing one acquisition lineage, not independently authenticated multi-source confirmation.
