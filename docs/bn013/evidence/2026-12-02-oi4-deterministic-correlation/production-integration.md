# OI-4 production integration proof

Implementation SHA: `5d75a5308600d4e9ea40da258e38a0bdd1f86dee`
Integration base: `e33bbebe240ac686adf908c452ea25d8c083f4c9` (current `main`/`origin/main` when the branch was created)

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
  → graph BonsaiEvent broadcast carrying critical_observation qualification
  → deterministic event-time correlator (best-effort consumer)
  → existing priority DetectionEvent write authority (write coordinator)
  → authorized GET /api/detections surface
```

`src/server_startup.rs` starts the consumer only for a Core graph store and passes the existing write coordinator when present. Critical receipt durability never waits for correlation; broadcast lag is counted as explicit coverage loss. Correlation output is derived best-effort evidence and does not inherit the durability claim of the original critical receipt.

## Executed production-path regression

Regression: `tests/gnmi_subscription_e2e.rs::distributed_subscription_evidence_reaches_verified_coverage`.

The test uses the real mock-gNMI subscriber and the production collector forwarder path. It does not invoke the correlator directly and does not bypass collector admission, queueing, authenticated ingest, authority validation or graph projection. It sends typed counter/speed observations and critical Ethernet1/1 baseline → DOWN → UP lifecycle observations through the same authenticated subscription path. The metric interval ending at event time 11s arrives before the witnessed 20.5s DOWN/22.5s UP transitions in processing order, but overlaps the episode event-time horizon.

The test first verifies the existing typed metric evidence and then reads the DetectionEvent read model. It separately queries `GET /api/detections?limit=50` through `router_from_state` with a minted viewer JWT and asserts the same episode is visible. An unauthenticated request is asserted `401 Unauthorized`.

Episode assertions include:

- `rule_id == interface_operational_episode`
- canonical subject `dc-e2e\0test:device:e2e-dut`
- interface `Ethernet1/1`
- opening event time 20.5s and closing event time 22.5s
- opening witnessed-transition evidence is referenced
- at least one typed metric interval is referenced as supporting evidence
- `causal_conclusion == unresolved_no_root_cause_claimed`

Final direct execution of the compiled CI-profile binary:

```text
/home/arjuna/.cache/bonsai-ci/build-lane/ci/deps/gnmi_subscription_e2e-01661ce089ac5e9d \
  distributed_subscription_evidence_reaches_verified_coverage --exact --nocapture
```

Result:

```text
1 passed; 0 failed; 5 filtered out
test execution: 17.38s
GNU-time wall: 17.42s
maximum RSS: 1,114,892 KiB
swaps: 0
exit: 0
```

The one-compile artifact preparation for the resource and gNMI integration binaries used the trusted lane command recorded in `resource-verification.md` and completed in 7m21.63s.

## Failed/superseded integration attempt

The first conversion of this test to the production forwarder failed with `path A never observed`: the production forwarder negotiated zstd compression while the test lab's gRPC server did not enable `accept_compressed(CompressionEncoding::Zstd)`. The harness was corrected to match the production server startup compression surface; no production compression, authentication or forwarding behavior was weakened. A subsequent compile-only correction was required to clone the write-coordinator `Arc` into the graph-writer task before also exposing it to the correlation task. These superseded attempts are not counted as passing evidence.

## Syslog/SNMP corroboration disposition

The independent syslog/SNMP audit result is negative and deliberately honest: existing syslog/SNMP interface probes can map a unique candidate target/interface read-only, but the ingress remains unauthenticated/provisional and carries no canonical scope. OI-4 therefore accepts those facts only as unresolved candidate evidence and never uses them for positive exact association. No positively authenticated syslog/SNMP interface ingress exists to qualify as independent production corroboration in this increment; fabricating one or promoting address/interface candidate evidence would violate the canonical-identity requirement.
