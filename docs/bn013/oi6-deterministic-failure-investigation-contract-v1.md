# OI-6 deterministic failure-investigation contract v1

Status: REVIEW_READY implementation contract for `feat/bn013-oi6-deterministic-failure-investigation`. Canonical L0-L3: NOT_EXECUTED pending independent semantic review.

## Bounded operational scenario

The first scenario is one persisted OI-4 interface operational episode on one canonical inventory device, one destination address in one explicit network instance/VRF, and one address family. The deterministic analysis joins only evidence already acquired and retained by Bonsai:

1. durable OI-1/OI-2 interface observation receipts;
2. OI-3 typed interface metric intervals retained in the exact interface projection;
3. the immutable OI-4 episode feature document;
4. OI-5 temporal topology reconciliation for the exact episode and canonical device;
5. independently acquired native route-table shadow evidence and its bounded recursive next-hop resolution.

No live acquisition is performed by the analysis endpoint. Focused validation uses synthetic controls passed through production wire/receipt/digest conversion paths; it does not use genuine historical vendor captures, live NOS acquisition, independently observed installed forwarding or measured reachability. Measured reachability probes and temporal installed-route history are unavailable in this milestone and remain explicit missing prerequisites.

## Identity and authority

- Device identity is the canonical inventory identity (`external_id` where present), never the management address alone.
- The exact episode must belong to the target canonical device and parse as the OI-4 schema.
- Episode evidence references must match the episode canonical subject, scope, interface and durable receipt/interval identity exactly. Durable interface receipts are decoded from the persisted protobuf and their payload/immutable-evidence digests are recomputed rather than trusted from the receipt row.
- Positional interface evidence references carry `(authority_epoch, authority_instance, collector_session_generation, execution_generation, collector_epoch, collector_sequence)`. OI-3 typed metric authority metadata does not independently expose positional collector epoch/sequence; its available authority axes plus collector/session identity are bound through the exact continuity-domain hash participating in the metric evidence revision. Typed metric references therefore carry the exact source evidence revision. Retained typed intervals must be finalized, consumer-eligible historical intervals, authority-verified, revision-identical and temporally compatible with the episode. Latest projections are context only, not present authority.
- OI-5 linkage requires schema identity, persisted row identity, canonical subject/device/interface/dependency scope identity and exact recomputation of the episode evidence revision. The revision contract hashes complete episode evidence references, including exact source revisions and authority axes. Episodes persisted before those fields existed therefore fail OI-6 closed as incomplete rather than being over-qualified.
- Query/creation requires the registered target to be enabled and in the caller's routing scope. Creation additionally requires Operator. Reads are ApiReadonly. Both paths revalidate current operational-scope ownership through active collector bindings before returning evidence; authorization revocation is fail-closed.
- Investigation identity is SHA-256 over schema version, canonical subject, interface, destination/network-instance/family and exact input-evidence digests. Wall-clock time is not an identity input.

## Durability, concurrency and recovery

- Completed investigations are immutable DetectionEvent rows under rule `oi6_deterministic_failure_investigation` with stable deterministic identity.
- Exact retry after a lost response is idempotent. Changed input evidence produces a distinct investigation identity; contradictory same-identity publication fails closed through the stable-id detection persistence contract.
- A crash before persistence produces no completed result. A crash after persistence but before the response is safely retryable; the retried deterministic input resolves to the same identity.
- Admission is bounded: at most two concurrent analyses per process and an eight-second API deadline. Excess requests are rejected rather than queued without bound. Cancellation drops the asynchronous investigation; any already-dispatching blocking database work remains separately bounded by the five-second store query timeouts.
- Distinct persisted investigations are capped at 256 per canonical device. The population check and stable-id publication are serialized inside the core process; exact retry of an existing identity does not consume additional population. Persistence inherits bounded DetectionEvent retention; it is not an indefinite archive.
- Interface-reference scanning, typed-metric-reference scanning, OI-5 rows scanned and output arrays are explicitly capped; hitting a scan cap is explicit coverage loss. The HTTP response has a byte ceiling and reports truncation.

## Evidence boundaries and uncertainty

The result is a deterministic temporal evidence chain only. It does not claim root cause, cross-protocol causality, installed forwarding correctness, packet forwarding, measured reachability, service impact or uninterrupted BMP/session continuity. OI-5 logical path consequences remain calculated advertised-topology consequences. Native route output is selected-route shadow evidence; `fib`/`installed` fields are source evidence only and never verification of actual forwarding. Capture time is local acquisition time, not remote event time. Absence of evidence is never evidence of absence.

Missing durable receipts, evicted typed metric intervals, absent OI-5 reconciliation, absent or time-misaligned native route evidence, identity mismatch, incomplete capture qualification and unavailable measured reachability are preserved in `missing_prerequisites` or `coverage_limitations`. Genuine contradictory evidence is separately enumerated. An investigation may complete as `completed_incomplete_evidence_chain`; incomplete evidence must never become a healthy/healthy-path conclusion.

