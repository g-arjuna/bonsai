# BN-024 model-driven interface acquisition implementation contract v1

Status: implementation contract for `feat/bn024-model-driven-interface-acquisition`.
Exact initial profile: Cisco XRd `ios-xr/xrd-control-plane:24.4.2` using OpenConfig interfaces.
Evidence level: production wiring plus controlled-gNMI/fixture validation only; live exact-release qualification is not inferred.

## 1. Acquisition request identity

A capture request is the tuple of canonical inventory device identity, acquisition feature/profile
`xrd-openconfig-interfaces-subscribe-once`, effective applicable acquisition-plan authority, credentials
reference, transport-security mode, collector assignment identity, inventory authority revision and
server-issued capture id. Management addresses are routing material only and never canonical identity.
Inventory revision is not collector execution-generation authority; the local manual snapshot records
`execution_generation=null` rather than fabricating collector authority. Capture identity is unique per
accepted acquisition attempt; replay of the same raw capture is deterministic but does not forge a new
observation time.

## 2. Inventory and credential authority

Only devices present in trusted inventory with a gNMI target and an authorized credential reference are
eligible. The API entry point resolves the route address through the existing canonical device identity
mechanism. Credentials are resolved transiently for the connection and are never serialized in evidence,
API responses or logs. Unsupported tenant/VRF ownership combinations fail closed. A collector or inventory
authority revision/generation captured at admission fences stale completion; a changed assignment, revoked
credential, inventory revision, collector assignment or explicit inventory acquisition disablement yields
`authorization_denied` rather than promoting stale results or emitting a bypass Subscribe RPC. The fixed
XRd shadow snapshot is not an arbitrary schema-plan execution API and does not execute user-selected paths;
its wire path remains compile-time fixed by this contract. In `explicit` acquisition mode the effective
applicable selected-path plan is the complete desired acquisition plan, so an exact or ancestor approval
covering the fixed path is required before any Subscribe RPC. `automatic` mode retains the established
capability/profile-derived local acquisition semantics and authorizes only this narrow manual read-only
snapshot, distinctly from continuous subscription approval. A missing, malformed or revoked schema-bound
approval fails closed when such a binding is present.

Before admission the API resolves the complete effective override-adjusted selected-path plan. Failure to
retrieve that authority surface is explicit `acquisition_authority_unavailable`/authority-unavailable
eligibility, never an empty override population. The worker carries a narrow effective authority snapshot:
acquisition mode, schema-binding identity/approval shape, and the canonical structured path witness or
witnesses that cover this fixed feature path. After bounded acquisition and before durable usable
publication it recomputes the current effective plan and re-evaluates the same authorization. Removal or
replacement of the covering witness, acquisition-mode change, schema-binding change/revocation, malformed
path authority or unavailable override authority invalidates the result; newly acquired facts are stripped
and only the bounded denied attempt disposition is retained. Unrelated override additions/removals do not
alter this witness fingerprint and therefore do not invalidate an otherwise authorized capture. Overrides
have no independent atomic generation in the existing registry contract, so one narrow publication-time race
remains: a covering override can theoretically be removed and identically restored between admission and
the post-acquisition fence, leaving the final fingerprint unchanged. This implementation does not claim a
global transactional authorization redesign; it documents that narrow shadow-evidence race rather than
inventing a parallel authority database.

## 3. Transport ownership

The implementation uses the existing Bonsai gNMI connection, credential and TLS security contracts. It
does not introduce another collector protocol, scheduler or independently owned connection-management
system. Local capture is valid only when the request is admitted by the existing local authority path.
Remote collector execution is intentionally not implemented for this capture type in this increment and is
reported as unsupported/fail-closed; no silent local fallback occurs. Explicit isolated-lab plaintext is
accepted only when explicitly authorized by the target security configuration; legacy inferred plaintext is
not valid.

## 4. Effective schema and profile selection

The exact first profile is narrowly qualified by device-advertised capability evidence for:

- gNMI JSON_IETF encoding;
- `openconfig-interfaces` revision/version `3.0.0`;
- `openconfig-if-ip` revision/version `3.5.0`;
- `openconfig-if-ethernet` revision/version `2.12.1`;
- Cisco XR OpenConfig interface deviations dated `2024-02-21` in advertised model evidence;
- the exact image/inventory artifact identity `ios-xr/xrd-control-plane:24.4.2` when inventory carries
  trusted artifact/build identity.

Capability advertisement is prerequisite evidence, not proof of complete YANG conformance. Runtime release
identity is not trusted merely because an operator typed a version string. The implementation distinguishes
inventory-declared platform/vendor labels, inventory-declared immutable software artifact, device-advertised
model/encoding evidence and device-reported release/build evidence. Present vendor/platform labels that are
incompatible with Cisco XRd fail closed before network access even when artifact metadata is present. The
current XRd capture evidence does not contain a device-reported exact release/build identity; exact inventory
artifact admission therefore authorizes only explicitly experimental shadow execution, not positively
release-qualified dispatch. Missing prerequisite models, wrong revisions, absent encoding or a conflicting
declared platform/artifact profile produce `missing_schema_prerequisites` or `unsupported_profile` before
Subscribe.

The supported subscribe path is exactly `/openconfig-interfaces:interfaces/interface[name=*]` in ONCE mode.
No arbitrary gNMI path execution interface is exposed.

## 5. Capture completeness

Capture admission state is distinct from transport, synchronization, normalization, population completeness,
field-level coverage, durable publication and latest-usable-evidence states. The persisted/API completeness
structure carries those axes categorically; no aggregate quality percentage is invented. Canonical outcomes are: `admission_rejected`, `unsupported_profile`, `missing_schema_prerequisites`,
`authorization_denied`, `connecting`, `acquiring`, `initial_sync_received`, `completed_within_scope`,
`partial`, `truncated`, `malformed`, `timed_out`, `cancelled`, `transport_failed`, `persistence_failed`.

A Subscribe RPC that opens or closes cleanly is not completeness. Completeness requires all of: bounded
typed protobuf response acceptance, content within requested scope, valid notification/update shape,
terminal `sync_response`, absence of truncation/resource exhaustion, normalizer acceptance or explicit
record-level failure accounting, and durable persistence. Population completeness additionally accounts for
entities omitted, output facts omitted, rejected/invalid records, address omissions and conflicting field
observations; output-budget exhaustion is truncation, not complete success. Non-atomic subtree notifications
may merge into records only with ordering/timestamps/conflicts preserved. Deletes are unsupported in this
slice. A partial capture is never promoted as complete because the stream ended. The accepted production
transport boundary is the first terminal `sync_response` required by ONCE semantics; post-sync content is
outside the accepted capture boundary and is neither consumed nor claimed as validated.

## 6. Observation time semantics

The capture retains separate timestamps: device/source notification timestamps, per-response local receipt
metadata in the canonical capture representation, first/last local receipt summaries, capture start, initial
synchronization, transport completion, capture completion, ingestion time and replay time. Merged snapshot
facts do **not** derive `TypedFact.valid_from` or `valid_until` from capture timestamps. Those fields remain
unknown unless the source establishes actual state validity. `observed_at` is the bounded observation
timestamp selected by the existing typed-fact contract; capture interval and per-source ordering are
preserved as evidence metadata rather than implied simultaneous validity.

## 7. Normalizer dispatch

The sole XRd interface parser remains `xrd_openconfig_interfaces`, reached through the receipt-bound
`NormalizerRegistry`; production acquisition does not invoke the parser as an ad-hoc bypass. Production
acquisition converts typed protobuf notifications into the same semantic capture representation used by the
genuine offline fixture path so the two paths converge, while adding bounded local receipt metadata. No
second XRd normalizer is introduced. Profile dispatch uses the registry resource budget. Because exact
device-reported release/build evidence is unavailable, dispatch is the explicit experimental shadow path
even when the inventory artifact exactly matches the approved XRd 24.4.2 artifact. Structured non-zero
subinterfaces remain explicitly unsupported. Missing evidence, unsupported fields and conflicts are not
collapsed into success.

## 8. Durable persistence and retention

Retained evidence is shadow-only and keyed by canonical device identity plus network namespace/scope. It
stores capture id, exact profile, required and advertised model revision evidence, raw evidence digest,
parser and mapping revision, normalized typed facts or explicit outcome, completeness/coverage, collector
authority context and the distinct timestamps above. It is restart-safe, deterministic on exact replay,
isolated by device/scope and bounded by existing retention/admission limits. Config-item records are mutable
latest-state records: the implementation separates latest acquisition attempt from latest retained usable
evidence and does not describe them as immutable history. Capture completion, first durable ingestion and
exact-replay admission time are distinct fields; replay never fabricates a new capture or observation time.
Same-identity contradictory content fails closed, failed/partial acquisition does not replace the last
usable complete observation, and serialized concurrent publication keeps the deterministically newest
attempt. Evidence is never promoted into authoritative graph state in this batch. A persistence failure is
represented explicitly rather than presenting volatile results as durable.

Retrieval validation is outcome-sensitive. A latest usable observation must be a `completed_within_scope`
capture with exact-artifact qualification, scoped synchronization, transport completion, digest,
normalizer/parser/dispatch identity, complete normalization and population/field coverage, and
`usable_within_shadow_scope` disposition. A latest acquisition attempt may instead be a legitimate
pre-artifact failure — disabled acquisition, explicit-plan denial, missing/contradictory inventory artifact
or another failure before artifact admission — without fabricating artifact evidence. Once an outcome or
retained timing/count fields show that artifact admission or the transport boundary was crossed, exact
artifact qualification remains mandatory integrity evidence. Canonical device identity, record version,
network namespace, profile, subscription path, shadow-only marker, foreign-evidence rejection and bounded
failure-detail validation are invariant for successful and failed records.

## 9. Cancellation and resource bounds

Acquisition is bounded by explicit per-phase ceilings plus an end-to-end acquisition deadline and by
cancellation-safe owned-worker admission. Controls include bounded concurrent captures, per-device duplicate
suppression, connect/RPC/stream deadlines, maximum responses, maximum decoded update entries, individual
response bytes, aggregate capture-envelope bytes, interface count, normalizer input/output fact budgets,
persistence bytes and API response bytes. Dropping the HTTP request signals cancellation to the transport,
but the admission permit is owned by the worker performing acquisition/persistence. Once durable compare/
write publication has been dispatched, that bounded write completes under admission ownership instead of
being silently half-cancelled; this is not an uncontrolled queue and does not permit persistence to outlive
its resource accounting.

## 10. Authenticated exposure

The operator API uses existing HTTP authentication, role enforcement and canonical device scope resolution.
Read access exposes retained evidence and outcome; collection requires operator authority. Unsupported,
denied, unavailable, partial, malformed, stale and shadow-only states remain explicit. DeviceDrawer reuses
existing native-interface contextual patterns and displays support prerequisites, capture lifecycle,
retention/freshness/completeness and typed fields distinctly. No green support status is manufactured.
The drawer validates successful retrieval responses before assigning them to evidence state: available,
no-usable and unavailable states are distinct; malformed success bodies and mismatched canonical device
identity are explicit contract errors rather than empty evidence. Asynchronous generation checks are
repeated after response-body processing, and a denied or failed refresh after collection clears previously
presented evidence instead of continuing to present it as currently authorized. MCP is not expanded unless
a concrete read-only workflow is added with the complete policy registration chain; this increment
currently does not add one.

## 11. Exact qualification boundary

Implemented evidence demonstrates production wiring with controlled typed gNMI servers and genuine
historical XRd fixture normalization. It does not establish physical IOS XR support, generic OpenConfig
support, continuous streaming acquisition, full subinterface semantics, network-instance/LAG extraction,
topology projection, forwarding correctness or live exact-release operational qualification. Live XRd
verification is separately classified only if performed against the exact artifact with recorded evidence.
