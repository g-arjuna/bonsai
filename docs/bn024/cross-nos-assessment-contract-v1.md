# Cross-NOS retained interface/adjacency assessment contract v1

Date: 2026-12-06 UTC. Owning backlog slices: BN-024-03/03A feature and qualification contracts, BN-024-06 interface/L2 semantics, BN-024-09 shared evidence lifecycle/shadow comparison, BN-024-14/15 relationship/projection boundaries, and BN-030 contextual operator exposure. BN-024-16/17 path dependency is explicitly future work; this slice does not implement a path engine.

## Selected reuse boundary

The implementation audit found three existing semantic authorities and reused them rather than creating a competing engine:

- `src/interface_relationships.rs`: pure offline structured interface, parent, LAG, bridge and VRF/master relationship assessment over typed `interface.state` facts.
- `src/lldp_relationships.rs`: bounded pure LLDP identity, lifecycle, coverage, remote resolution and reciprocal-evidence reconciliation.
- NOS-owned retained-evidence validators/loaders in `src/enrichment/frr_interfaces.rs`, `src/enrichment/eos_l2.rs`, `src/http_server/xrd_interfaces.rs` and `src/http_server/srlinux_interfaces.rs`.

The new shared implementation is deliberately small:

- `src/native_evidence.rs` defines a validated read-only `RetainedEvidenceEnvelope` plus explicit clock qualification. It is derived from already validated vendor retained evidence. It is not another fact journal, raw-capture store or authority-promotion path.
- `src/native_assessment.rs` composes the two existing pure analyzers, summarizes validated interface facts without merging generations, and adds exact configured network-instance attachment disposition semantics.
- `src/http_server/native_assessment.rs` exposes one authenticated read-only assessment endpoint. Retrieval goes through NOS-owned validated evidence readers and cannot bypass their integrity validation.
- `ui/src/lib/NativeAssessmentPanel.svelte` is a contextual DeviceDrawer renderer of that typed backend contract. It performs no relationship inference and no canonical identity correction.

Production consumers of the shared envelope in this slice are FRR, XRd, EOS/cEOS and SR Linux through the assessment endpoint. Vendor acquisition/storage remains source-specific. No fourth persistence implementation was introduced.

## Evidence envelope contract

The envelope carries canonical device, network namespace, vendor/profile/family, originating capture and batch identity, collector provenance, inventory authority revision, execution generation where available, source event interval where present, local acquisition interval, explicit clock qualification, normalization/mapping identity, population and field coverage, outcome/usability labels, qualification disposition, shadow-only status, capture digest, typed-fact count, retention disposition and resource limitations.

The envelope is a validated read view. It does not copy the complete vendor fact populations and does not erase exact-artifact restrictions, unsupported fields, temporal qualification or shadow-only boundaries. It does not produce a cross-NOS maturity score.

### Clock-domain correction (B1)

For SR Linux, typed-fact `observed_at` is device notification source time. Family start/completion and response receipt timestamps are local collector acquisition time. They are no longer ordered against one another. A family carries `source_event_min_ns`/`source_event_max_ns` in the source domain and one of:

- `unknown_offset` when source-timestamped events exist;
- `no_source_events` for a positive-empty/no-event population;
- `local_acquisition_only` for non-admissible attempts with no source-event population.

Malformed source timestamps remain invalid. Local acquisition timing invariants remain enforced. A device clock ahead of the local clock is therefore structurally valid but cross-domain ordering claims are prohibited. No generalized clock synchronization is implemented. XRd entity facts retain source gNMI notification timestamps and therefore use `unknown_offset`; normalizer status facts are local metadata and never widen that interval. EOS and FRR CLI evidence is explicitly `local_acquisition_only` because those producers have no independent source-event clock.

### Batch usability correction (B2)

Every recognized SR Linux batch outcome now has an explicit family-usability relationship. `completed_within_scope` requires two usable families; `partial` requires exactly one; non-admissible outcomes (`authorization_denied`, `cancelled`, `failed`, `timed_out`, `truncated`, malformed/unsupported/admission/persistence outcomes and related attempt outcomes) must carry zero newly usable families. Contradictory combinations are rejected. Legitimate failed attempts remain retrievable as attempt evidence, while previously retained independent family evidence remains governed by the observation transaction.

### Cancellation publication boundary (B3)

Cancellation is checked before durable publication is dispatched. Once the durable compare/write transaction is dispatched, it completes under the owned admission permit; a dropped client request does not retroactively cancel a committed graph transaction. The evidence language therefore distinguishes cancellation before publication dispatch, publication already dispatched, publication completed, and a client no longer awaiting the result. It does not claim an absolute guarantee that late cancellation prevents publication.

### Replay and raw-evidence terminology (B4/B5)

Exact replay is observation-preserving replay, not necessarily a literal storage no-op: latest-attempt replay metadata may be updated while original observation time, source identity, fact population and qualification are preserved. Replay of an already represented independent family generation does not refresh unrelated mixed-generation evidence. Retained SR Linux evidence contains digests, typed evidence and reproducibility metadata, not unlimited historical capture bytes. Digest provenance, retained typed evidence, reproducible normalization and replay from available original bytes remain distinct; no unlimited raw-capture journal is introduced.

## Interface relationship semantics

The analyzer consumes only validated typed facts. Canonical entity identity remains the typed subject axes; native display names are evidence. Subinterface index zero is a real distinct structured identity and is never conflated with the base interface. Non-zero subinterfaces use the canonical base entity plus structured parent/index refinement. No identity is inferred by stripping vendor prefixes or splitting dotted names.

Interface rows are one validated retained fact each, so mixed-generation duplicate or conflicting observations remain visible. The existing relationship engine emits positively established, unresolved, ambiguous, conflicting and unsupported outcomes without numerical confidence scores. No graph edge is created or promoted.

Configured SR Linux network-instance attachment is integrated as configured authority only. Exact target matching includes canonical device, network namespace, canonical base interface and structured subinterface index; identical names in different network namespaces are not conflated. Dispositions include positive within the same evidence scope, observed with unknown temporal compatibility across independent acquisitions, unresolved interface target, and contradictory attachment. It is never operational membership, forwarding installation, reachability or a verified VRF path.

LAG/bridge assessment remains the existing evidence-led implementation. A configured or reported member reference alone is not a valid aggregate; unresolved aggregate type, missing target and conflicting membership remain explicit.

## LLDP adjacency semantics

The first slice uses the existing supported EOS typed `lldp.neighbor` population. FRR currently has interface evidence but no typed retained LLDP population; XRd and SR Linux have no qualified native LLDP population in this increment. Those are exposed as distinct unsupported/not-acquired states rather than manufacturing false parity.

Subtype-aware chassis identifiers, port identifiers, system names, port descriptions, management addresses/capabilities, observation time, TTL/validity and population coverage are preserved. A hostname or management address is corroborating inventory evidence only; exact subtype-aware independently established chassis identity is required for full resolution. Candidate, ambiguous, unresolved, conflicting, stale, one-sided and reciprocal outcomes remain distinct. Restricted speakers do not receive hidden unauthorized inventory enrichment. Absence from incomplete/failed capture is not withdrawal.

## API, resource and operator contract

Endpoint: `GET /api/devices/{address}/native-interfaces/assessment`.

The endpoint is read-only and never triggers acquisition or graph mutation. It requires authentication, enforces exact canonical speaker scope, and fails closed for tenant/RD-constrained management-plane grants. It validates retained evidence before assessment and additionally refuses typed facts foreign to the validated canonical device, network namespace or originating capture envelope. Network namespace is propagated into the response and exact attachment matching rather than hard-coded away. Bounds include one deterministic total input budget of 2,048 typed facts across all evidence families, inventory candidate ceilings, concurrent request permits, execution deadline, output truncation and total response bytes. Fact-population omission and inventory-candidate truncation both downgrade the result to an explicitly labelled incomplete bounded scan rather than a definitive empty or complete result.

The DeviceDrawer panel is the contextual operator surface. It displays feature availability, provenance envelopes, structured interfaces/addressing, relationship outcomes, configured network-instance attachment, LLDP adjacency where supported, unresolved remote identity, freshness/mixed-generation limitations, unsupported/not-acquired distinction, denial/error states and shadow-only qualification. It remains useful without an AI provider.

## Explicit non-goals and limitations

- no authoritative graph projection or topology edge promotion;
- no live device writes or acquisition on ordinary retrieval;
- no general topology/path redesign;
- no universal NOS maturity score;
- no claimed live vendor qualification from controlled synthetic payloads;
- no complete historical raw capture journal;
- no claim that reciprocal LLDP evidence proves an independent physical cable;
- no MCP tool exposure in this first slice; the authenticated HTTP assessment contract is the reviewed surface;
- no canonical L0-L3 execution in this intermediate review increment.
