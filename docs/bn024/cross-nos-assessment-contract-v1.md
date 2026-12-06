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

### Historical family provenance correction

Envelope provenance is originating retained-family provenance, not the newest batch header. Mixed-generation EOS and FRR evidence therefore preserves the family capture/batch identity, collector identity where the producer retained it, command acquisition interval where known, observation time, inventory revision/execution generation where applicable and parser/mapping provenance. Fields absent from legitimately older retained rows remain null/unknown with explicit `provenance_limitations`; they are not copied from a newer acquisition and no default collector such as `bonsai-local` is fabricated. Production merge contracts may still refuse cross-collector reconciliation where typed facts cannot corroborate independent collector identity; that limitation is explicit rather than hidden inheritance.

Latest acquisition attempt, latest usable retained evidence and originating capture generation are distinct response axes. A digest-less failed family is lifecycle/attempt evidence and is not converted into a fabricated populated-evidence envelope. Malformed or contradictory retained evidence still fails closed through the vendor-owned validator.

Shared population completeness is categorical and outcome-sensitive: complete scoped population, positive-empty population, partially usable population, malformed population, resource-truncated population, unsupported population, unavailable population or unknown population. Producer-specific detail remains in the vendor evidence and lifecycle metadata; no single completeness score is created.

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

## Producer retained-evidence validation contract

The shared read view does not replace vendor-owned integrity validation and does not weaken malformed/foreign-evidence failure behavior. Current production consumers and their loaders are:

| Producer | Coherent retained loader | Current supported family population | Clock and raw-capture boundary | Qualification |
|---|---|---|---|---|
| FRR CLI | `latest_retained_bundle()` in `src/enrichment/frr_interfaces.rs`, with separately loaded `latest_attempt_evidence()` | interface/state, neighbor/MAC/VLAN/version command families as represented by the existing FRR shadow contract | local acquisition only; original bounded command capture bytes/digests follow the existing FRR envelope and are not expanded into unlimited raw history | retained families are independently validated; partial, failed, missing-provenance and stale-last-usable states remain explicit |
| XRd OpenConfig gNMI | `load_evidence()` in `src/http_server/xrd_interfaces.rs` returning `(observation, attempt)` coherently | structured interface typed facts and normalizer status metadata for the existing interface profile | source gNMI notification clock is distinguished from local collector acquisition; retained normalizer status metadata does not fabricate source-event timing | configured implementation is controlled-lab/OpenConfig evidence only; no broad entity inventory claim |
| EOS/cEOS gNMI CLI-origin GET | `latest_retained_bundle()` in `src/enrichment/eos_l2.rs`, with separately loaded `latest_attempt_evidence()` | ARP/MAC/VLAN/LLDP fixed command families plus platform/version evidence | local acquisition only; fixed CLI command output text is retained in command-capture evidence where available. Family output digests are labelled by exact semantics, including `sha256_extracted_reserialized_canonical_json`; a canonicalized JSON digest is never presented as original wire-byte identity | typed EOS LLDP evidence is usable for one-sided production assessment; exact remote identity/reciprocal qualification remain bounded as documented below |
| SR Linux gNMI | `load_evidence()` in `src/http_server/srlinux_interfaces.rs` returning `(observation, attempt)` coherently | structured interfaces/subinterfaces and configured network-instance interface attachment families | device notification clock and local acquisition clock remain separate; family evidence retains validated typed facts/digest and reproducibility metadata, not unlimited original capture bytes | configured attachment only; no operational VRF membership or forwarding authority is inferred |

The shared envelope is only a validated read view over these records. Missing optional historical provenance remains unknown with explicit limitations; contradictory mandatory provenance, malformed envelopes, foreign identity and failed integrity validation remain errors. No second database, query language, raw-capture journal or vendor-neutral persistence authority is created.

## Interface relationship semantics

The analyzer consumes only validated typed facts. Canonical entity identity remains the typed subject axes; native display names are evidence. Subinterface index zero is a real distinct structured identity and is never conflated with the base interface. Non-zero subinterfaces use the canonical base entity plus structured parent/index refinement. No identity is inferred by stripping vendor prefixes or splitting dotted names.

Interface rows are one validated retained fact each, so mixed-generation duplicate or conflicting observations remain visible. The existing relationship engine emits positively established, unresolved, ambiguous, conflicting and unsupported outcomes without numerical confidence scores. No graph edge is created or promoted.

Configured SR Linux network-instance attachment is integrated as configured authority only. Exact target matching includes canonical device, network namespace, canonical base interface and structured subinterface index; identical names in different network namespaces are not conflated. Dispositions include positive within the same evidence scope, observed with unknown temporal compatibility across independent acquisitions, unresolved interface target, and contradictory attachment. It is never operational membership, forwarding installation, reachability or a verified VRF path.

LAG/bridge assessment remains the existing evidence-led implementation. A configured or reported member reference alone is not a valid aggregate; unresolved aggregate type, missing target and conflicting membership remain explicit.

## LLDP adjacency semantics

The first slice uses the existing supported EOS typed `lldp.neighbor` population. FRR currently has interface evidence but no typed retained LLDP population; XRd and SR Linux have no qualified native LLDP population in this increment. Those are exposed as distinct unsupported/not-acquired states rather than manufacturing false parity.

Subtype-aware chassis identifiers, port identifiers, system names, port descriptions, management addresses/capabilities, observation time, TTL/validity and population coverage are preserved. A hostname or management address is corroborating inventory evidence only; exact subtype-aware independently established chassis identity is required for full resolution. Candidate, ambiguous, unresolved, conflicting, stale, one-sided and reciprocal outcomes remain distinct. Restricted speakers do not receive hidden unauthorized inventory enrichment. Absence from incomplete/failed capture is not withdrawal.

The connected production assessment is explicitly one-sided retained local LLDP evidence plus authorized inventory corroboration in this milestone. Exact remote chassis/interface resolution and reciprocal production qualification remain unavailable unless their independently validated authorized source evidence is connected. The pure engine may support reciprocal reconciliation when supplied such populations; that engine capability is not claimed as current production qualification.

## API, resource and operator contract

Endpoint: `GET /api/devices/{address}/native-interfaces/assessment`.

The endpoint is read-only and never triggers acquisition or graph mutation. It requires authentication, enforces exact canonical speaker scope, and fails closed for tenant/RD-constrained management-plane grants. Authorization is applied to inventory candidates before deterministic canonical-identity ordering, bounded admission and truncation, so hidden inventory neither enriches a restricted response nor consumes its candidate budget and the bounded population does not depend on mutable storage order; final inventory identity and authorization are revalidated before response. It validates retained evidence before assessment and additionally refuses typed facts foreign to the validated canonical device, network namespace or originating capture envelope. Network namespace is propagated into the response and exact attachment matching rather than hard-coded away.

Bounds include one deterministic total analytical input ceiling of 2,048 typed facts with explicit relevant-family coverage, inventory candidate ceilings, four concurrent request permits, a ten-second execution deadline, output omission accounting and total response bytes. The admission permit is owned by the independently spawned worker: HTTP cancellation or deadline return cannot release capacity while extraction/analysis remains active, and there is no unbounded pre-admission worker queue. Timed-out work is resource-accounted until actual completion and its result is unknown rather than empty. Relevant-family omissions, inner LLDP omissions, incomplete inventory scans and output row omissions all downgrade the result to an explicitly labelled incomplete bounded scan rather than a definitive empty/complete result. Positive observations remain usable only within exact evidence scope; uniqueness, contradiction absence, missing-target absence and reciprocal absence are not positively established from incomplete input.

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
