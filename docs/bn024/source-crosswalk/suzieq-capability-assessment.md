# SuzieQ functional capability delivery assessment

Pinned upstream: `netenglabs/suzieq` `75198b5585ebef91f0659b6b1ec3c964cc2cd1ad` (Apache-2.0). Machine ledger: `suzieq-capability-delivery.v1.json`; structural inventory: `suzieq-upstream-inventory.v1.json`.

## Counting method

- Capability-family denominator: **27 upstream object families** — 19 polled service YAML families plus 8 derived/virtual sqobject families.
- Individual functional capability denominator: **68 capabilities**. Of these, **64** are implemented upstream and **4** are enterprise/Bonsai-required improvements absent upstream.
- Capabilities were generated from actual upstream service YAML, Avro schemas, cleaner functions, sqobject methods and pandas engine methods; they are not one-per-file or one-per-schema-field counts.
- No single overall parity percentage is meaningful across unlike domains. Use the explicit numerators/denominators in this table.

## Domain summary

| Functional domain | Upstream capabilities | Ledger-required capabilities | Existing equivalent | Native port implemented | Completed improvement | Planned improvement | Partial | Missing | Unassessed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Neighbor intelligence | 4 | 4 | 0 | 0 | 0 | 0 | 1 | 3 | 0 |
| Routing | 10 | 12 | 1 | 0 | 0 | 0 | 6 | 5 | 0 |
| Assertions | 4 | 5 | 0 | 0 | 0 | 1 | 1 | 3 | 0 |
| Configuration | 3 | 4 | 0 | 0 | 0 | 0 | 3 | 1 | 0 |
| Device intelligence | 10 | 10 | 0 | 0 | 0 | 0 | 2 | 8 | 0 |
| Overlay | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| Interface intelligence | 4 | 4 | 0 | 0 | 0 | 0 | 3 | 1 | 0 |
| Layer 2 | 11 | 11 | 0 | 0 | 0 | 0 | 5 | 6 | 0 |
| Network reasoning | 4 | 4 | 0 | 0 | 0 | 0 | 2 | 2 | 0 |
| Path reasoning | 3 | 3 | 0 | 0 | 0 | 0 | 1 | 2 | 0 |
| Collection assurance | 4 | 4 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| Historical analysis | 4 | 4 | 0 | 0 | 0 | 0 | 2 | 2 | 0 |

Completed-equivalence credit is deliberately narrow: only `EXISTING_EQUIVALENT` and completed `NATIVE_PORT_IMPLEMENTED` slices count. There are currently **0 completed improvements**. All three `IMPROVE_UPON_UPSTREAM` ledger entries remain incomplete and receive no completion credit. `EXISTING_PARTIAL` is never counted as complete. These counts do not imply production parity across all NOS releases. `DELIBERATELY_EXCLUDED` count is zero in this ledger.

## Disposition counts

| Disposition | Count |
|---|---:|
| `EXISTING_EQUIVALENT` | 1 |
| `EXISTING_PARTIAL` | 27 |
| `IMPROVE_UPON_UPSTREAM` | 3 |
| `NATIVE_PORT_IMPLEMENTED` | 1 |
| `PORT_REQUIRED` | 36 |

## High-value missing enterprise capabilities

1. **LLDP adjacency normalization and interface reconciliation** (`lldp.acquisition`).
2. **Structured interface hierarchy/LAG/subinterface/VRF completeness** (`interfaces.acquisition`).
3. **ARP/IPv6 ND neighbor intelligence** (`arpnd.acquisition`).
4. **VLAN/bridge/MAC forwarding relationships** (`vlan.acquisition`, `macs.acquisition`).
5. **Cross-NOS device-polled BGP operational state** complementing BMP (`bgp.acquisition`).
6. **Route-aware recursive LPM path resolution** (`routes.lpm`, `path.l3`).
7. **EVPN/VNI/VTEP operational normalization** (`evpnVni.acquisition`).
8. **Complete deterministic interface/BGP/OSPF/EVPN assertions** beyond the initial offline LAG-consistency slice, with explicit unknown and coverage.
9. **Unified collection-assurance ledger** across all acquisition sources.
10. **Configuration semantic interpretation**, absent upstream and still required for Bonsai.

## Defined-progress subset examples

These narrow ratios are useful because their numerators and denominators are
explicit; they are not overall parity percentages:

- Interface semantic acquisition requirements represented by this ledger:
  **0 of 4** interface-intelligence capabilities at complete implemented/equivalent
  level, **3 of 4** partial and **1 of 4** missing. The exact-XRd production-path
  shadow slice is implemented evidence but does not complete the broader interface
  acquisition capability because structured subinterfaces, network-instance/VRF
  attachment, broad NOS coverage and live vendor requalification remain missing.
- Interface assertion requirements: **0 of 1** complete; the corrected offline
  LAG-consistency slice plus the bounded retained cross-NOS assessment remains
  partial. The first slice now has typed API/DeviceDrawer exposure, but it is
  not a complete SuzieQ-style interface assertion matrix or live cross-NOS
  qualification.
- Assertion algebra requirements: **0 of 1** completed improvement; the
  deterministic verdict model remains a planned improvement even though typed
  facts now provide stronger completeness inputs.
- Qualified interface acquisition sources in the cross-NOS matrix: **2 of 8**
  originally assessed mature NOS families have any genuine interface
  implementation evidence (FRR and offline XRd); this is evidence presence,
  not production qualification. The newer SR OS/RouterOS/OcNOS roadmap targets
  are excluded because they have no assessed genuine source evidence in this
  session.

## Post-ledger implementation movement

`interfaces.assert` moved from `PORT_REQUIRED` to `EXISTING_PARTIAL`: `src/interface_relationships.rs` implements a narrow
offline LAG aggregate/member consistency slice using genuine Cumulus evidence
plus typed synthetic regressions. The corrective review pass repaired entity
identity, lifecycle filtering, duplicate accounting, batch-boundary handling
and unknown-versus-NOT_APPLICABLE semantics.

The 6 December cross-NOS vertical slice adds `src/native_evidence.rs`,
`src/native_assessment.rs`, `src/http_server/native_assessment.rs` and
`ui/src/lib/NativeAssessmentPanel.svelte`. It exposes deterministic retained
interface, configured network-instance attachment and EOS LLDP adjacency
evidence through one authenticated per-device assessment API and contextual
DeviceDrawer surface. This is evidence assessment, not a SuzieQ-equivalent
generic query/filter engine, fleet summary, live qualification, topology
derivation or authoritative graph projection. Accordingly `lldp.query` is
conservatively reclassified from `PORT_REQUIRED` to `EXISTING_PARTIAL` because
scoped per-device adjacency evidence retrieval now exists, while complete typed
fleet filtering, historical/as-of breadth and denominator-aware summaries
remain missing. `interfaces.query` and `interfaces.assert` remain partial; no
completed-equivalence count changes.

## Interpretation

- Bonsai is ahead in streaming BMP/RIB history, exporter/session identity, typed evidence digests, explicit unknown/completeness states, authenticated ingress and deterministic incident evidence foundations. Those advantages do not replace missing operational normalizers.
- SuzieQ is materially broader in polled operational tables: interfaces, LLDP, VLAN, MAC, ARP/ND, OSPF, routes, EVPN, MLAG, inventory, filesystem/process/time and assertions. Most remain `PORT_REQUIRED`.
- Important upstream limitations are preserved in the machine ledger: silent normalize defaults, first-match/version-all selection, questionable SONiC/Linux/Cumulus cleaner reuse, lossy route protocol mapping, whole-config hashing, and poll-miss lifecycle ambiguity.
- `nos_service_depth` distinguishes upstream selector existence, copy aliases, version selectors, command count, extraction mechanism and vendor cleaner existence. Bonsai implementation/acquisition/query booleans are conservative and exact-release scoped. The current candidate adds controlled production-path XRd 24.4.2 shadow acquisition evidence, but this does not mark generic IOS XR implementation, broad production acquisition or live vendor qualification true; XRd is a specific virtual implementation family and `iosxr` production qualification remains false.

## Recommended implementation waves

**Wave 1 — interface and adjacency truth:** structured subinterface identity, parent/LAG membership, VRF/network-instance attachment, LLDP, VLAN/bridge relationships and address ownership.

LLDP is no longer a generic “port the service” item. Its first implementation
slice is defined in `lldp.acquisition` from pinned `config/lldp.yml`,
`schema/lldp.avsc`, `services/lldp.py` cleaner functions and
`engines/pandas/lldp.py`: subtype-aware peer identity, unresolved
MAC/ifindex handling, protocol provenance, batch-scoped cross-resolution,
physical member versus logical bond layering, parallel-link preservation and
explicit one-sided/stale evidence. Query-time replacement of peer/interface
identity and silent CDP/LLDP merging are upstream limitations, not Bonsai
requirements.

The existing Bonsai implementation review is recorded in the same ledger
entry rather than treated as a greenfield parser task: `src/telemetry.rs`
already extracts SR Linux, OpenConfig and XR-native LLDP events;
`src/subscriber.rs` already performs capability-driven LLDP subscription
selection; `src/graph/mod.rs`, `src/collector/graph.rs` and
`src/http_server/device.rs` already write and expose neighbor/topology
projections. Those paths are reusable partial implementation evidence, but
they are not yet qualified typed adjacency intelligence: subtype resolution,
parallel-link identity, lifecycle/coverage and deterministic reverse
reconciliation remain missing and must be corrected in place rather than
replaced with a competing subsystem.

**Wave 2 — neighbor and routing evidence:** ARP/ND, MAC, route-aware LPM, recursive next-hop resolution, BGP operational state complementing BMP and explicit collection coverage.
**Wave 3 — assertions and operator scenarios:** interface/MTU/LAG/VLAN/LLDP/address assertions with deterministic verdicts and BN-030 evidence surfaces.
**Wave 4 — overlay and advanced routing:** EVPN/VNI/VTEP, underlay recursion, OSPF/IS-IS/LSDB topology using BN-026 contracts.
**Wave 5 — configuration semantics:** lossless AST, effective IR, policy/VRF semantics and change-impact explanation.



## Artifact structural validation

Focused validation in this implementation candidate: both JSON artifacts parse;
domain/disposition summary counts recompute exactly from the capability
entries; the capability ledger contains 68 entries with exactly the
disposition counts shown above (36 `PORT_REQUIRED`,
27 `EXISTING_PARTIAL`, 1
`NATIVE_PORT_IMPLEMENTED`, 1 `EXISTING_EQUIVALENT`,
3 `IMPROVE_UPON_UPSTREAM`); implementation completion counts
recompute exactly as 1 completed existing equivalent,
0 completed narrow native ports, 0
completed improvements, 1 planned-but-incomplete improvement,
30 partially implemented entries and 36
not-implemented port-required capabilities; the two partial IGP improvement
entries remain partial rather than planned or completed improvement credit.
Every capability has the required
mapping fields and non-empty acceptance scenarios. This is structural
consistency validation, not proof of semantic correctness or production
qualification.

## Verification for this artifact

Focused artifact validation: JSON parse passes for the inventory and delivery
ledger; 68 entries present; disposition and per-domain summary counts recompute
exactly from the entries; implementation completion counts recompute exactly
and do not count partial OSPF/IS-IS/LSDB implementation candidates as complete;
every capability has required mapping fields and non-empty acceptance
scenarios; the top-missing list contains exactly 10 entries. This validates
structural consistency only.
