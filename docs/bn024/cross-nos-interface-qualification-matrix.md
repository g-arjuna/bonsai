# Cross-NOS interface intelligence qualification matrix

Date: 2026-12-06 UTC; PR #90 closeout corrected 2026-11-26 UTC. This matrix records actual evidence and implementation
state; empty cells are not aspirational claims. Qualification terminology uses
the repository D/I/N/S/P/V/O convention: design, implementation, normalization,
scale, production, vendor-release and operational qualification.

| NOS family | Genuine source evidence currently available | Native interface implementation state | Exact release qualification | Acquisition status | Semantic coverage established | Remaining blocker |
|---|---|---|---|---|---|---|
| FRR (standalone) | Genuine authorized FRR 10.6.1 `show interface json` fixture and pre-correction live SSH evidence from PR #89 | Production shadow acquisition, bounded persistence, typed facts and first operator panel merged in PR #89 | Exact lab artifact profile for FRR `10.6.1_git` structured JSON | Core-managed authorized SSH slice; post-correction live re-execution not performed because credentials were rotated; L4 remains not executed | Base interface identity, admin/oper state, ifindex, type, MTU, speed Mbps, MAC, IPv4/IPv6, partial parent/master relationships; degraded outcome semantics | Live corrected-candidate browser/API journey and L4 matrix |
| Cisco IOS XR / XRd | Genuine XRd 24.4.2 gNMI capabilities and subscribe-once evidence; immutable image `ios-xr/xrd-control-plane:24.4.2` id `sha256:b3bd8e…a487f` | Offline normalizer (PR #90) plus current candidate reusable model-driven Subscribe ONCE production acquisition, durable shadow config-item persistence, authenticated API and contextual DeviceDrawer exposure; remains experimental shadow only | Exact inventory-declared artifact plus live exact model revisions are required; capture itself still does not prove complete schema conformance or physical IOS XR qualification | Controlled production-path validation replays genuine typed responses through a recording gNMI server; no new live vendor acquisition; canonical L0–L3 PASS on merged final implementation `8dd6ea4` | Base interface identity, admin/oper, ifindex, type, interface MTU, forced/negotiated speed semantics, MAC, subinterface-0 IPv4; missing/incomplete/partial/positive-empty distinctions; non-zero subinterfaces explicitly unsupported | Live vendor requalification, structured subinterface identity, network-instance/VRF/LAG extraction |
| Nokia SR Linux | Genuine M6F gNMI/YANG/capability evidence for pinned virtual artifact `ghcr.io/nokia/srlinux@sha256:ad3d4a…78dd6` (`26.3.1-410`); preserved subscribe-once evidence is narrow statistics only and lacks usable full interface/network-instance semantic payloads | Canonically validated consolidated correction implementation: bounded native object-level Subscribe ONCE acquisition, receipt-bound strict normalization, structured typed-fact/family validation, independent replay-safe shadow persistence, cancellation fencing, lossless API timestamps, authenticated API and DeviceDrawer evidence for interfaces/subinterfaces/addressing plus network-instance state and interface-ref configured attachment evidence | Experimental exact immutable virtual artifact only; no physical Nokia/SR OS or other-release qualification | Controlled production-path focused backend and browser validation PASS; canonical L0–L3 PASS on frozen implementation `411257a`; no new live vendor acquisition | Base interface identity, structured zero/non-zero subinterfaces, parent-child identity, admin/oper state, ifindex/type/MTU/speed/MAC, IPv4/IPv6 prefixes, network-instance state and interface-ref configured attachment evidence; leaf-level update merging and LAG unsupported | Genuine live full interface/network-instance payload qualification, physical Nokia qualification, leaf-level update semantics if required, no authoritative projection |
| Arista EOS/cEOS | Genuine pinned SuzieQ-derived EOS leaf02 structured LLDP/ARP/MAC/VLAN fixtures at upstream `75198b5`; cEOS 4.37.0F explicit gNMI connectivity evidence exists but is not structured L2 qualification | Canonically validated fixed CLI-origin gNMI GET production acquisition, existing typed normalizers, durable shadow persistence, authenticated API and contextual DeviceDrawer exposure for the bounded four-family batch | Experimental fixture-backed structured-format shadow support only; device-reported release is captured but exact live EOS/cEOS release and physical-platform qualification are not established | Controlled production wiring canonically validated on frozen implementation `ac29f56` and merged at `abb13e2`; no new live vendor acquisition; canonical L0–L3 PASS | LLDP adjacency, ARP neighbor, unicast MAC/FDB observation and VLAN database/membership shadow facts; independent per-family outcomes and positive-empty distinctions; no base interface-state acquisition or cross-family topology/forwarding reconciliation | Live exact-release qualification, base interface identity and authoritative-promotion gates |
| Cisco IOS XE | No current genuine versioned live evidence located in this session; generic CLI parser references are not interface-feature qualification | No native interface normalizer implemented | None | None | None | Authorized image/lab or genuine versioned capture |
| Juniper Junos | Text CLI fixture exists; no current genuine versioned live evidence located in this session | No native interface normalizer implemented | None | None | None | Authorized device/image or genuine structured XML/JSON evidence |
| SONiC | Upstream SuzieQ selector evidence and architectural requirements; no qualified modern STATE_DB/COUNTERS_DB/gNMI interface evidence in this slice | No native interface normalizer implemented; must not inherit FRR qualification | None | None | None | Genuine namespace-aware SONiC evidence and lab; ASIC/host namespace model |
| NVIDIA Cumulus | Historical genuine Cumulus SuzieQ CLI capture used by the original offline normalizer; no modern NVUE/kernel/FRR combined qualification | Legacy FRR-style CLI offline normalizer plus first offline LAG/bridge/parent/VRF relationship assessment in this validated implementation candidate (`src/interface_relationships.rs`); not modern Cumulus native state | Fixture-only upstream capture; not current Cumulus release qualification | No live modern Cumulus acquisition | Partial offline CLI semantics plus narrow offline LAG aggregate/member consistency over genuine fixture; bridge/parent/VRF structural reporting | Modern authorized image/evidence for NVUE/kernel/FRR relationship; production/API/operator exposure |
| Nokia SR OS | Roadmap target added through BN-024-08D research; no genuine interface evidence located in this session | No native interface normalizer implemented | None | None | None | Approved evidence/lab and source contract; do not infer from Nokia SR Linux |
| MikroTik RouterOS | Roadmap target added through BN-024-08B research; no genuine interface evidence located in this session | No native interface normalizer implemented | None | None | None | Approved evidence/lab/API contract; do not assume OpenConfig/gNMI |
| IP Infusion OcNOS | Roadmap target added through BN-024-08C research; no genuine interface evidence located in this session | No native interface normalizer implemented | None | None | None | Approved evidence/lab/source contract |

## Capability-level outcome after the first non-FRR adapter

| Semantic capability | FRR structured JSON | XRd OpenConfig gNMI | Cross-NOS finding |
|---|---|---|---|
| Canonical device identity | Qualified shadow slice: canonical inventory identity, not management address | Current candidate keys durable shadow evidence by canonical inventory identity plus namespace; management address is routing material only | Shared model is sound, but production identity lifecycle must continue through common acquisition authority rather than per-NOS copies |
| Base interface identity | Implemented | Implemented from OpenConfig list key | Compatible |
| Subinterface identity | FRR dotted/relationship evidence remains limited | Non-zero subinterfaces explicitly unsupported; index 0 addressing folded only as base-interface addressing | Additive typed-fact contract exists in this validated implementation candidate, but current genuine FRR/XRd evidence does not contain non-zero subinterfaces and producers intentionally emit no refinement; producer integration remains open |
| Admin/oper state vocabulary | Implemented | Implemented | OpenConfig token names differ but map cleanly without collapsing unknown |
| Interface type | Implemented | Implemented for observed ethernetCsmacd/other scope | Classification depends on both IANA type and `logical`; vendor-neutral mapping needs more scenarios |
| MTU | Implemented | Implemented as interface-level value | Units are bytes in both qualified sources, but XRd exposes distinct subinterface IPv4 MTU; layering must remain explicit |
| Speed | Implemented Mbps | Implemented Mbps from OpenConfig `SPEED_*` | Shared numeric+unit representation validated across CLI structured JSON and model-driven source |
| MAC | Implemented | Implemented when ethernet subtree exists | Unsupported/absent behavior validated on `Null0` |
| IPv4/IPv6 | Implemented | IPv4 implemented for subinterface index 0; IPv6 extraction implemented but unknown in genuine capture | Address ownership depends on subinterface modeling; cannot mature without structured subinterface identity |
| Namespace | FRR default namespace slice | Context supports namespace but genuine lab evidence is default only | SONiC/Cumulus will stress this axis; not yet cross-NOS qualified |
| VRF/network instance | FRR subject binding where source reports it | Not extracted; OpenConfig interfaces root does not establish network-instance attachment | Requires separate network-instance source and explicit conflict retention |
| LAG relationships | Partial FRR only | Not implemented | First narrow offline Cumulus fixture assessment implemented in this candidate; no XRd/FRR/cross-NOS qualification |
| Capture completeness | CLI command response plus degraded outcomes | gNMI initial sync plus non-atomic subtree merge; population denominator unknown | Completeness semantics are source-specific and must not be forced into one command-response envelope |

## PR #90 canonical closeout

PR #90 merged as `4c100ba56a06dfe57a5aed65c3920eb5c894757e`; final production
head `be277f97be8500d43fa724e0352d207ea26746ff`. Canonical L0–L3 passed on that
exact head; L4 remains NOT_EXECUTED. Durable evidence:
`docs/merger/evidence/2026-11-25-bn025-xrd-native-interfaces/canonical-l0-l3-be277f9.log`.
This does not change the qualification boundary for the merged PR #90 slice.
The current BN-024 candidate adds production-path acquisition/persistence/API/UI
implementation, but it remains an exact-artifact experimental XRd shadow
capability, not general IOS XR/OpenConfig support or an operator-ready Cisco
interface capability pending owner merge acceptance and live
vendor requalification.

## PR #112 canonical closeout

PR #112 final corrected implementation `8dd6ea4e11d95779232cd64f09300f27da7396b1` on
integration base `d852c7f1261ee3ac4ca5d2ba67ca5f253d733a46`: canonical L0–L3
passed on that exact frozen SHA in 3256 s with exit 0 (Rust 2129 passed/0
failed/18 ignored across 69 result lines; controlled production-path Chromium
journey plus intercepted deterministic UI-state controls inside the canonical
run). PR #112 merged as `4b1a4c76e3c9d8c26840b3e9d8227aad951637a1`. Durable
evidence: `docs/bn024/evidence/2026-12-05-final-corrections/canonical/`. L4
remains NOT_EXECUTED. This does not change the qualification boundary: the merged
candidate remains exact-artifact experimental XRd shadow evidence, not general
IOS XR/OpenConfig support, physical IOS XR qualification, structured non-zero
subinterface/VRF/LAG semantics or an authoritative projection.


## PR #113 canonical closeout

PR #113 frozen implementation `ac29f560cc814805c76cdb278a0a4fe87e657db1` on integration base `4b1a4c76e3c9d8c26840b3e9d8227aad951637a1`: canonical L0–L3 passed on that exact SHA in 3288 s with exit 0 (Rust 2164 passed/0 failed/18 ignored across 69 result lines; `bn02404_native_interface_api` 38 passed/0 failed/1 ignored; `bn024_xrd_openconfig_browser` 1/1 including controlled EOS and XRd Chromium acceptance; Python L3 aggregate 381 passed/28 skipped/1 deselected). Evidence: `docs/bn024/evidence/2026-12-05-eos-l2-consolidated/canonical-ac29f56-2026-12-06/`. Owner merge acceptance completed and PR #113 merged as `abb13e22b26a184c8a8efdcc51fb955240c9243a`; L4 remains NOT_EXECUTED. The bounded EOS result remains experimental fixture-backed shadow evidence only, not exact live EOS/cEOS release qualification, physical-platform qualification, base interface-state acquisition, complete IPv6 ND/VRF/LAG semantics, authoritative topology, installed forwarding or measured reachability.

## PR #114 canonical closeout

PR #114 frozen implementation `411257a67225e983b51bf522f2c74755163be735` on integration base `abb13e22b26a184c8a8efdcc51fb955240c9243a`: canonical L0–L3 passed on that exact SHA in 3255 s with exit 0 (Rust target executions 2200 passed/0 failed/18 ignored across 69 result lines; `bn02404_native_interface_api` 43 passed/0 failed/1 ignored; `bn024_xrd_openconfig_browser` 1/1 including controlled XRd/EOS/SR Linux browser acceptance; Python L3 aggregate 381 passed/28 skipped/1 deselected). Evidence: `docs/bn024/evidence/2026-12-06-srlinux-consolidated-correction/canonical-411257a-2026-12-06/`. PR #114 merged as `96c7caf3fae4f294c4d4c24c1d8e5f9343b87f43`; L4 remains NOT_EXECUTED. The SR Linux result remains exact immutable virtual-artifact controlled shadow evidence only, not genuine live payload qualification, physical Nokia/SR OS qualification, operational network-instance membership, forwarding/reachability, complete LAG semantics, leaf-level update merging or authoritative projection.

## 6 December 2026 — cross-NOS retained assessment overlay

The cross-NOS assessment candidate does not change any per-NOS acquisition qualification row above. It adds a shared validated read-only envelope and deterministic derived assessment over already retained shadow evidence for FRR, XRd, EOS/cEOS and SR Linux. This is not an additional acquisition route and does not advance live/vendor qualification.

| Overlay capability | Current bounded state | Explicit limitation |
|---|---|---|
| Shared retained evidence envelope | Implemented for FRR interface family, XRd interface family, EOS L2 families and SR Linux interface/network-instance families through vendor-owned validated readers; corrected envelopes use originating retained-family capture/batch/collector/acquisition provenance rather than newest-batch inheritance | Read view only; no additional fact journal, raw-capture journal or cross-NOS maturity score; optional historical provenance absent from older rows remains explicitly unknown |
| Interface hierarchy/address assessment | Implemented over retained FRR/XRd/SR Linux interface facts; EOS remains unsupported for base interface state because no base interface population exists | Mixed generations are not merged into an atomic snapshot; broad LAG/VLAN/live qualification incomplete |
| Configured network-instance attachment | Implemented for the exact SR Linux structured `interface-ref` evidence population; duplicate exact target observations distinguish exact replay, compatible independent generations, different generations and same-generation conflict | Configured evidence only; never operational membership, installed forwarding or reachability |
| LLDP adjacency evidence assessment | Implemented over existing typed retained EOS LLDP facts; connected production qualification is explicitly one-sided retained local evidence plus authorized inventory corroboration candidates | FRR/XRd/SR Linux native typed LLDP populations remain unsupported/not acquired in this slice; exact remote chassis/interface and reciprocal production resolution remain unavailable without independently validated authorized remote evidence; no authoritative topology discovery |
| Operator/API exposure | Authenticated read-only per-device assessment endpoint and contextual DeviceDrawer panel; authorization is applied before candidate truncation, worker admission remains owned until actual completion, and malformed/mismatched successful responses fail closed | Focused validation only in this increment; canonical L0-L3 NOT_EXECUTED; no graph promotion |
