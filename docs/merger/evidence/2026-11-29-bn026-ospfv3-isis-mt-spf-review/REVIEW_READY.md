# BN-026 OSPFv3 / IS-IS IPv6 multi-topology / bounded SPF review evidence

Status: REVIEW_READY, not MERGE_READY.

Validated implementation SHA: `ea3b54d6bc8241c9c9ab43f2d6f508f1a6726865`.
Exact integration base in the worktree at validation: `5b8c981a12c6b1b3d534d1e74bcee9388c33705a` (current origin/main after the PR #101 merge). The implementation commit is a direct child of that base.

## Scope implemented

- Initial fixed-default-VRF FRR OSPFv3 neighbor and detailed LSDB normalization:
  - interface-qualified neighbor source keys (`<router-id>%<interface>`),
  - IPv6 link-local neighbor identity,
  - area/interface/AS flooding-scope separation,
  - Router, Network, Link, Intra-Area-Prefix, Inter-Area-Prefix, Inter-Area-Router, AS-External and Type-7/NSSA normalized subsets,
  - numeric sequence/checksum preservation,
  - link-scoped prefix evidence retained as link evidence rather than ordinary reachability,
  - explicit missing OSPFv3 instance-ID evidence; no instance ID is invented.
- IS-IS IPv4/IPv6 and multi-topology semantics:
  - numeric topology IDs correlated only within the same LSP from LSP-level MT Router Info,
  - FRR item-level `mtId` display tokens retained as raw metadata rather than authoritative numeric identity,
  - IPv4 and IPv6 relationships/prefixes can select distinct topology scopes and metrics,
  - unknown topology membership remains unknown rather than proof of default topology membership.
- Bounded logical SPF/ECMP analysis:
  - scoped logical vertex IDs selected explicitly by the caller,
  - deterministic Dijkstra ordering,
  - directed advertised metrics,
  - parallel-link and equal-cost alternatives within explicit bounds,
  - missing metrics excluded rather than substituted,
  - checked accumulated-cost overflow,
  - predecessor/path/evidence-reference bounds,
  - incomplete topology cannot establish definitive destination absence,
  - response boundary remains advertised logical topology, not installed routing, LFIB or forwarding.
- HTTP query selectors require both SPF vertex IDs together and `include_topology=true`; malformed or partial selectors are rejected.
- Protocol-extension matrix updated to revision `2026-11-29.per-feature.ospfv3-isis-mt-spf` with truthful OSPFv3 and IS-IS IPv6/multi-topology states.

## Source-shape verification

Upstream FRR exact tag `frr-10.6.1` was inspected before implementation:

- `ospf6d/ospf6d.c`: fixed command syntax is `show ipv6 ospf6 [vrf <NAME|all>] database ... [json]`; when VRF is omitted, `OSPF6_FIND_VRF_ARGS` in `ospf6d.h` selects `VRF_DEFAULT_NAME`.
- `ospf6d/ospf6d.c`: detailed database JSON sections are `areaScopedLinkStateDb`, `interfaceScopedLinkStateDb` and `asScopedLinkStateDb`; scope objects carry `areaId`, optional `interface`, and an `lsa` array.
- `ospf6d/ospf6_lsa.c`: detail records expose numeric `age`, `lsSequenceNumber`, `checksum`, `length`, plus string `type`, `linkStateId` and `advertisingRouter`.
- `ospf6d/ospf6_neighbor.c`: neighbor object keys are generated as `%s%%%s` (router ID and interface) and detail fields include neighbor interface index and link-local addresses.
- `ospf6d/ospf6_intra.c`, `ospf6_abr.c` and `ospf6_asbr.c`: Router-LSA descriptions expose interface/neighbor interface IDs, neighbor router IDs and metrics; Network-LSAs expose attached routers; Intra-Area-Prefix prefixes carry metrics; Link-LSA prefixes are separate link-scoped evidence; Inter/External prefixes and Inter-Area-Router destination IDs use distinct shapes.
- `isisd/isis_tlvs.c` and `isisd/isis_mt.h`: item-level `mtId` is a display token (`Extended`, `MT`, empty or `mt`); numeric topology membership must be correlated with LSP-level MT Router Info. Numeric IDs include 0 for standard/IPv4 unicast and 2 for IPv6 unicast.

## Focused verification results

| Check | Result | Evidence |
|---|---|---|
| cargo fmt --check | PASS, 5.33s, max RSS 172,148 KiB | `fmt-final.log` |
| Focused library IGP/SPF tests | PASS: 41 passed, 0 failed, 2 measurement-only ignored, 903 filtered; compile 7m29s, execution 1.01s, wall 7m30.58s, max RSS 6,144,864 KiB | `focused-lib.log` |
| Operational integration first run | FAIL: 21 passed, 1 failed in 20.68s after 9m03s compile; failure was the new synthetic IS-IS test context contradicting the area-tag instance | `focused-integration-first-failure.log` |
| Operational integration corrected rerun | PASS: 22 passed, 0 failed in 24.74s after warm 1m11s compile; wall 1m35.98s, max RSS 5,803,768 KiB | `focused-integration-pass.log` |
| Python capture/matrix tests | PASS: 7 passed in 0.34s | `python-capture-and-matrix.log` |
| Matrix tests after revision update | PASS: 3 passed in 0.11s | `matrix-after-revision.log` |
| Normalization scaling measurement | PASS: 100/1,000/10,000 records in 4/48/612ms; 6.7 MiB practical input 810ms | `normalization-measurements.log` |
| Logical topology scaling measurement | PASS: 100/1,000/10,000 records in 5/95/1290ms | `topology-measurements.log` |
| SPF representative chains | PASS inside focused library run: 100/1,000/10,000 vertices in 1/18/97ms | `focused-lib.log` |

The first integration failure was not hidden or weakened. The synthetic test harness supplied contextual OSPF-style protocol instance `0` to an IS-IS parse whose source area tag was `core`; the implementation correctly treated that contradiction as unresolved and the topology scope matched nothing. The test harness was corrected to model the actual acquisition context, in which the IS-IS area tag supplies the provisional instance identity. The corrected exact test file then passed all 22 integration tests.

## Explicit non-claims / deferred gates

- Canonical L0-L3: NOT_EXECUTED for this candidate under the review-first policy; this is REVIEW_READY, not merge readiness.
- L4/live qualification: NOT_EXECUTED.
- OSPFv3 acquisition is not wired into the operational collector; this increment is normalization plus synthetic-control validation only.
- OSPFv3 logical topology derivation and SPF are intentionally deferred until instance/interface-ID transit semantics are validated. OSPFv3 advertisements currently remain normalization evidence and make scoped topology eligibility incomplete rather than being silently interpreted.
- SPF output is logical advertised-path analysis only, not installed routing, LFIB, SR policy, forwarding or physical topology.
- SR-MPLS, SRv6, TI-LFA, Flex-Algo/CSPF, cross-area OSPF and cross-level IS-IS path computation remain follow-on work.
- No operator UI integration is included; the existing BN-030 topology-workbench dependency remains the owner.
