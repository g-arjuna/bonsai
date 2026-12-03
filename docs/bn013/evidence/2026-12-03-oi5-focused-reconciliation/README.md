# OI-5 focused temporal reconciliation evidence

Scope: BN-013/BN-026 draft PR #108 implementation continuation for temporal
topology/protocol evidence reconciliation over OI-1-OI-4. This is fixture-backed
focused development evidence only. It is not canonical L0-L3 validation, L4/live
router qualification, enterprise-scale benchmarking, independent review clearance
or merge authorization.

## Frozen identity

- Integration base / `origin/main`: `5d55b2263f10b0c9788affc1fb230cab4b641661`
- Reviewed pre-change implementation: `e20484179a4e1eaf4ddd122abb5c9627c428542d`
- Final production implementation commit: `101dc5e9f074ccbe7d8f0fa9c26541d2e867b9a7`
- Final publication head: evidence documentation is finalized in the following commit; exact pushed head is recorded in the PR handoff
- Branch/PR: `feat/bn013-temporal-topology-evidence-reconciliation`, draft PR #108
- Canonical L0-L3: NOT_EXECUTED
- L4/live lab: NOT_EXECUTED

The pre-existing OI-4 documentation commit `1b1ebd4210381bb0e95b8a139391859042cd8b46`
remains in branch history and is still not separately integrated into main. History
was not rewritten.

## Implementation summary

The implementation now uses one production-path chain:

1. OI-1/OI-2 admitted critical interface evidence is correlated by the existing
   OI-4 correlator into a deterministic operational episode.
2. OI-4 encodes the subject through `CanonicalOperationalSubject` using NUL as
   the sole separator. The contract rejects empty/control/overlong components,
   extra separators, bare IP literals, unqualified device strings and malformed
   namespace shapes. OI-5 explicitly maps that subject to the fixed retained
   inventory identity scope and exact canonical inventory device identity; equal
   strings in another scope are not ownership.
3. Successful admitted FRR IGP normalization persistence additionally retains an
   immutable temporal snapshot. Failed acquisition attempts add bounded coverage
   gap entries. Temporal retention does not rewrite or borrow latest/last-good
   current-state evidence.
4. The OI-5 worker scans bounded recent persisted OI-4 detection rows and a
   bounded durable queue of nonterminal reconciliation states. Terminal states
   are disabled from the recovery queue but remain exactly queryable. Stable
   episode/state identity makes replay idempotent; a changed episode evidence key
   produces a new analytical revision rather than silently overwriting the old
   interpretation.
5. The worker selects the newest retained capture completed before episode
   receipt and the earliest distinct retained capture started after receipt.
   Missing or evicted inputs remain missing/pending/expired/incomplete; no current
   mutable evidence is substituted.
6. `IgpTemporalPopulation::from_retained_observation` validates stored family
   metadata, capture/batch membership, raw and normalized digests, parser
   revisions, acquisition intervals, scope/coverage/accounting, provenance and
   authority. Population content is re-hashed; tampering with entries while
   retaining declared digests fails closed.
7. Dependency selection independently validates exact interface, canonical
   device/scope, namespace, instance, protocol domain, interface addresses,
   router/protocol identity kind, capture membership, lifecycle and authority.
   Duplicates collapse only when semantic state/provenance are compatible.
   Conflicting duplicates and candidate exhaustion suppress uniqueness.
8. Topology comparison uses content-stable directed edge keys (including source,
   target, relationship, direction, topology ID and interface addresses/IDs),
   preserves parallel/ambiguous groups, compares ordinary OSPFv2 edge metrics,
   prefix attributes and coverage/omission accounting, and does not fabricate
   withdrawal from incomplete input.
9. SPF reuses `calculate_logical_spf` and consumes calculation, distance,
   enumeration, ECMP, truncation and resource fields. Calculation references bind the topology evidence identity,
   endpoints, statuses, distance/enumeration/ECMP/resource outcomes and canonical paths
   rather than only status strings. Logical
   reachability/cost/path outcomes remain explicitly separate from installed
   routing, forwarding or service impact.
10. BMP control evidence is computed from the durable BMP journal using exact
    verified-exporter (`vexp:*`) trusted device identity, exact global/default
    peer key (peer type, zero distinguisher, address, AS and BGP ID), session epoch,
    interval coverage, peer-up/activity evidence, peer-down/termination and transport
    discontinuity evidence. Legacy `exp:*`/unverified attribution, RD/local/Loc-RIB
    evidence and same-address cross-VRF collisions do not establish positive default-scope control. Absence of messages is not proof of stability.
11. Completed reconciliation results persist as scoped detection rows. Pending
    and terminal state persists as schema-versioned ConfigItems. The authenticated
    query surface is `GET /api/devices/{address}/oi5-reconciliation`, using the
    existing native routing scope/ownership checks. It returns bounded completed
    results plus nonterminal pending states and never crosses exact canonical
    device ownership.

## Review-finding closure map

| Prior finding | Corrective implementation | Focused regression |
|---|---|---|
| OI-4 subject parsed with `split('|')` while production uses NUL | Shared strict `CanonicalOperationalSubject` parse/encode in `src/telemetry.rs`; OI-4 emission uses it; OI-5 rejects malformed subjects | `real_oi4_correlator_episode_identity_decodes_and_maps`, `malformed_subject_and_cross_scope_device_are_rejected_or_unobserved`, telemetry strict-subject test |
| Adjacency key/after lookup under-qualified | Structured semantic key and independent before/after qualification in `qualify_adjacency`/`select_dependency` | exact mapping, unrelated interface, cross-device, conflicting duplicate, parallel-link and candidate-exhaustion tests |
| Caller-supplied populations lacked provenance/accounting | Validated constructor from `StoredIgpObservation`; synthetic constructor isolated; digest recomputation | `tampered_population_content_is_rejected_instead_of_trusting_declared_digests` and production-path fixture |
| Temporal qualification unconditional | Capture interval/order/age/separation/authority/episode/coverage-gap/clock-alignment prerequisites in `temporal_qualification` | reversed/overlapping/stale capture, stale baseline/authority replacement and unknown-clock tests |
| Topology change not tied to dependency | Positive interface/adjacency-to-logical-edge mapping with unresolved suppression | parallel-link control and mapped-edge assertions |
| Topology identity/comparison incomplete | Narrowed ordinary OSPFv2 logical projection semantics; deterministic full semantic sort; metric/prefix attributes; total output bounds; content-stable parallel-aware edge keys | unchanged projection, metric change, partial coverage and input-permutation tests |
| SPF completeness reduced to status prefix | Consumes distance/enumeration/ECMP/truncation/resource statuses and distinguishes reachability/cost/path/partial/unknown | cost-change, reachability-loss and partial-coverage tests |
| SPF/reconciliation identities not evidence-bound | Versioned deterministic IDs bind episode revision, capture/population revisions, topology evidence, endpoints, policy, clock, gaps and resource inputs | deterministic replay/different-evidence test |
| Panics at production boundary | Serialization/hash failures return `TemporalReconciliationError`; production module has no intentional `expect` panics | compile plus negative tamper/malformed input tests |
| No temporal retention | `src/temporal_igp_retention.rs` immutable bounded snapshots, index, deterministic eviction, conflicts/replay/gaps/restart reads | before/after selection, out-of-order/count eviction, byte/age bound, conflict/replay and production-path tests |
| BMP enum asserted rather than evidenced | Durable journal scan with verified-exporter, exact global/default peer/session and transport evidence | positive stability, peer-down/unmapped, cross-VRF/session-epoch/legacy-attribution and transport-disconnect tests |
| No production vertical slice/query | Worker startup, pending persistence, detection persistence, blocking analysis isolation and authorized endpoint | fixture-backed production-path restart/query-state test and authorization unit tests |

Remaining review limitations are listed below rather than hidden.

## Fixture resource measurements

The production-path fixture printed:

```text
OI5_FIXTURE_MEASUREMENT before_snapshot_bytes=15342 after_snapshot_bytes=14029 retained_snapshot_bytes=29371 reconciliation_wall_us=29901 detection_features_bytes=8596 state_bytes=858 rss_before_kib=1421492 rss_after_kib=1864004 rss_delta_kib=442512
```

Interpretation limits:

- This is one tiny two-router fixture, not an enterprise benchmark.
- RSS is process-level and includes first-use graph/store/runtime behavior; it is
  not isolated allocator cost of reconciliation and does not prove a leak.
- Snapshot byte accounting is exact stored JSON accounting and is asserted equal
  to reserialized stored record size in the fixture.
- Default configured ceilings are 15 minutes retention age, 32 snapshots/scope,
  256 MiB global snapshot bytes, 16 MiB per snapshot and 2 concurrent analyses.
- Analysis work is coalesced by stable episode identity, a semaphore and
  `spawn_blocking`; heavyweight topology/SPF computation is not executed inline
  in the async polling loop.

## Focused verification

Exact final command:

```bash
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib temporal_ --profile ci --offline -- --nocapture
```

Final result: PASS, 27 passed / 0 failed / 0 ignored / 1173 filtered; test execution 3.24 seconds after a 6m01s ci-profile compile; measured command wall time 372 seconds; peak RSS 6,724,288 KiB.

Compilation check:

```bash
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- cargo check -p bonsai --lib --offline
```

Result: PASS (33.91 seconds compiler time in the final checked iteration;
40 seconds measured command wall including lane lock wait).

Additional full-library result after the same test binary build: PASS, 1188 passed / 0 failed / 12 ignored / 0 measured; test execution 104.56 seconds; measured command wall 113 seconds; peak RSS 6,913,100 KiB. This is broader regression evidence, not canonical L0-L3.

## Production integration honestly separated from reusable pieces

Implemented and connected:

- IGP persistence hook to temporal retention.
- Failed-acquisition hook to bounded temporal coverage gaps.
- Server startup of the OI-5 worker immediately after OI-4 startup.
- Durable pending/result persistence and restart recovery.
- Authenticated query route and restricted-scope authorization plumbing.
- BMP journal control evidence when `BONSAI_ROUTING_BMP_JOURNAL` is configured.

Reusable but not yet production-complete:

- No automatic bounded IGP acquisition scheduler was added. Existing manual/API
  acquisition feeds retention when run, but continuous production timing depends
  on a separately designed acquisition authority/schedule. The worker does not
  trigger unbounded CLI collection from telemetry events.
- No operator UI was added. The required UI contract is recorded in
  `BONSAI_BACKLOG.md` under the OI-5 implementation note for BN-030/BN-013
  contextual evidence work.
- Retention limits are structured and internally configurable but production
  runtime configuration currently uses conservative defaults rather than a new
  centralized operator settings surface.

## Remaining limitations

- Devices without stable namespaced inventory/external identity intentionally fail closed for qualified OI-4/OI-5 subject use; bare management-address fallback identity is unsupported. The OI-3 test fixture was corrected to use such a namespaced identity because the stricter shared contract now suppresses unqualified subjects.
- Protocol support is restricted to FRR OSPFv2. OSPFv3, IS-IS, BGP-LS, CSPF/SR
  comparison expansion, multi-topology and service-layer mapping are unsupported.
- Device-reported gNMI event time is never directly equated with acquisition-host
  time. Unknown clock alignment suppresses positive causal qualification.
- BMP visibility is limited by journal coverage, exact trusted device/session
  mapping and scan bounds; absence of BGP withdrawals/session-down messages is
  not stability proof and BMP state is not prefix installation, forwarding or
  service-impact evidence.
- Historical retention is deliberately small and bounded. Evicted/missing
  baselines make reconciliation incomplete rather than borrowing current state.
- The fixture matrix does not yet cover every simultaneous-failure, unrelated
  topology-change, operator-configuration, enterprise-scale or live-router case.
- Logical advertised topology/SPF is not installed routing, forwarding behavior,
  measured traffic loss or service impact.
- OI-5 is not an unrestricted root-cause engine; its strongest successful output
  remains temporally qualified protocol/topology evidence association.

## Disposition

```text
OI-4: MERGED (separate PR #107; documentation commit still only on this branch)
OI-5: FOCUSED_IMPLEMENTATION_WITH_LIMITATIONS_AWAITING_INDEPENDENT_REVIEW
PR #108: OPEN / DRAFT
Canonical L0-L3: NOT_EXECUTED
L4: NOT_EXECUTED
Merge authorization: NOT_GRANTED
```
