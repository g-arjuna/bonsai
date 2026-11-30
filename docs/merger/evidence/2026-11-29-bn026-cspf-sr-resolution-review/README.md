# BN-026 logical CSPF and SR-MPLS expected-label resolution — focused review evidence

## Candidate and integration position

- Implementation SHA: `c3313f84a2a9c3cbfebd83c0b1a41c1518af64b8`
- Branch: `feat/bn026-cspf-sr-resolution`
- Direct parent/publication base in this branch: `a9eb5c7a00d24f1bb5d8e00bfe3cb0f9c8e65f12` (PR #103 evidence-publication head)
- PR #103 validated implementation SHA remains `8729a03d9d89ca7740d59fde70147c6efd012250`; do not confuse that implementation SHA with its later evidence-publication head.
- Status: **REVIEW_READY focused-validation candidate only**. This is not MERGE_READY. Canonical L0–L3 are **NOT_EXECUTED** for this candidate and L4/live qualification is **NOT_EXECUTED**.

## Implemented boundary

This increment adds bounded logical analysis over retained advertised IGP evidence:

1. Constraint-aware logical CSPF using explicitly selected IGP metric, TE metric or non-anomalous advertised average-delay metric evidence.
2. Exact-priority unreserved-bandwidth constraints without priority summation.
3. RFC 7308 semantic affinity-bit constraints over indexed base/extended administrative-group evidence, including overlap of bits 0..31 and explicit conflict/missing states.
4. Explicit unknown-evidence policy selection: edge exclusion with provisional result status, or computation abstention.
5. Bounded edge explanations and reuse of the existing bounded logical SPF implementation/resource ceilings.
6. Expected SR-MPLS label resolution solely from advertised Prefix-SID index plus consistent advertiser SRGB evidence, with explicit labels reported separately and conflicting/missing/non-eligible evidence left unresolved.
7. Opt-in typed query selectors on the existing authorized `GET /api/devices/{address}/igp-evidence/frr` endpoint:
   - `include_sr_label_resolution=true`
   - `cspf_source_vertex_id` and `cspf_destination_vertex_id`
   - `cspf_metric_selection=igp_metric|te_metric|average_delay_microseconds`
   - `cspf_unknown_evidence_policy=exclude_edge|abstain_computation`
   - optional exact-priority bandwidth, per-edge average-delay and affinity-bit constraint selectors.

`logical_cspf` and `sr_label_resolution` remain JSON null unless explicitly requested. CSPF and SR label resolution require `include_topology=true`; malformed or partial selectors fail closed with typed 422 reason codes before derivation.

## Evidence boundary and operator exposure

These results are logical analysis over advertised control-plane evidence only. They are **not** installed routing, LFIB programming, configured/accepted label state, bandwidth reservation state, physical topology, measured utilization or forwarding proof.

The typed authorized API slice is present. A browser/operator topology surface is deliberately deferred to BN-030-26 because the contract for primary/contextual presentation, safe next action, empty/partial/stale/unsupported states and browser acceptance is not yet implemented. This increment must therefore not be promoted as operator-ready UI. API consumers should use the scoped topology response to select vertex IDs, inspect `calculation_status`, `constraint_evidence_completeness`, warnings, reason codes and evidence references, and narrow scope/time selectors when coverage is partial or stale.

## Focused verification executed

| Check | Result | Evidence |
|---|---:|---|
| `scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --lib --offline --profile ci igp_cspf` | PASS: 12 passed, 0 failed, 976 filtered; compile 5m25s; total wall 333.39s; peak RSS 6,343,528 KiB | `cspf-focused-pass.txt` |
| direct already-built unit binary filter `igp_sr_resolution --test-threads=1` | PASS: 7 passed, 0 failed, 981 filtered; execution reused the same final CSPF/SR module content before HTTP wiring | `sr-resolution-focused-pass.txt` |
| first full `bn027_igp_operational` run | FAIL then corrected: 27 passed, 1 failed; failure was the new integration test expecting two evidence references when prefix and node evidence correctly shared one IS-IS LSP evidence reference | `bn027-first-run-test-expectation-failure.txt` |
| final `scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 cargo test -p bonsai --test bn027_igp_operational --offline --profile ci` | PASS: 28 passed, 0 failed; compile 8.47s warm incremental test-crate rebuild, execution 30.45s, wall 46.22s, peak RSS 7,169,112 KiB | `bn027-final-pass.txt` |
| `cargo fmt --check` | PASS | working-tree check |
| `git diff --check` | PASS | working-tree check |

The unit-test binary was compiled before the HTTP-only wiring patch, but no CSPF or SR-resolution module content changed afterward. The final integration binary compiled the complete final production library and executed the API-positive and fail-closed validation paths against that final implementation content.

Positive integration coverage proves that the authorized query exposes typed IS-IS TE/SR evidence, derives the scoped logical topology, calculates the one-hop IGP-metric logical CSPF path at cost 10 without installed-state language, resolves Prefix-SID index 2 as advertiser-SRGB base 16000 + 2 = expected label 16002, and preserves supporting advertisement evidence references. Validation integration coverage proves incomplete CSPF endpoint selection, bandwidth-without-priority, invalid/out-of-range affinity input and SR resolution without topology are rejected with exact typed reason codes.

## Explicit non-goals and deferred validation

- Canonical L0–L3 for this candidate: **NOT_EXECUTED** (review-first policy; run only after independent semantic review clears the frozen SHA).
- L4/live lab acceptance: **NOT_EXECUTED**.
- Browser UI/operator workflow acceptance: **NOT_EXECUTED / DEFERRED to BN-030-26**.
- Flex-Algo, TI-LFA, SRv6, LFIB correlation, configured/accepted label state and forwarding verification: not implemented and not claimed.
- End-to-end cumulative path-delay budgeting is not claimed; the current delay constraint is a conservative per-edge advertised average-delay constraint, while selecting `average_delay_microseconds` as the minimization metric still minimizes accumulated logical path delay among evidence-eligible paths.
