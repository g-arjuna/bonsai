# BN-026/BN-027 logical CSPF and SR-MPLS resolution — corrective review evidence

## Candidate position

- Branch: `feat/bn026-cspf-sr-resolution` / PR #104 (draft review candidate)
- Stacked base: PR #103 publication head `a9eb5c7a00d24f1bb5d8e00bfe3cb0f9c8e65f12`
- Corrected implementation base SHA: `11aff9842439f167092f2a5ef5d0daaed65380ff`
- Final typed-AFI corrective implementation SHA: `e359e61110ed413e88dfcac8ac645b691fb16e9f`
- Prior implementation under review: `c3313f84a2a9c3cbfebd83c0b1a41c1518af64b8`
- Status: **REVIEW_READY focused-validation candidate only**, not MERGE_READY
- Canonical L0–L3 for PR #104: **NOT_EXECUTED** pending independent reviewer clearance
- L4/live qualification: **NOT_EXECUTED**

This directory supplements, rather than rewrites, the first focused review evidence in `docs/merger/evidence/2026-11-29-bn026-cspf-sr-resolution-review/`.

## Corrective scope

The corrective implementation closes semantic, status-accounting, provenance and resource-bound defects found during independent review of the first candidate:

### Logical CSPF

- Input topology is never mutated. Edge references are copied into a deterministic sorted preprocessing order; malformed oversize input, duplicate vertex IDs and duplicate edge IDs are rejected before analysis.
- Endpoint identity is validated before unknown-evidence abstention so an invalid request cannot be hidden as missing constraint evidence.
- CSPF has distinct preprocessing population/evaluation budgets and nested SPF budgets. Preprocessing exhaustion returns explicit counters/explanations and makes no reachability or optimality claim.
- Metric selection is explicit. Missing, malformed or anomalous selected metric evidence is unknown and never becomes zero cost or IGP-metric substitution.
- Exact-priority unreserved bandwidth is consulted without summing priorities or substituting priority zero. Conflicts, duplicate typed observations, malformed/non-finite/negative values, missing exact-priority evidence and below-minimum ineligibility are distinguished.
- Base and extended affinity evidence retains RFC 7308 bit positions, including overlap of bits 0..31. Malformed, duplicate, contradictory or missing evidence is unknown rather than positive clearance; require-all, require-any and exclude-any have separate three-state outcomes.
- The delay constraint is explicitly `per_link_maximum_advertised_average_delay_microseconds`. Passing non-anomalous advertised delay above the threshold makes that link ineligible; missing/anomalous/unknown anomaly-state evidence is unknown. This is not cumulative end-to-end delay admission control.
- Unknown-evidence exclusion makes path existence/optimality provisional, while terminal unreachable, malformed-input and nested SPF resource-exhaustion statuses remain visible rather than being obscured.
- Edge explanations and evidence references are bounded with exact counters and deterministic ordering.

### Expected SR-MPLS label resolution

- Candidate counting and conflict indexing have a preprocessing bound. If the candidate lower bound exceeds that bound, no partial conflict-free resolution is claimed.
- Conflict preprocessing is deterministic and bounded, preserving unique conflicting values, advertiser vertex IDs, evidence references, observation counts and detail omissions.
- Competing malformed/legacy/ineligible SID evidence is classified as insufficient conflict evidence rather than either positive value conflict or noise-free consistency.
- Resolution records preserve typed prefix scope (`address_family`, `topology_id`), advertiser identity, conflict provenance and evidence-reference completeness. Duplicate references already retained within a bound are deduplicated rather than counted as omitted; upstream vertex omissions are not represented as exact unique totals when omitted identities are unavailable.
- Explicit MPLS-label representations remain advertisement representations. Explicit labels outside the MPLS label space and inconsistent representation/flags fail closed.
- Algorithm 0 is defaulted only when no positive SR-Algorithm population is composed. A positive population omitting algorithm 0 does not satisfy algorithm 0; nonzero algorithms require positive evidence.
- SRGB address-family applicability is explicit. Checked arithmetic rejects overflow and results outside the MPLS label space; additional unrendered SRGB ranges make out-of-retained-range results unresolved rather than definitive global out-of-range proof.
- Expected labels are advertiser-local expectations derived from advertised evidence only, not upstream imposed labels, configured/accepted label state, LFIB state or forwarding proof.

### HTTP/API admission

- Typed selector validation remains fail-closed, including rejection of the ambiguous legacy `cspf_maximum_average_delay_microseconds` selector in favor of the explicit per-link name.
- Requests that opt into logical CSPF and/or SR-label resolution are bounded by a process-local admission semaphore with at most two in-flight blocking analyses. Requests beyond capacity are rejected immediately with typed `igp_analysis_capacity_exhausted` 503 rather than queued without bound; permits remain owned by the blocking task because blocking work is not cancellable when a client disconnects.

## Focused verification

| Check | Result | Evidence |
|---|---:|---|
| trusted-lane final corrected implementation unit regression filter `regression_` | PASS: 19 passed / 0 failed / 990 filtered; wall 5:34.66; peak RSS 6,382,656 KiB | `focused-regression-final.log` |
| direct final corrected implementation unit binary filter `measurement_ --ignored --test-threads=1` | PASS: 2 passed / 0 failed; wall 0.63s; peak RSS 191,700 KiB | `scaling-measurements.log` |
| `.venv/bin/python -m pytest tests/test_bn026_igp_protocol_coverage.py -q` | PASS: 3 passed in 0.03s | `coverage-matrix-pytest.log` |
| first full `bn027_igp_operational` integration attempt for `11aff98` | FAIL: 27 passed / 1 failed; wall 7:22.52; peak RSS 6,241,716 KiB; failure signature below | `bn027-operational-first-attempt.log` |
| final full `bn027_igp_operational` integration binary on `e359e61` | PASS: 28 passed / 0 failed; compile 6m21s; execution 31.67s; wall 7:00.80; peak RSS 6,332,596 KiB | `bn027-operational-final.log` |
| `cargo fmt --check` | PASS | working-tree check recorded in final report |
| `git diff --check` | PASS | working-tree check recorded in final report |

A direct system-`python3 -m pytest` invocation was also attempted and failed before test collection because that interpreter has no pytest installation (`No module named pytest`); it is an environment invocation error, not a product test failure. The authoritative coverage-matrix result above uses the repository virtualenv interpreter consistently with prior BN-026 validation rows.

Interim focused-verification artifacts are retained for audit rather than treated as final authority: `focused-regression-initial-17-test-pass.log` records an earlier incomplete corrective implementation pass, `focused-regression-and-measurements-redundant-compile-stopped.log` records the stopped redundant second compile, and `scaling-measurements-before-typed-afi.log` records the pre-typed-AFI measurement pass. The authoritative final focused artifacts are the explicitly named final logs in the table above.

The first candidate's operational integration failure remains part of the prior evidence: 27 passed / 1 failed because a new test incorrectly demanded distinct evidence references when the prefix and node evidence correctly shared one IS-IS LSP reference. That assertion was corrected before the prior final 28/28 pass. In this corrective round an intermediate ad hoc Python source-structure assertion also failed while the SR preprocessing/conflict implementation was incomplete; the inline invocation text was not preserved in the summarized transcript, so it is not treated as authoritative test evidence. The corrective action was to complete the implementation and use the authoritative compiled Rust regressions above.

### Failed corrective verification attempt (must not be represented as final)

After implementation commit `11aff9842439f167092f2a5ef5d0daaed65380ff`, the first full trusted-lane `bn027_igp_operational` run compiled in 6m40s, executed for 34.65s, and finished RC 101: 27 passed / 1 failed. The only failure was `authorized_query_exposes_typed_isis_te_and_sr_evidence_in_entries_and_topology` at `tests/bn027_igp_operational.rs:1699`, where `resolution["expected_index_labels_resolved"]` was `Number(0)` instead of `1`. CSPF positive-path and fail-closed validation tests passed in the same run.

Root cause: the new explicit SRGB address-family applicability logic recognized shorthand test strings (`ipv4`, `ipv6`) but not the production topology model's typed AFI/SAFI strings (`ipv4-unicast`, `ipv6-unicast`). The resolver therefore fail-closed as `srgb_address_family_capability_unknown` on a valid IPv4-unicast fixture. This was an implementation defect in the corrective gate, not missing fixture evidence and not a reason to weaken the integration assertion. The minimal correction canonicalizes equivalent shorthand/unicast spellings for applicability and conflict-key identity while preserving genuinely different non-unicast family identity. The corrective source adds regressions for both positive typed-unicast resolution and shorthand/canonical conflict detection; their final compiled execution passed on implementation `e359e61110ed413e88dfcac8ac645b691fb16e9f` as recorded in the focused-verification table. The failed log is retained as `bn027-operational-first-attempt.log` and the timing row is marked `fail` in `docs/build-times/runs.csv`; only a later passing 28/28 run on the final corrected SHA may supersede it.

## Scaling/resource measurements

From `scaling-measurements.log` on the final-content unit binary:

| Case | Result |
|---|---:|
| CSPF dense 100 edges / 11 vertices | 0 ms, 100 evaluated, 20 nested relaxations |
| CSPF dense 1,000 edges / 33 vertices | 4 ms, 1,000 evaluated, 64 nested relaxations |
| CSPF dense 10,000 edges / 101 vertices | 52 ms, 10,000 evaluated, 200 nested relaxations |
| CSPF dense 50,000 edges / 225 vertices | 283 ms, 50,000 evaluated, 448 nested relaxations |
| CSPF 10,000-edge input with evaluation limit 1,000 | 7 ms, explicit preprocessing resource exhaustion, 1,000 evaluated / 9,000 not evaluated |
| SR normal 100 candidates | 0 ms, 100 resolved/evaluated |
| SR normal 1,000 candidates | 2 ms, 1,000 resolved/evaluated |
| SR normal 10,000 candidates | 27 ms, 10,000 resolved/evaluated; response status partial solely because the 4,096-result response bound omits 5,904 result objects while counters remain exact |
| SR adversarial same-key conflict 1,000 candidates | 2 ms, 1,000 conflict resolutions, no result omissions |
| SR adversarial same-key conflict 10,000 candidates | 35 ms, 10,000 conflict resolutions, 4,096 returned / 5,904 omitted by response bound |

These are synthetic-control scaling measurements, not live-network performance qualification.

## Evidence boundary

CSPF and SR-resolution outputs are logical control-plane derivations over retained advertised evidence. They are not installed routing, LFIB programming, configured/accepted label state, bandwidth reservation state, physical topology, measured utilization or forwarding proof. Browser/operator topology presentation remains deferred to BN-030-26; this increment is not operator-ready UI.

## Scratch evidence consolidation

Authoritative corrective evidence is consolidated in this directory. The temporary top-level `evidence/bn026-cspf-sr-corrections/` scratch directory is intentionally not committed as a duplicate; `evidence-consolidation-map.md` maps each scratch artifact to its exact duplicate, preserved renamed artifact or superseding final artifact. The scratch directory itself is left untouched locally rather than deleted without explicit owner approval.

## Branch hygiene evidence

Remote branch count was reduced from 13 to 3 after exact-tip, ancestry and zero-unique-commit checks; remaining remote branches are `main`, `feat/bn026-igp-modern-extensions` and `feat/bn026-cspf-sr-resolution`. Clean local worktrees/branches that were conclusively integrated were removed. Dirty evidence-bearing worktrees, the active stacked branches and uncertain or evidence-bearing local worktrees are retained. The closed native-route-query branch/worktree was later removed only after exact ancestry showed zero unique commits relative to `origin/main` and a clean on-disk worktree; it is not evidence of an unmerged functional branch. See `branch-deletion-precheck.txt`, `remote-branch-deletion.log`, `branch-inventory-after-remote-cleanup.txt`, `local-clean-worktree-cleanup.log` and `local-worktree-retention-inventory.csv`.

## Final integration result

Final trusted-lane operational integration against implementation `e359e61110ed413e88dfcac8ac645b691fb16e9f` passed: 28 passed / 0 failed / 0 ignored. Compilation took 6m21s, test execution 31.67s, total wall 7:00.80, peak RSS 6,332,596 KiB, RC 0. The previously failing positive authorized SR-resolution test passed with the production typed `ipv4-unicast` scope and expected label 16002. This supersedes, but does not erase, the explicitly retained 27/1 failed first corrective attempt documented above. Canonical L0–L3/L4 remain NOT_EXECUTED; this is focused validation only.
