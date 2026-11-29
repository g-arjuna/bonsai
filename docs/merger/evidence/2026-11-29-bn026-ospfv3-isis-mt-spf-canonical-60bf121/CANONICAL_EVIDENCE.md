# BN-026 PR #102 OSPFv3 / IS-IS IPv6 multi-topology / bounded SPF canonical validation evidence

Validated implementation SHA: `60bf121e03ea43a87f5dd2e2dea6a8e25e362d7c`.
Exact integration base at validation: `origin/main` / `5b8c981a12c6b1b3d534d1e74bcee9388c33705a` (the PR #101 merge commit). The implementation branch is a direct descendant of that base.

## Canonical disposition

Canonical result: PASS — all requested L0-L3 gates passed against the exact frozen implementation SHA above. The lane printed `ALL REQUESTED GATES PASSED` and exited 0.

| Gate | Result | Evidence |
|---|---|---|
| L0 | PASS | `canonical-gates-l0l3.log` |
| L1 | PASS | `canonical-gates-l0l3.log` |
| L2 | PASS | `canonical-gates-l0l3.log` |
| L3 | PASS | `canonical-gates-l0l3.log` |
| L4 | NOT_EXECUTED | live/lab qualification remains outside this offline/synthetic-control acceptance |

Canonical execution measurements: wall time 2,057.93s (34m17.93s); peak process-tree RSS 6,830,460 KiB. Cargo compilation phases inside the single canonical lane invocation were 1m44s (L1 workspace `--check --all-targets`), 5m46s plus 0.50s warm reuse (L2 bonsai library invocations), 1m01s (rbmp crates), 10m41s (L2 integration-test binaries) and 1m25s (L3 integration-test binaries); the UI production build completed in 8.89s. L2 executed 1,685 Rust tests with 0 failures and 15 explicit ignores across 49 test binaries, including the 38 required integration targets. L3 executed 82 Rust-hosted integration/browser tests with 0 failures and 1 explicit live-only ignore across 14 targets, followed by Python suites totaling 408 passed, 1 skipped and 1 deselected. No native Ladybug rebuild ran; the verified prebuilt bundle `2b38794b29bd` was reused.

Canonical command:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Preflight: PASS with zero failures (`preflight.txt`, `preflight-script.sh`). It verified the exact frozen SHA, pushed branch SHA, exact base and merge-base, clean tracked implementation tree, trusted lane wrapper, verified prebuilt Ladybug bundle `2b38794b29bd`, sccache, mold, single lane ownership, Python/pytest/SDK, Node, Playwright driver and Chromium executable, memory headroom and disk headroom.

## Focused verification on the final implementation content

| Check | Result | Evidence |
|---|---|---|
| Formatting | PASS in 4.36s; max RSS 172,976 KiB | `fmt-final.log` |
| Relaxation-bound SPF regression | PASS: 1 passed, 0 failed; compile 5m42s; max RSS 6,237,140 KiB | `spf-relaxation-bound-focused.log` |
| Focused library IGP/SPF/topology regressions | PASS: 53 passed, 0 failed, 2 measurement-only ignored; warm compile 0.48s, execution 0.80s, wall 9.44s, max RSS 120,824 KiB | `focused-lib-final.log` |
| Operational integration regressions | PASS: 24 passed, 0 failed in 26.19s after 6m47s compile; wall 441.87s, max RSS 5,547,128 KiB | `focused-integration-final.log` |
| Python capture and capability-matrix focused checks | PASS: 7 passed in 0.31s | `python-capture-and-matrix.log` |
| Normalization scaling | PASS: 100/1,000/10,000 records in 3/41/457ms; 6.7 MiB practical input in 666ms | `scaling-and-dense-measurements.log` |
| Logical topology scaling | PASS: 100/1,000/10,000 records in 6/90/824ms | `scaling-and-dense-measurements.log` |
| Dense unsuccessful-branch SPF enumeration | PASS in less than 1ms test execution after warm compile; explicit global enumeration work bound held | `scaling-and-dense-measurements.log` |
| SPF representative chains | PASS inside focused library run: 100/1,000/10,000 vertices in 0/8/59ms | `focused-lib-final.log` |

## Correctness closure demonstrated by the focused regressions

- Equal-cost enumeration is iterative and bounded by predecessor, returned-path, path-length, evidence-reference and global enumeration-work ceilings; caller-selected ceilings are clamped.
- Dense predecessor populations, zero-cost cycles, unsuccessful branches, maximum path length, exact return limits, over-limit populations and repeated evidence references are explicit regressions.
- Relaxation exhaustion now makes both distance and ECMP completeness provisional; a discovered distance is not misrepresented as a complete equal-cost population.
- Distance establishment and path-enumeration completeness are independent machine-readable fields.
- Malformed duplicate vertex/edge identities, missing endpoints, unresolved endpoints, missing metrics, overflowing accumulated cost and computation-ineligible relationships are rejected or excluded with explicit counts.
- OSPFv3 empty neighbor output does not establish positive-empty active protocol coverage.
- Interface-scoped OSPFv3 Link-LSA identity includes local interface identity; identical identifiers on different interfaces remain distinct.
- OSPFv3 neighbor interface indexes, link-local addresses, zone/interface contradictions, malformed addresses, non-link-local addresses and overlapping identities are preserved or rejected explicitly.
- IS-IS topology-name mappings distinguish unique, ambiguous and unresolved mappings; contradictory names are not overwritten and numeric IDs are bounded to 0..=4095.
- IS-IS prefix validation enforces the declared IPv4/IPv6 address family and canonical form.
- Unknown or conflicting IS-IS topology membership restricts analytical completeness; implicit IS-IS scope selection uses positively established numeric base topology `0` without reclassifying unknown membership.
- OSPF area scope and IS-IS level/topology scope cannot be mixed; OSPF `topology_id=0` is rejected as an invalid protocol/scope combination.
- OSPF MaxAge and IS-IS purged/expired lifecycle states exclude advertisements from current topology while remaining explicit evidence.
- Topology/SPF analysis uses the selected retained LSDB family's capture identity, original acquisition timing, source qualification, coverage and parser revision rather than a newer outer acquisition attempt.
- Current operational analysis uses trusted current time; arbitrary caller-supplied historical or future time cannot establish current eligibility. Historical retained analysis preserves the requested historical time.
- Topology and SPF construction execute in bounded blocking workers and the complete serialized adjacency/LSDB/topology/SPF response is rejected above the 12 MiB response boundary.

## Invalidated attempts not used for merge readiness

- `06e6dc1cb8e5b232eded6eb5d0f4207f6f6150a1` was superseded by post-freeze corrections before a valid canonical cycle completed.
- `0f97c28f4e7366259f7ebff3f869d8fd1ff38793` was superseded before canonical completion when final self-review found that relaxation-budget exhaustion was not propagated conservatively into ECMP completeness. That gap is corrected in the validated SHA above.

Neither invalidated attempt is cited as evidence of merge readiness.

## Restricted acceptance boundary

This validation covers offline/synthetic-control normalization, persistence lifecycle, authorized query, logical topology and bounded logical SPF behavior. It does not claim live device qualification, production topology authority, forwarding correctness, installed routing/LFIB state, complete extension/TLV semantics, operational OSPFv3 acquisition, SR-MPLS/SRv6/TI-LFA/Flex-Algo intelligence or operator UI readiness. L4 remains NOT_EXECUTED.
