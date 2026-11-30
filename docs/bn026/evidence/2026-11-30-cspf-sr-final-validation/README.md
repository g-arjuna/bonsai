# BN-026 CSPF/SR final validation evidence (parser revision v7 closure)

This directory is the final focused-validation location for the bounded parser-revision and SR coverage-semantics closure. It links to, rather than replaces, the earlier superseded evidence in `../2026-11-29-cspf-sr-final-closure/`.

## Candidate identity and execution circumstances

The focused executions in this directory were run against an **uncommitted-at-test-time working tree** based on publication head `ba7c45324dc7624945da8cb533157ebfa4c2d741` after PR #103 had been merged into `main` at merge commit `f9008dd2f5d2801d6803b2befd7829ad396b1801` and PR #104 had been retargeted to `main`.

`focused-source-manifest.txt` records SHA-256 hashes of the production source, fixture manifest, capability matrix and operational integration test file after the focused library/Python runs and before commit. No production source, fixture or integration-test content was changed after that capture; subsequent local edits were evidence and build-time metadata only. Post-commit object equivalence and the exact frozen implementation SHA are recorded separately in the final canonical evidence directory because the commit object identity cannot be known before the commit exists.

This evidence does not retrospectively claim execution against a committed SHA. It is focused pre-freeze evidence; canonical L0-L3 validation of the frozen commit remains the authoritative merge gate.

## Closure corrections under validation

1. Parser revision provenance: current normalized evidence now uses `2026-11-30.operational-ospfv3-te-sr-v7`; v6 remains explicitly compatible as historical readable evidence, not current semantic authority.
2. SR coverage-state consistency: algorithm/SRGB/SRLB coverage strings are interpreted through typed exact-state helpers. Unknown, missing, malformed and unrecognized legacy states have no positive authority; contradictory population/coverage combinations are rejected at the persistence boundary; positive first-range ordering is not treated as complete range-population proof.
3. Historical compatibility: structurally consistent v6 evidence remains readable within legacy qualification. Current v7 evidence rejects reserved MPLS allocation bases; reserved-base v6 evidence is historical-only and cannot acquire current positive coverage or resolution authority.
4. Evidence publication: the earlier `.log` files omitted by the repository-wide `*.log` ignore rule are staged explicitly with force-add, together with the final validation logs in this directory. No broad generated-artifact inclusion is implied.

## Focused execution results

| Check | Result | Evidence |
|---|---|---|
| Initial corrected IGP-filtered library attempt | **FAILED**, 118 passed / 1 failed / 4 ignored / 903 filtered, RC 101. The single failure was an intentionally contradictory test fixture in `algorithm_and_range_are_enforced_conservatively`; the fixture was corrected to test the intended empty-population/unknown-authority path rather than weakening assertions. | `igp-lib-focused.log`, `igp-lib-focused.rc`, `igp-lib-focused.time` |
| Final IGP-filtered library population | PASS, 119 passed / 0 failed / 4 ignored / 903 filtered; execution 0.90s; wrapper wall 332.42s; peak RSS 6,483,612 KiB | `igp-lib-final.log`, `igp-lib-final.rc`, `igp-lib-final.wall_seconds` |
| BN-027 operational integration | PASS, 29 passed / 0 failed / 0 ignored; execution 28.48s; wrapper wall 422s; peak RSS 7,067,116 KiB | `bn027-operational.log`, `bn027-operational.rc`, `bn027-operational.wall_seconds` |
| Python coverage/capture focused checks | PASS, 7 passed in 0.17s | `python-coverage-capture.log`, `python-coverage-capture.rc`, `python-coverage-capture.wall_seconds` |
| Formatting / whitespace | PASS after correcting CRLF trailing whitespace in two newly appended `runs.csv` rows; initial failing output is preserved | `fmt-whitespace.log`, `fmt-whitespace-initial.log`, `fmt-whitespace.rc`, `fmt-whitespace.wall_seconds` |
| Scaling/control measurements | PASS, 2 passed in prior corrected evidence; not rerun because this closure changes validation/semantics and conservative wording, not analytical scaling work or memory behavior | `../2026-11-29-cspf-sr-final-closure/scaling-measurements.log` |

## Regression coverage highlights

The final passing populations include regressions demonstrating that:

- newly normalized evidence carries parser revision v7;
- historical v6 evidence remains readable only under legacy qualification;
- same-position cross-revision or same-envelope materially different normalization is a conflict rather than overwrite or false replay;
- reserved-base historical v6 SR blocks remain historical-readable while current v7 reserved-base evidence is rejected;
- contradictory positive absence plus populated algorithms is invalid;
- unknown/legacy range coverage does not support definitive out-of-range conclusions;
- positive first-range ordering does not prove complete range population;
- valid current pinned-FRR resolution remains conservative/conditional unless positive ordering authority independently exists;
- legacy coverage metadata is not promoted into current topology-composition semantics.

Exact test names are present in `igp-lib-final.log` and `bn027-operational.log`.

## Prior evidence lineage

The earlier directory `../2026-11-29-cspf-sr-final-closure/` remains useful supporting evidence for the pre-v7 publication head and documents why its uncommitted-at-test-time runs cannot replace canonical validation. Its missing logs were recovered locally and are explicitly force-added in the implementation-freeze commit. Failed and superseded attempts are preserved.

## Gate status at this focused-validation point

- Canonical L0-L3 for the final v7 implementation: NOT_EXECUTED at the time these focused tests ran.
- L4/live qualification: NOT_EXECUTED.
- This directory is not merge-readiness evidence by itself.
