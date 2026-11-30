# BN-026 CSPF/SR final corrective closure evidence

## Candidate identity and execution circumstances

The focused executions in this directory were run from an **uncommitted-at-test-time working tree** whose direct parent publication head was `78f355bfd0338b99a45ee25021e7b826dc4f4816`. They were not executed against an already frozen commit SHA. The tested working-tree changes were subsequently consolidated with evidence/status updates in commit `ba7c45324dc7624945da8cb533157ebfa4c2d741` (commit/author time 2026-11-29 21:58:55 +0530).

Source-equivalence evidence is limited but positive: the final library log contains the exact new regression names introduced by the `e359e61..ba7c453` corrective diff and reports the same 114-pass/4-ignore population later present in that commit; the operational log contains the typed-AFI resolution regression path. No independent pre-commit whole-tree hash or binary identity was recorded, so whole-tree equivalence cannot be cryptographically proven from the original artifacts. These logs therefore remain honest supporting evidence only. They do not replace canonical validation of a later frozen committed candidate.

## Results

- Initial IGP-filtered library attempt: 111 passed, **2 failed**, 4 ignored, RC 101 (`igp-lib.log`). The failures were the pre-correction MPLS range diagnostic expectation and algorithm-population classification; this failed run is preserved and is not final evidence of correctness.
- Corrected complete IGP-filtered library population: 114 passed, 0 failed, 4 ignored, 903 filtered out; wall 340 s (`igp-lib-final.log`, RC 0).
- BN-027 operational integration: 28 passed, 0 failed (`bn027-operational.log`, RC 0).
- Python coverage/capture parser checks: 7 passed (`python-coverage-parser.log`, RC 0).
- Scaling/control measurements: 2 passed (`scaling-measurements.log`, RC 0). Results remain synthetic controls, not production scalability. Conservative SR semantics mean normal index candidates are conditional rather than positive when pinned retained-SRGB ordering is unproven.
- Canonical L0-L3 at the time of these focused runs: NOT_EXECUTED. L4: NOT_EXECUTED.

The `.log` files are intentionally force-added despite the repository-wide `*.log` ignore rule because they are the specifically referenced validation evidence; no broad generated-artifact inclusion is implied.
