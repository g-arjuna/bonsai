# Canonical L2 failure classification — BN-005 MCP policy matrix

Canonical gate source snapshot: `e37d4e5f58af558fefe04477a9f8ee20b09a7939`.
Validated implementation before this correction: `b288c1b04d248ef0b5cf51f3ae9c4ac23204a2c5`.
Gate result: L0 PASS, L1 PASS, L2 FAIL, L3 NOT_EXECUTED, exit 1 after 1985 s.

## Actual failure

`tests/bn005_closeout.rs::advertised_tools_have_an_explicit_role_and_scope_support_matrix`
failed with:

```text
new tool needs a policy classification: query_failure_investigations
test result: FAILED. 10 passed; 1 failed
```

The failure was reproduced without recompilation using the exact canonical test
binary. Raw output: `bn005-policy-reproduction.log` (exit 101). The canonical
raw output is `canonical-gate-l0-l3.raw.txt` (exit 1).

## Classification

This is a validation-policy classification omission introduced with the new
OI-6 MCP query tool, not a flaky test and not evidence of an unsafe production
authorization path.

The production MCP implementation already treats `query_failure_investigations`
as a device-bound read-only tool:

- advertised as read-only in `src/mcp_server.rs` tool schema;
- included in the device-bound ownership class in
  `authorize_and_scope_tool_with_mode` (`src/mcp_server.rs` around lines 1755
  and 1946);
- tenant/VRF-scoped restricted keys fail closed for device-bound records in
  strict ownership mode;
- speaker-scoped keys receive speaker tagging rather than arbitrary broadening;
- role resolution uses the read-only default `ApiReadonly` rather than Operator
  (`src/mcp_server.rs` around lines 1864-1866).

The independent BN-005 security regression intentionally requires every
advertised MCP tool to have an explicit classification in its role/scope matrix.
Adding the tool to the schema without adding that classification made the
fail-closed audit incomplete. The smallest correct correction is therefore a
test-only policy-matrix classification: classify `query_failure_investigations`
with the other device-bound tools. This strengthens explicit audit coverage; it
does not weaken any assertion, change production behavior, excuse a failure, or
expand OI-6 scope.

## Required regression

Run the corrected BN-005 matrix test, then the complete BN-005 closeout binary
because it contains related process-wide security/resource interactions. The
corrected candidate must then be frozen and canonical L0-L3 restarted from L0;
the failed canonical output is preserved and is not represented as a pass.

## Focused-build note

An initial single-target host compile was interrupted before any test executed
because its feature resolution differed from the canonical all-L2-target cargo
invocation and was unnecessarily rebuilding the dependency graph. Its partial
compiler output is preserved as
`bn005-policy-correction-focused.single-target-interrupted.log`; it is not test
evidence. The focused regression was then invoked with the exact full L2 target
set so the existing canonical dependency artifacts determine feature
unification and only the changed BN-005 target needs recompilation.

## Correction result and frozen candidate

The smallest correction was committed as implementation candidate
`41da155c7534e8f4f673856e32a2095de349f8c2`: one test-only line adding
`query_failure_investigations` to the existing device-bound policy class in
`tests/bn005_closeout.rs`. No production, fixture or runtime configuration
content changed in that commit.

Risk-linked regressions against the corrected candidate:

- exact policy-matrix test with canonical L2 feature/target unification:
  PASS, 1 passed / 0 failed / 10 filtered, exit 0; raw evidence
  `bn005-policy-correction-focused.log` and `.exitcode` (total wall 794.13 s
  because the canonical-shape all-target lane was warmed; peak wrapper RSS
  2,668,956 KiB);
- complete BN-005 closeout binary without recompilation:
  PASS, 11 passed / 0 failed in 5.32 s, wall 5.43 s, peak RSS 1,454,204 KiB,
  exit 0; raw evidence `bn005-policy-correction-full.log` and `.exitcode`;
- formatting: PASS, exit 0, `cargo-fmt-check.log` and `.exitcode`.

The previously passing OI-6, native-route, temporal, analytical-containment
and OI-5 authorization suites were not repeated solely for this commit. Their
production code and owning test files are bit-for-bit unchanged; the only new
change is the independent BN-005 policy-matrix test classification. This is the
documented impact assessment for evidence reuse, not an assumed pass on changed
risk-linked content.

Canonical L0-L3 was restarted from L0 against frozen implementation/source
snapshot `41da155c7534e8f4f673856e32a2095de349f8c2`. The first failed canonical
attempt is preserved as `canonical-gate-l0-l3.attempt1-failed.raw.txt` and is
not represented as a pass.
