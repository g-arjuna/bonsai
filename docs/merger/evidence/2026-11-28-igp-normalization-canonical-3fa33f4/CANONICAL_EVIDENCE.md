# BN-026 PR #100 canonical validation evidence

Validated implementation SHA: `3fa33f471db05a58727fbd1bed38fa50c915e0c7` (`3fa33f4`).
Intended base at validation: `origin/main` / `2df4482ed47d369b322f8749836b4c098274708a`.

## Final disposition

| Gate | Result | Evidence |
|---|---|---|
| L0 | PASS | `canonical-gates-l0l3-3fa33f4-lane-rerun.log` |
| L1 | PASS | `canonical-gates-l0l3-3fa33f4-lane-rerun.log` |
| L2 | PASS | `canonical-gates-l0l3-3fa33f4-lane-rerun.log` |
| L3 | PASS | `canonical-gate-l3-3fa33f4-after-playwright-provision.log`, exit status `0` |
| L4 | NOT_EXECUTED | live/lab qualification not part of this offline normalization acceptance |

The trusted-lane L0-L2 execution completed in 27m20.72s with peak RSS 7,204,440 KiB. It then reached L3 and failed before tests because the Playwright Chromium runtime was absent. That was an environment provisioning failure, not a code/test failure. The documented corrective action `(cd tests/ui_driver && npx playwright install chromium)` was executed once. The same frozen implementation SHA then completed the L3 gate in 4m05.03s with peak RSS 4,234,616 KiB and exit status 0. No implementation file changed after validation.

## Prior failed run and redirect-test investigation

The first non-lane canonical log (`canonical-gates-l0l3-3fa33f4.log`) had L0/L1 PASS, L2 FAIL and L3 NOT_EXECUTED. The only failure was `credential_bearing_routing_clients_never_follow_redirects` at the first 301 `mcp_prefix_journey` iteration: the recording redirector saw no `/internal/routing/v1/prefix-journey` request. The same frozen test passed in the trusted-lane canonical execution (`13 passed`, 76.49s for that test binary). A focused rerun had also passed.

Source inspection shows the MCP path first resolves whether an in-process routing service or explicit remote routing-service configuration applies. A pre-network resolution error or use of the in-process path produces the safe error outcome without any HTTP request; the test then interprets the missing endpoint hit as a consumer failure. Thus the observed failure is order/timing/environment sensitive test evidence about execution proof, not evidence that the credential-bearing client followed a redirect or leaked a credential. The redirect destination remained empty in both outcomes, and all routing clients use the shared reqwest `Policy::none()` construction. This test should be hardened separately so pre-network resolution outcomes are distinguished from an executed remote request; that hardening is outside the frozen PR #100 implementation.

## Ladybug rebuild cause

The prolonged first run was caused by incorrect invocation outside the trusted build lane. Its log contains no `build-lane:` lines and shows `Compiling lbug v0.15.3`, including approximately 59 minutes of L1 native compilation plus a 16m31s L2 relink. The correct invocation used:

```text
scripts/ci/build-lane.sh --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 GATE_BASE=origin/main scripts/ci/gates.sh l0 l1 l2 l3
```

The trusted lane used the verified prebuilt Ladybug bundle `2b38794b29bd...`, avoiding the native rebuild. No general compilation-infrastructure project is indicated.

## Python capture regression count

`tests/test_frr_igp_capture.py` contains four tests in both the PR #100 implementation and the operational follow-on worktree. The gate executed `4 passed`. The earlier “10 passed” figure referred to the Rust parser test population, not a larger Python test population; no Python regression tests were lost.

## Restricted acceptance boundary

This validation covers offline/synthetic OSPFv2 and IS-IS normalization, bounded capture-helper behavior and integration regressions. It does not claim live device qualification, production topology authority, forwarding correctness, OSPFv3, complete extension/TLV semantics, SPF or operator UI readiness.
