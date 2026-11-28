# BN-027 PR #101 operational IGP canonical validation evidence

Validated implementation SHA: `7c098e2020481ef8afa34adedc2834b776732b42`.
Exact integration base at validation: `origin/main` / `2dfe54b57d103e17e56190063d7d67bed8260486` (the PR #100 merge commit).

## Final disposition

| Gate | Result | Evidence |
|---|---|---|
| L0 | PASS | `canonical-gates-l0l2-plus-l3-environment-failure.log` |
| L1 | PASS | `canonical-gates-l0l2-plus-l3-environment-failure.log` |
| L2 | PASS | `canonical-gates-l0l2-plus-l3-environment-failure.log` |
| L3 | PASS | `canonical-gate-l3-after-playwright-provisioning.log`, exit status `0` |
| L4 | NOT_EXECUTED | live/lab qualification remains outside this offline/synthetic-control acceptance |

The trusted-lane L0-L2 execution completed in 27m24.09s with peak RSS 6,594,956 KiB. It then reached L3 and failed before executing L3 tests because the Playwright Chromium runtime was absent. That was environment provisioning, not a product test failure. The documented corrective action `(cd tests/ui_driver && npx playwright install chromium)` was executed once. The same frozen implementation SHA then completed L3 in 4m34.62s with peak RSS 4,178,492 KiB and exit status 0. No implementation file changed after validation.

Canonical command:

```text
scripts/ci/build-lane.sh --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 GATE_BASE=origin/main scripts/ci/gates.sh l0 l1 l2 l3
```

L3 completion command after environment provisioning:

```text
scripts/ci/build-lane.sh --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 GATE_BASE=origin/main scripts/ci/gates.sh l3
```

## Focused operational verification

- Operational integration: 20 passed, 0 failed in 17.16s after a warm 5.43s compile; peak RSS 4,670,544 KiB (`focused-integration.log`).
- Focused library regressions: 28 passed, 0 failed, 2 ignored measurement/live-only tests; compile 4m39.89s; peak RSS 6,216,888 KiB (`focused-lib.log`).
- Shared native-interface regression: 22 passed, 0 failed, 1 ignored live-only test; 42.51s (`shared-native-interface-regression.log`).
- Python capture/matrix focused checks: 7 passed (`python-capture-and-matrix.log`).

The focused regressions demonstrate independent latest-attempt versus retained-evidence lifecycle, consecutive-failure preservation, first-failure attempt-only state, restart persistence, partial-population protection, valid-empty/inactive replacement, replay conflict rejection, contradictory nested evidence rejection, concurrent acquisition fencing, scoped authorization/selector validation, canonical identity across management-address reassignment, temporal/topology eligibility, stale-current exclusion and bounded topology behavior.

## Python count clarification

The PR #100 report's `10 passed` referred to the Rust parser test population. The Python capture helper itself contained four tests then and still contains four tests now. The interface capture helper separately contains six tests, and BN-027 adds three protocol-extension matrix tests. There was no silent reduction in Python regression population. Canonical L3 executes the broader top-level and Python-package suites; in this run they completed `86 passed` and `318 passed, 1 skipped, 1 deselected` respectively.

## Environment/provisioning cause

The first canonical attempt did not rebuild Ladybug: the trusted lane used the verified prebuilt bundle `2b38794b29bd`. The long wall time was dominated by the cold/warm L0-L2 compile-and-test population. The separate L3 failure was absence of the pinned Playwright Chromium browser in `~/.cache/ms-playwright`; installing that browser resolved the environment prerequisite without implementation changes.

## Restricted acceptance boundary

This validation covers operational offline/synthetic-control OSPFv2 and IS-IS evidence lifecycle, persistence, authorized query and bounded logical topology behavior. It does not claim live device qualification, production topology authority, forwarding correctness, complete extension/TLV semantics, OSPFv3 topology derivation, SR-MPLS/SRv6/TI-LFA/Flex-Algo intelligence or operator UI readiness.
