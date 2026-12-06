# Canonical L0-L3 validation summary — BN-024 SR Linux consolidated correction

Outcome: **PASS** (`ALL REQUESTED GATES PASSED`).

- Candidate implementation SHA: `411257a67225e983b51bf522f2c74755163be735`
- Integration base: `abb13e22b26a184c8a8efdcc51fb955240c9243a` (post-PR-#113 main)
- Branch/PR head before evidence publication: `feat/bn024-srlinux-interface-network-instance` / PR #114 at `411257a67225e983b51bf522f2c74755163be735`
- Started: `2026-12-06T08:57:43Z`; gate container active approximately `09:00:21Z`-`09:51:46Z`
- End: `2026-12-06T09:51:58Z`
- Exit status: `0`
- Wall time: `3255 s` (`54:15.57`)
- L4/live vendor qualification: **NOT_EXECUTED / NOT_ESTABLISHED**

## Exact command

```bash
/usr/bin/time -v -o docs/bn024/evidence/2026-12-06-srlinux-consolidated-correction/canonical-411257a-2026-12-06/time.log \
  env CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted \
    --shared-target-dir ~/.cache/bonsai-ci/build-lane \
    --lbug-native ~/.cache/bonsai-ci/lbug-native \
    l0 l1 l2 l3
```

The command was executed in trusted-local container mode through the existing shared build lane with the prebuilt, content-verified Ladybug native dependency. The raw output is `canonical-l0-l3.log` (SHA-256 `8ed6729109a4115aa052a58174c65a81120919111f116536c27bb2979f4b89d1`, 3,891 lines / 285,080 bytes). `time.log` SHA-256 is `4d5857c4a0864c31acc5151d4dfa972366efa2f4bc0b8d9bbcb3b63fa222589d`; `resource-samples.csv` (container-active samples plus the first post-exit no-container marker) SHA-256 is `36445b21d68ab73ffb4fd33491eb71a63d4626c970a0f0a89a6798fe0b36cf26`.

## Gate outcomes

| Tier | Outcome | Evidence |
|---|---|---|
| L0 source checks | PASS | scoped rustfmt drift check, Python compile check and cargo metadata completed; `L0: OK` |
| L1 compile/static validation | PASS | workspace `cargo check --all-targets --profile ci --offline`, production UI build and SDK import completed; `L1: OK` |
| L2 required behavioral tests | PASS | 51 Rust target-execution result lines, aggregate 2,093 passed / 0 failed / 17 ignored; `L2: OK` |
| L3 cross-component integration | PASS | 18 Rust target-execution result lines, aggregate 107 passed / 0 failed / 1 ignored; Python suites 381 passed / 28 skipped / 1 deselected; `L3: OK` |

Aggregate Rust accounting across L2+L3 is **69 target-execution result lines, 2,200 passed / 0 failed / 18 ignored**. This is target-execution accounting, not unique-test accounting; the canonical script intentionally executes overlapping focused and complete library populations.

## Required target verification

- Focused IGP library filter: 38 passed / 0 failed / 1 ignored / 1,272 filtered out.
- Complete `bonsai` library suite: **1,299 passed / 0 failed / 12 ignored** in 239.41 s.
- RustyBMP crate suites: 53 + 42 + 1 passed / 0 failed / 0 ignored.
- L2 integration target population: 46 target executions, 660 passed / 0 failed / 4 ignored.
- Complete `bn02404_native_interface_api`: **43 passed / 0 failed / 1 ignored** in 82.00 s. The ignored test remains the explicit live-FRR-gated control and is not counted as a pass.
- `bn022_sec19_sec20`: **13 passed / 0 failed** in 73.78 s, preserving the redirect positive-control and no-credential-leak regression population.
- `bn024_xrd_openconfig_browser`: **1 passed / 0 failed** in 53.24 s. The harness is fail-closed for unavailable Chromium and owns the XRd/EOS/SR Linux controlled production-path browser journeys plus deterministic intercepted controls; canonical cargo output captures only the outer Rust result for the passing test. Detailed subcount evidence for the same frozen SHA is preserved in the focused final browser logs in the parent evidence directory.
- Other required operational intelligence/acquisition regressions executed, including `bn013_oi6_failure_investigation` 17/0, `gnmi_subscription_e2e` 6/0, `gnmi_selective_acquisition` 22/0, `gnmi_security_connectivity` 11/0, `yang_schema_bound_acquisition` 6/0, `bn024_lldp_operational` 10/0 and `bn027_igp_operational` 29/0.

## Python results

- `tests/test_frr_igp_capture.py`: 4 passed.
- Root `tests/`: 61 passed / 25 skipped.
- SDK `python/tests/`: 316 passed / 3 skipped / 1 deselected.
- Aggregate: **381 passed / 28 skipped / 1 deselected**. Existing environment-dependent or intentionally deselected tests are not counted as passes.

## Resources and host state

- Trusted gate container memory peak: **6.121 GiB / 24 GiB (25.51%)** at `2026-12-06T09:10:53Z` in `resource-samples.csv`.
- Peak sampled container CPU: **417.05%** at `2026-12-06T09:27:29Z`.
- Minimum sampled host memory available: **30,595 MiB** at `2026-12-06T09:37:29Z`; the host remained above the documented 8-10 GiB safety floor.
- End host memory available: 36,164 MiB; disk available remained 102 GiB.
- `/usr/bin/time` maximum resident size for the wrapper process itself was 42,512 KiB; this is not the container process-tree peak, so the cgroup samples above are the applicable resource measurement.
- No OOM event occurred; exit status was 0.

## Interpretation boundary

This canonical result validates the frozen controlled shadow implementation and compatibility regressions. It does **not** establish genuine live SR Linux full-interface/network-instance payload qualification, physical Nokia hardware/SR OS support, operational network-instance membership, forwarding/reachability, complete LAG semantics, leaf-level granular update merging, authoritative graph projection, persistent deployment or L4 acceptance.
