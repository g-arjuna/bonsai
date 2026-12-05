# BN-024 model-driven XRd interface acquisition — consolidated correction evidence

Date: 2026-12-05. Base: `d852c7f1261ee3ac4ca5d2ba67ca5f253d733a46`; original review candidate `65ee4a0fd21ef6b490c3bcab90af39545e189d45` (PR #112 draft).

This directory preserves focused validation evidence for the consolidated independent-review correction round.

## Focused results (pre-canonical, uncorrected-then-corrected)

| Check | Result | Evidence |
|---|---|---|
| `cargo test --profile ci --test bn02404_native_interface_api` | PASS 28/0 failed/1 ignored (live-FRR lab test ignored) in 23.44 s | `native-interface-api.log` |
| `cargo test -p bonsai --lib --profile ci` | PASS 1238/0 failed/12 ignored in 127.95 s after ~530 s warm-lane compile+run wall | `bonsai-lib.log` |
| UI production build (`cd ui && npm run build`) | PASS, vite built in 7.89 s (final correction build) | `ui-build.log` |
| Intercepted UI-state controls standalone (vite preview static serving) | PASS 16/16 in 12.5 s | `intercepted-browser-standalone.log` |
| `cargo test --profile ci --test bn024_xrd_openconfig_browser` first attempt | FAIL: 2/16 intercepted controls failed — collection outcome error wiped by evidence refresh and raw JSON presented as error text. Controlled production journey itself passed. Preserved per policy. | `browser-first-attempt-failed.log` |
| `cargo test --profile ci --test bn024_xrd_openconfig_browser` after minimal UI correction | PASS 1/1 in 25.09 s; controlled production-path Chromium journey 1/1 plus intercepted controls 16/16 | `controlled-browser.log`, `browser/` |
| rustfmt scoped check on changed Rust files | PASS (all changed files clean) | — |
| `docs/bn024/cross-nos-interface-qualification-matrix.json` parse | PASS | — |

The two intercepted-control failures were genuine pre-merge UI defects reproduced by the new deterministic controls: the post-collection evidence refresh cleared the collection outcome error, and JSON failure payloads without error fields were displayed as raw JSON text rather than the typed fallback. The correction is confined to `ui/src/lib/DeviceDrawer.svelte` request-outcome ownership and error-text extraction; no backend behavior changed.

Canonical L0–L3 evidence is appended after the frozen-SHA gate run.

## Canonical L0–L3 (frozen implementation SHA `87de11118cc6b9aa82aa9877ce48e5846a5a50d1`, base `d852c7f1261ee3ac4ca5d2ba67ca5f253d733a46`)

Command: `CARGO_BUILD_JOBS=2 scripts/ci/run-local.sh --trusted --shared-target-dir ~/.cache/bonsai-ci/build-lane --lbug-native ~/.cache/bonsai-ci/lbug-native l0 l1 l2 l3` (under `/usr/bin/time -v`).

Result: **ALL REQUESTED GATES PASSED**, exit 0, wall 3307 s (55:06). Raw output: `canonical/canonical-l0-l3.raw.txt`.

- Rust: 69 result lines, **2124 passed / 0 failed / 18 ignored** across lib, rbmp crates and 59 integration target executions; no failures in any target.
- `bn02404_native_interface_api`: 28 passed / 0 failed / 1 ignored (live-FRR lab test, env-gated).
- `bn024_xrd_openconfig_browser`: 1/1 — controlled production-path Chromium journey 1/1 plus intercepted deterministic UI-state controls 16/16 inside the canonical run (`canonical/browser/`).
- Required risk-linked regressions executed in-gate: `gnmi_selective_acquisition` 22/0, `gnmi_security_connectivity` 11/0, `gnmi_assignment_lifecycle` 15/0, `yang_schema_bound_acquisition` 6/0, `yang_device_applicability` 41/0+1 ignored, `bn013_oi5_api` 6/0, `bn013_oi6_failure_investigation` 17/0, `event_time_correlation_resource` 2/0, browser targets `bn015`/`bn016`/`bn030` each 1/1.
- Python suites: root `tests/test_frr_igp_capture.py` 4/4; root `tests/` suite 61 passed/25 skipped; `python/tests` 316 passed/3 skipped/1 deselected.
- Memory: host available memory never dropped below ~29 GiB in periodic samples during the gate; the `/usr/bin/time` RSS figure covers only the launcher wrapper (containerized compile telemetry is not attributed to it) — resource shortfall did not occur and no OOM events were observed.
- L4: NOT_EXECUTED (requires dedicated lab; never inferred from L0–L3).

First failed focused browser attempt is preserved at `browser-first-attempt-failed.log`; no canonical attempt failed.
