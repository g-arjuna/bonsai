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
