# BN-024 SR Linux consolidated correction evidence

Status: PRE_CANONICAL_FOCUSED_PASS. This directory preserves the focused correction evidence for PR #114 before the frozen canonical L0–L3 run. Canonical evidence and final SHAs are appended after gate execution; do not treat pre-canonical status as merge readiness.

## Focused validation executed on the consolidated correction working tree

- Rust SR Linux library filter: PASS, 30 passed / 0 failed / 0 ignored in 4.79 s (`srlinux-library.log`).
- Rust typed-fact filter: PASS, 44 passed / 0 failed / 2 ignored in 0.05 s (`typed-facts-contract.log`). The filter intentionally includes the XRd production-path test whose name contains `typed_facts`; ignored tests are fixture emitters, not validation passes.
- Rust normalizer-registry filter: PASS, 6 passed / 0 failed / 0 ignored (`normalizer-registry.log`).
- Python typed-fact schema contract: PASS, 20/20 in 6.74 s using the repository-provisioned Python environment (`typed-facts-python.log`).
- Complete `bn02404_native_interface_api` target: PASS, 43 passed / 0 failed / 1 ignored in 53.27 s in the final raw rerun (`native-interface-api.log`). The target includes meaningful FRR, XRd, EOS and SR Linux regression coverage; the live FRR test remains explicitly ignored and is not counted.
- UI production build: PASS (`ui-build.log`; Vite production build completed successfully).
- Rust formatting check: PASS, `cargo fmt --check` exit 0 (`cargo-fmt-check.log`).
- Controlled/intercepted Chromium harness `bn024_xrd_openconfig_browser`: PASS, Rust harness 1/1 in 54.17 s, exit 0 (`controlled-browser-final.log`). Within that harness:
  - controlled XRd production-path Chromium: 1/1;
  - controlled EOS production-path Chromium: 1/1;
  - controlled SR Linux production-path Chromium: 1/1;
  - deterministic intercepted XRd controls: 19/19;
  - deterministic intercepted EOS controls: 16/16;
  - deterministic intercepted SR Linux controls: 20/20;
  - positive screenshots and Playwright stdout/stderr logs are in `browser/`.

## Preserved failed attempts

Failed attempts are retained as evidence and are not counted as passes:

1. `native-interface-api-failed-attempt.log`: first complete consolidated native-interface API execution reached 42 passed / 1 failed / 1 ignored in 55.60 s. The single failure was `srlinux_lossless_nanosecond_api_transport_uses_decimal_strings`; the fixture changed family inventory revision/session epoch without changing batch inventory revision, correctly tripping family/batch provenance validation before persistence. The fixture was corrected without weakening validation and the target was rerun.
2. `native-interface-api-first-final-pass.log`: first successful complete target after that fixture correction, 43 passed / 0 failed / 1 ignored in 58.88 s. The later `native-interface-api.log` is the clean final raw rerun used for the focused counts above.
3. `browser-environment-failed-attempt.log`: invoking the host browser harness without `PLAYWRIGHT_BROWSERS_PATH` failed before browser/backend execution because Chromium was absent from the default home cache. No browser result is counted from that attempt.
4. `browser-xrd-transport-failed-attempt.log`: controlled execution reached Chromium but failed the pre-existing XRd exact-artifact presentation because XRd retained numeric timestamp validation had not yet been reconciled with lossless decimal-string transport. The compatibility defect was corrected without weakening assertions.
5. `browser-cancelled-presentation-failed-attempt.log`: 19/20 SR Linux intercepted controls passed; the cancellation-control fixture exposed that the explicit acquisition outcome detail was suppressed when the error detail was rendered. The UI state merge was corrected and the complete harness was rerun.

## Canonical status

Canonical L0–L3: NOT_EXECUTED at this pre-gate checkpoint. L4/live vendor qualification: NOT_EXECUTED / NOT_ESTABLISHED. The controlled result does not establish physical Nokia hardware support, complete native SR Linux support, operational network-instance membership, forwarding, reachability or authoritative topology.
