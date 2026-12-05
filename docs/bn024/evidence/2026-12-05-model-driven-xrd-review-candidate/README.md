# BN-024 model-driven XRd acquisition focused evidence

Status: review-candidate evidence index. This directory records focused validation only. Canonical L0-L3 are explicitly NOT_EXECUTED pending independent review; controlled-gNMI evidence is not live vendor acquisition.

## Evidence classes

1. Genuine historical vendor capture: `tests/fixtures/bn025/xrd-openconfig-interfaces/openconfig-interface-root-subscribe-xrd-24.4.2.json` (XRd 24.4.2; pre-existing provenance).
2. Controlled production-path validation: typed-protobuf responses derived from that genuine capture are replayed by in-process recording gNMI servers through the production Subscribe ONCE acquisition entry point.
3. Browser state-control evidence: `browser/intercepted-playwright.log` uses deterministic API interception and is labeled as UI-state control evidence, not backend integration proof. It was executed against an explicit temporary static server for the freshly built `ui/dist` (`BONSAI_URL=http://127.0.0.1:3417`).
4. Browser production-path evidence: `controlled-browser.log` is the Rust `bn024_xrd_openconfig_browser` harness using a real authenticated HTTP server, production API, durable store and controlled typed-protobuf gNMI server. Playwright stdout/stderr and the positive screenshot are copied under `browser/controlled/` when executed.

## Commands

```text
scripts/ci/build-lane.sh --dir ~/.cache/bonsai-ci/build-lane --lbug-native ~/.cache/bonsai-ci/lbug-native -- bash -lc \
  'set -e; export CARGO_BUILD_JOBS=2; \
   cargo test --profile ci --lib xrd --offline -- --nocapture; \
   cargo test --profile ci --lib model_driven_acquisition --offline -- --nocapture; \
   cargo test --profile ci --test bn02404_native_interface_api --offline -- --nocapture; \
   cargo test --profile ci --test bn024_xrd_openconfig_browser --offline -- --nocapture'
```

Focused outputs:

- `xrd-lib.log`
- `model-driven-acquisition-lib.log`
- `native-interface-api.log`
- `controlled-browser.log`

Other focused commands:

```text
cd ui && npm run build                                            -> ui-build.log
BONSAI_URL=http://127.0.0.1:3417 npx playwright test \
  native_xrd_openconfig_interfaces.spec.js --config playwright.config.js \
  --reporter=line --workers=1                                     -> intercepted-browser.log
cargo fmt --check                                                 -> pass (no output)
```


## Focused results

- `cargo test --profile ci --lib xrd --offline -- --nocapture`: **59 passed / 0 failed / 0 ignored** in 6.79 s (`xrd-lib.log`).
- `cargo test --profile ci --lib model_driven_acquisition --offline -- --nocapture`: **4 passed / 0 failed** in 0.05 s (`model-driven-acquisition-lib.log`).
- `cargo test --profile ci --test bn02404_native_interface_api --offline -- --nocapture`: **26 passed / 0 failed / 1 ignored** in 22.13 s (`native-interface-api.log`).
- `cargo test --profile ci --test bn024_xrd_openconfig_browser --offline -- --nocapture`: **1 passed / 0 failed** in 10.62 s; genuine Chromium Playwright journey **1 passed** in 5.6 s. Server-side assertions verified exactly one production Subscribe request, ONCE mode, JSON_IETF, no aggregation, exact subscription key, durable retrieval, two typed facts and shadow-only state (`controlled-browser.log`, `browser/controlled/`).
- Intercepted deterministic UI-state controls: **9 passed** in 9.3 s against explicit controlled static serving of freshly built `ui/dist` (`intercepted-browser.log`). This is not backend integration proof.
- UI production build: PASS, `vite` build completed in 11.83 s (`ui-build.log`).
- `cargo fmt --check`: PASS with no diff output.

The first integrated lane execution compiled and passed the three backend suites but failed the controlled browser spec because the spec expected the contiguous text `exact artifact` while the implemented UI truthfully renders `exact inventory artifact`. The assertion was corrected to the implemented qualification label without weakening the semantic check; the controlled harness was then rerun and passed end to end.

## Evidence digests

```text
eca6f4efaf0c54d46679a36ea0c92b02de2af02cc8ba3a60623e60c269259486  genuine XRd 24.4.2 capture fixture
1503f494bda02b9966d91b14a60a3a2e644100abe5410be494eb72e6c48683f0  xrd-lib.log
325b4febf1e5a0c97af6e5ba4e1b80f1a91737801b791284bf4852b6f8864e4a  model-driven-acquisition-lib.log
c8a028b5dbedb737255abdcc56d18adbe329637c4a2ff4c6a75d0847f32382a9  native-interface-api.log
bd8bfde95c8e48832383c3177e77d604b3d3487c1cbfb0970a1ed51ea2de3fd8  controlled-browser.log
79b989d23eac9a1b57eec01e6d623f704136d3f9aeec13aff2ad645eba009a50  intercepted-browser.log
6f525b9a44228a33a36efb448dbb268eef76a771a992e3622953bbffcedf3c4f  ui-build.log
0c4bda1da83b873f53a9251be672523d0c427fc6f7f5b464a127847198cbffbd  xrd-openconfig-panel-intercepted.png
0a2b29de93d6b2ee0774d4a171e43c10f23c9ede6305812e39c10ebd313ee3d6  browser/controlled/xrd-openconfig-controlled-positive.png
```

## Qualification boundary

The validated slice is exact-artifact experimental XRd shadow acquisition/normalization only. It does not establish authoritative graph projection, physical IOS XR qualification, generic OpenConfig support, broad Cisco IOS XR support, structured non-zero subinterfaces, network-instance/VRF attachment, LAG semantics, persistent deployment, Observatory or live vendor requalification. Remote-collector capture is unsupported and fail-closed in this increment.

Any absent command is NOT_EXECUTED, not skipped-as-pass.
