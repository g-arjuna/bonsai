# BN-024 SR Linux focused validation evidence — 2026-12-06

Candidate: unmerged `feat/bn024-srlinux-interface-network-instance` vertical slice.
This is controlled exact-artifact shadow validation, not live Nokia qualification
and not canonical L0-L3 evidence.

## Executed validation

- `cargo fmt --check`: PASS.
- `npm ci --no-audit --no-fund && npm run build`: PASS, wall 12 s (`ui-build.log`).
- Trusted lane, ci profile: `cargo test -p bonsai --lib srlinux --offline -- --nocapture`: PASS, wall 405 s; 19 passed / 0 failed; normalization strictness, controlled production-path acquisition, independent family lifecycle, replay and positive-empty controls (`focused-lib-srlinux.log`).
- Trusted lane, ci profile: `cargo test -p bonsai --test bn02404_native_interface_api --offline -- --nocapture`: first candidate run FAILED, 38 passed / 2 failed / 1 ignored (`native-interface-api.log`). The failures exposed missing scoped API-key route admission for `srlinux-native`; after the production authorization correction, rerun PASS, wall 505 s, 40 passed / 0 failed / 1 ignored (`native-interface-api-rerun.log`). The ignored live-FRR test is not counted as a pass.
- Trusted lane, ci profile: `cargo test -p bonsai --test bn024_xrd_openconfig_browser --offline -- --nocapture` with `XRD_EVIDENCE_DIR=.../browser`: first candidate run failed before browser execution because the controlled SR Linux loopback target canonically conflicted with the controlled XRd target. After test-only loopback isolation to 127.0.0.3, a rerun passed; the evidence-path correction was then validated in the final run PASS, wall 71 s, Rust harness 1/1 in 53.78 s (`controlled-browser-final.log`). Controlled SR Linux production-path Chromium journey 1/1 in 2.4 s; deterministic intercepted SR Linux controls 13/13 in 8.8 s. XRd and EOS controlled/intercepted compatibility inside the same harness also passed. Positive controlled screenshots are retained in `browser/`.
- JSON validation: typed-fact schema, cross-NOS matrix and SuzieQ delivery ledger parse successfully.

## Evidence boundary

Controlled typed-protobuf payloads validate production wiring and the model contract only. Genuine M6F evidence establishes artifact/model interoperability but lacks full interface/network-instance semantic payloads. No genuine live SR Linux interface/network-instance qualification, physical-platform qualification, authoritative projection, canonical L0-L3 or L4 execution is claimed.
