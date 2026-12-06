# BN-024 EOS/cEOS consolidated-correction evidence

Frozen implementation under validation: `ac29f560cc814805c76cdb278a0a4fe87e657db1`.
Intended integration base: `4b1a4c76e3c9d8c26840b3e9d8227aad951637a1` (`origin/main`, PR #112 merge commit).
Branch/PR: `feat/bn024-eos-native-interface-l2-acquisition` / PR #113.

This directory contains the focused validation evidence for the consolidated correction pass. Canonical L0–L3 evidence is published in `canonical-ac29f56-2026-12-06/`; the superseded canonical failure against the pre-hardening implementation is preserved in `canonical-failed-2026-12-06-l2-bn022-redirect/`. The controlled production-path browser journey uses typed-protobuf controlled gNMI servers and the pinned offline EOS fixture bytes; it is not live EOS/cEOS qualification.

## Focused validation results

| Check | Result | Evidence |
|---|---:|---|
| EOS library regressions (`cargo test --profile ci --lib --offline enrichment::eos_l2::tests -- --nocapture`) | PASS, 24 passed / 0 failed / 0 ignored in 4.01 s after a 6m57s ci-profile test compile; wall 431 s | `eos-lib-tests.log` |
| Complete native-interface API target (`cargo test --profile ci --test bn02404_native_interface_api --offline -- --nocapture`) | PASS, 38 passed / 0 failed / 1 ignored in 52.36 s; wall 79 s. The ignored test is the live-FRR-only control and is not counted as executed acceptance. | `native-interface-api.log` |
| First complete native-interface API compile attempt | FAIL before test execution: lifetime error in the newly added EOS authority-scope test; retained as a failed attempt, not hidden or rerun in-place until green | `native-api-first-compile-failed.log` |
| UI production build (`cd ui && npm run build`) | PASS, vite exit 0 in 12.91 s | `ui-build.log` |
| Controlled/intercepted Chromium harness (`cargo test --profile ci --test bn024_xrd_openconfig_browser --offline -- --nocapture`) | PASS, Rust harness 1/1 in 42.21 s; wall 59 s | `controlled-browser.log`, `browser/` |
| Controlled EOS production-path Chromium journey | PASS, 1/1 in 2.7 s through the authenticated production API and controlled fixed CLI-origin gNMI server | `browser/eos-playwright.stdout.log`, `browser/eos-l2-controlled-positive.png` |
| Deterministic intercepted EOS UI controls | PASS, 16/16 in 12.0 s; interception is UI-state evidence only, not backend authorization or transport proof | `browser/eos-playwright-intercepted.stdout.log` |
| XRd controlled production-path compatibility journey | PASS, 1/1 in 4.4 s | `browser/playwright.stdout.log`, `browser/xrd-openconfig-controlled-positive.png` |
| XRd deterministic intercepted compatibility controls | PASS, 19/19 in 13.9 s | `browser/playwright-intercepted.stdout.log` |
| BN-022 redirect regression target after harness correction (`cargo test --profile ci --test bn022_sec19_sec20 --offline -- --nocapture`) | PASS, 13 passed / 0 failed in 50.16 s; focused redirect matrix also passed 1/1 in 70.20 s | `bn022-redirect-harness-target.log`, `bn022-redirect-harness-focused.log` |
| Capability-ledger conservative EOS boundary validation | PASS | `capability-ledger-validation.log` |

## BN-022 redirect-test canonical blocker and harness correction

The first canonical attempt against `40916d954ecc1317e53f48be5fe1aae9a7b07ff2` passed L0/L1 and the EOS/full-library portions of L2, then failed in the pre-existing BN-022 redirect matrix because the positive-control redirector recorded no hit for the `mcp_prefix_journey` consumer (`canonical-failed-2026-12-06-l2-bn022-redirect/`). Importantly, the redirect destination also remained empty: the evidence did not demonstrate redirect following or credential leakage. Instrumented reproduction showed the MCP consumer failing closed while decoding the bodyless redirect response, confirming harness observability/order sensitivity rather than an unsafe product outcome. The exact transient reason the positive-control hit was not recorded was not proved.

Commit `ac29f560cc814805c76cdb278a0a4fe87e657db1` is therefore a test-only hardening commit before the final frozen canonical candidate: it uses one synchronized loopback redirector/destination pair across the matrix, returns a bounded JSON redirect body, and runs the multi-consumer test on a multi-thread runtime. It does not weaken the credential-leak or positive-control assertions and changes no production code. The instrumented investigation output is preserved in `bn022-redirect-investigation-instrumented.log`; final uninstrumented focused/target results are the two harness logs in the table above. Because this commit changed the candidate SHA, the earlier canonical result is superseded and is not counted as validation of the final implementation.

## Controlled-server canonical-address collision

The first browser-harness wiring attempt exposed the existing registry invariant that the graph device key is the port-stripped canonical address. Two controlled servers bound to distinct ephemeral ports on the same loopback host (`127.0.0.1:<portA>` and `127.0.0.1:<portB>`) therefore collide as inventory devices even though their sockets are distinct. The correction in the frozen harness binds the EOS controlled server to the distinct loopback host `127.0.0.2` (`tests/bn024_xrd_openconfig_browser.rs`, `start_controlled_gnmi_on("127.0.0.2")`), preserving canonical device identity separation without weakening registry uniqueness checks.

The original first-failure console output was overwritten during iterative harness debugging and is not represented here as independently retrievable evidence. The collision mechanism is nevertheless directly covered by the repository's canonical-address uniqueness regression (`registry::tests::canonical_address_rejects_port_variants`) and by the corrected harness source; the final controlled browser evidence above executes the corrected wiring end to end.

## Prior focused-evidence reconciliation

The review candidate's earlier handoff referred to `docs/bn024/evidence/2026-12-05-eos-l2/`, but that directory was ignored and therefore absent from the published candidate and unreachable through GitHub. The useful raw logs from that local directory are now republished under `prior-focused/` so the discrepancy is explicit rather than silently rewritten. In particular, `prior-focused/frr-regression.log` preserves the incorrect `frr` filter attempt: it selected only the ignored live-FRR test and is negative/process evidence, not FRR regression acceptance. The complete corrected native-interface target evidence is the authoritative `native-interface-api.log` above.

## Qualification boundary

All EOS evidence remains experimental fixture-backed structured-format shadow evidence. The supported bounded families are LLDP, ARP neighbor evidence, unicast MAC/FDB observation and VLAN database/membership. The evidence does not establish exact live EOS/cEOS release qualification, physical EOS platform qualification, complete IPv6 ND acquisition, base interface-state acquisition, complete VRF attachment, LAG/MLAG semantics, authoritative topology, installed forwarding, measured reachability or physical-link proof. L4 is NOT_EXECUTED.
