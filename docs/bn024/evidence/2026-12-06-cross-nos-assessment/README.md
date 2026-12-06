# Cross-NOS retained interface/adjacency assessment evidence

Date: 2026-12-06 UTC. Candidate branch `feat/bn024-cross-nos-interface-adjacency-intelligence`, integration base `96c7caf3fae4f294c4d4c24c1d8e5f9343b87f43`.

## Scope

Focused review validation for the bounded shared cross-NOS retained interface/adjacency assessment increment. Canonical L0-L3 is **NOT_EXECUTED** in this increment and must not be inferred from these results. Controlled browser evidence uses controlled typed-protobuf servers/synthetic model-contract payloads or replayed genuine offline fixture bytes; it is production wiring and semantic validation, not new live vendor qualification.

## Implementation contract

`docs/bn024/cross-nos-assessment-contract-v1.md` records the audit/reuse boundary, shared read-only evidence envelope, SR Linux B1-B5 residual corrections, relationship/LLDP semantics, API authorization/resource bounds, operator exposure and explicit non-goals.

## Focused validation log

- `cargo check -p bonsai --lib --offline` through the trusted lane: PASS in 19.92 s after the final envelope/API corrections; only the narrow pre-existing warnings (`proto::gnmi::Path::element`, `current_eligibility_json`) remained.
- `cd ui && npm run build`: PASS in 10 s wall / 8.85 s Vite build after the DeviceDrawer reactive-loop correction (`ui-build-final.log`).
- `cargo test --profile ci -p bonsai --lib native_assessment::tests --offline` with `CARGO_BUILD_JOBS=2`: PASS; compile 6m54s, then 5 passed / 0 failed / 0 ignored (`native-assessment-unit.log`). Controls include structured subinterface zero/non-zero, distinct base identity, exact namespace-aware attachment matching, missing/contradictory targets and interface summary provenance.
- `cargo test --profile ci -p bonsai --lib srlinux_interface_acquisition::production_path_tests --offline` with `CARGO_BUILD_JOBS=2`: PASS; warm execution 12 passed / 0 failed / 0 ignored in 5.09 s (`srlinux-production-unit.log`). Controls include the source-clock regression, negative-family usability, cancellation publication boundaries, independent family lifecycle/replay and positive-empty replacement.
- `cargo test --profile ci -p bonsai --test bn02404_native_interface_api --offline` through the trusted lane with `CARGO_BUILD_JOBS=2`: PASS in 84 s wall; execution 46 passed / 0 failed / 1 ignored in 57.79 s (`native-interface-api.log`). The ignored test is the explicitly live-gated FRR laboratory test and is not counted as a pass. Coverage includes existing FRR/XRd/EOS/SR Linux compatibility plus the new assessment endpoint's positive FRR/XRd/EOS/SR Linux reads, unauthenticated denial, wrong/exact scoped-key behavior, SR Linux subinterface-zero configured attachment qualification and the deterministic total 2,048-fact input budget.
- `cargo test -p bonsai --test bn024_xrd_openconfig_browser --profile ci --offline -- --nocapture` through the trusted lane with `CARGO_BUILD_JOBS=2`, `PLAYWRIGHT_BROWSERS_PATH=$HOME/.cache/bonsai-ci/ms-playwright` and `XRD_EVIDENCE_DIR=docs/bn024/evidence/2026-12-06-cross-nos-assessment/browser`: PASS in 74 s wall; harness execution 1 passed / 0 failed in 67.06 s (`controlled-browser.log`).
  - Controlled positive production-API Chromium journeys: XRd 1/1, EOS/cEOS 1/1, SR Linux 1/1.
  - Deterministic intercepted UI-state controls: XRd 19/19, EOS/cEOS 16/16, SR Linux 20/20. These intercepted controls are not represented as backend proof.
  - Positive screenshots/evidence are in `browser/`, including `xrd-openconfig-controlled-positive.png`, `eos-cross-nos-assessment-positive.png`, `eos-l2-controlled-positive.png`, `cross-nos-assessment-positive.png` and `srlinux-controlled-positive.png`.
  - The controlled positive journeys exercise the actual authenticated backend assessment API. XRd demonstrates structured interface/address assessment and unsupported native LLDP distinction; EOS demonstrates typed LLDP adjacency evidence, subtype-preserving remote identity, unresolved remote subject and stale/historical freshness; SR Linux demonstrates structured subinterface zero/non-zero evidence, exact configured network-instance attachment, unknown temporal compatibility and explicit non-operational-membership wording. Intercepted XRd controls additionally demonstrate viewer read-only presentation, denial rendering and device-switch isolation for the assessment panel.
- `cargo fmt --all -- --check`: PASS.
- `python3 -m json.tool docs/bn024/source-crosswalk/suzieq-capability-delivery.v1.json`: PASS.
- `git diff --check`: PASS before commit staging.

## Corrected test/implementation failures honestly preserved

- Two earlier unit-test compilations executed 1/4 passing and 3/4 failing because the synthetic attachment constructor sealed before staging required configured-plane and VRF/network-instance subject axes. They were fixture constructor defects, not production validation failures; both are recorded in `docs/build-times/runs.csv`.
- The first corrected clock regression run used `completed_ns=1`, making the synthetic batch `started_at_ns` zero and invalid before clock validation. The second narrowed the source interval to only the future fact while leaving another fact outside it. Both were fixture-staging defects, corrected without weakening assertions; exact rows are preserved in `docs/build-times/runs.csv`.
- The first complete API run finished 45 passed / 1 failed / 1 ignored because the new FRR assessment assertion expected generic `evidence_family=interfaces` while the implemented shared envelope correctly preserves the vendor feature identity `interfaces.frr_json` and exposes the common semantic axis as `fact_kind=interface.state`. The assertion was corrected without a production change; the final run above passed.
- The first controlled-browser run failed before any panel collection because the new DeviceDrawer effect incremented `nativeAssessmentRefresh` inside the same reactive effect, continuously invalidating device loading. Browser network diagnostics showed repeated `/api/devices/{address}` requests. This was a real UI implementation defect, corrected by relying on the panel's exact address-change reload and explicit post-collection refresh token; the final build and browser run above passed.
- The first expanded browser acceptance run passed the XRd positive journey and all 19 XRd intercepted controls but failed the new EOS assertion because it expected fixture MAC spelling `4438.39ba.d234` rather than the canonical typed identity `44:38:39:ba:d2:34`. The retry then exposed the pre-existing non-idempotent initial-state assertion after the first attempt had already collected evidence. The assertion was corrected and the clean final run above passed.

## Non-claims

- Canonical L0-L3: **NOT_EXECUTED** for this increment.
- Authoritative graph projection/topology promotion: **NOT_PROMOTED**.
- Live vendor qualification: **not claimed**; exact artifact/feature restrictions remain source-specific.
- MCP assessment exposure: not implemented in this slice.
- Persistent deployment/Observatory: deferred.
