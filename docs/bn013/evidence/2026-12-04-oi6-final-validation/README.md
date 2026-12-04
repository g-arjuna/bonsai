# OI-6 correction validation checkpoint — 2026-12-04

Implementation candidate: `b288c1b04d248ef0b5cf51f3ae9c4ac23204a2c5`
(`feat/bn013-oi6-deterministic-failure-investigation`).

This directory preserves the final corrected-tree OI-6 integration evidence and
the in-progress native-route regression invocation. Earlier
`oi6-focused-final*.log` files are retained deliberately: `final` used a stale
pre-completion binary and `final2` exposed the capacity regression later fixed;
`final3` is the green corrected-tree result.

## Executed on the corrected candidate

- `cargo fmt --all -- --check`: PASS.
- Corrected OI-6 integration binary, `--test-threads=2`: **16 passed / 0 failed**
  in 162.02s; total wall 162.16s; peak RSS 2,769,256 KiB. Raw output:
  `oi6-focused-final3.log`.
- The focused suite includes foreign projection isolation, HTTP/MCP retrieval,
  semantic receipt negatives, contradictory-evidence preservation, typed metric
  revision mismatch, native temporal/population/recursive negative controls,
  restricted-key matrix, legacy schema handling, deterministic identity,
  concurrent idempotence, capacity/population/cancellation behavior, oversized
  response omission, and request validation negatives.

## Not executed / incomplete at this checkpoint

- `bn006_native_routes` corrected-tree regression: invocation is present in
  `native-routes-regression.log`; it was still compiling at the handoff and is
  **not** evidence of a pass.
- OI-4/OI-5 corrected-tree library regression: NOT_EXECUTED for this final SHA.
- Canonical trusted-local L0-L3: NOT_EXECUTED for this final SHA.
- L4: NOT_EXECUTED.

Do not treat earlier green rows or logs in other evidence directories as final
validation of `b288c1b`; they were intermediate evidence generated before the
last correctness patches.
