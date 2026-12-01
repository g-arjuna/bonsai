# OI-3 typed interface metric intelligence canonical evidence

Scope: bounded typed physical-interface counter and operational-speed evidence
for positively qualified OpenConfig/SR Linux paths. This evidence does not
claim a general time-series database, complete historical metric retention,
multi-NOS metric breadth, enterprise throughput qualification, L4/live
acceptance or production readiness.

## Frozen identity

- Frozen implementation SHA: `8c058a0ece14aec687a1e1008971dcb2cd00016d`
- Branch: `feat/bn025-typed-interface-metric-intelligence`
- Verified integration base / observed merge-base: `88e38dd77e4257f8005d37990480ea672769c86a`
- `origin/main` at preflight and gate start: `88e38dd77e4257f8005d37990480ea672769c86a`
- Base advance before canonical validation: none
- PR: #106
- Preflight: PASS, `preflight_failures=0`; see `preflight.txt` and `preflight-script.sh`

## Executed canonical command

```bash
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

The command was wrapped in `/usr/bin/time -v` for measurement. Trusted lane
identity:

- Lane/target directory: `/home/arjuna/.cache/bonsai-ci/build-lane`
- lbug mode: prebuilt native bundle
- Verified bundle ID: `2b38794b29bd4307f5945da07637e9a9866944ebf3a06b0c74633b60cae58031`
- Cargo profile: `ci`
- `CARGO_BUILD_JOBS=2`
- rustc wrapper: sccache configured and active; never bypassed
- linker: mold
- toolchain: cargo/rustc 1.95.0
- one heavyweight Cargo owner: build-lane flock acquired before execution

Cache effectiveness was low for this changed-code canonical run because most
heavyweight local crate-shaped units were non-cacheable; exact counters are in
`preflight.txt` and `sccache-stats-after.txt`. This is reported as a cache
effectiveness observation, not as a missing-wrapper or gate failure.

## Gate outcome

| Tier | Outcome |
|---|---|
| L0 source checks | PASS |
| L1 compile/static validation | PASS |
| L2 required behavioral tests | PASS |
| L3 cross-component integration | PASS |
| L4 lab/deployment acceptance | NOT_EXECUTED (not requested and not implied by L0-L3) |

Final gate summary:

```text
  l0   PASS
  l1   PASS
  l2   PASS
  l3   PASS
ALL REQUESTED GATES PASSED
```

Canonical process exit status: `0` (`canonical-exit.txt`).

## Canonical test counts

```text
L2 required integration targets: 38/38 result lines; passed=592 failed=0 ignored=2 filtered=0
L3 required integration targets: 14/14 result lines; passed=82 failed=0 ignored=1 filtered=0
Complete bonsai library: passed=1124 failed=0 ignored=12 filtered=0
Focused igp::tests pre-pass: passed=38 failed=0 ignored=1 filtered/not-run=1097
Python/browser output: 4 passed in 0.16s
Python/browser output: 62 passed, 24 skipped in 2.88s
Python/browser output: 316 passed, 3 skipped, 1 deselected, 8 warnings in 19.25s
```

No Rust test failures occurred. Ignored tests remained ignored; skips,
deselections and filtered tests were not counted as passes. Per-target counts
are in `test-count-summary.txt`.

## Focused OI-3 verification on the same implementation

The focused pre-freeze library populations and complete integration binaries
are preserved in `focused-logs/`.

| Population | Result |
|---|---:|
| `interface_metrics` filter | 28 passed / 0 failed / 1108 filtered |
| `typed_interface` filter | 12 passed / 0 failed / 1124 filtered |
| forwarding-mode preservation filter | 1 passed / 0 failed / 1135 filtered |
| complete `bn021g_collector_trust_foundation` | 43 passed / 0 failed / 0 ignored |
| complete `gnmi_subscription_e2e` | 6 passed / 0 failed / 0 ignored |

The first `interface_metrics` invocation compiled the corrected lib test unit
in 6m29s and then executed in 1.70s; the subsequent typed population executed
in 5.44s and forwarding regression in 0.79s on the warm test binary.

The complete integration binaries were first compiled and executed before
freeze in 22m27.89s with peak RSS 6,066,756 KiB (43/43 and 6/6 PASS). The
verbose `--nocapture` capture artifact was truncated by the interactive
capture layer, so after canonical completion the same frozen-source binaries
were rerun without `--nocapture` as the authoritative retrievable focused log:
43/43 in 29.47s and 6/6 in 129.98s, total wall 3m10.01s, peak RSS 4,486,732
KiB, exit 0. See `superseded-attempts.txt`.

## Production-path and authorized-query evidence

`tests/gnmi_subscription_e2e.rs::distributed_subscription_evidence_reaches_verified_coverage`
passes through the mock-gNMI subscriber, authenticated ingest, write
coordinator, typed processor, graph persistence and critical interface-state
projection. Exact assertions include:

- RX full-range unsigned evidence ending at `u64::MAX`; finalized RX delta
  `1,250,000,000` octets from event time 1s to 11s; rate `1,000,000,000`
  bit/s; utilization `1.0` at 1Gbps operational speed.
- TX finalized delta `625,000,000` octets; rate `500,000,000` bit/s;
  utilization `0.5`.
- Explicit withdrawal invalidates only RX current/interval state; TX remains
  current.
- Replacement session generation 2 establishes a fresh baseline and a
  finalized 30s→35s interval with delta `312,500,000`, rate `500,000,000`
  bit/s and utilization `0.5`.
- Critical Ethernet1/2 oper-state remains `up`.

`tests/bn021g_collector_trust_foundation.rs::typed_interface_metric_query_preserves_exact_evidence_and_read_scope`
passes through the authorized mTLS interface query boundary. It verifies exact
full-range counter representation as decimal `u64::MAX`, width 64, finalized
delta `1,250,000,000`, rate `1,000,000,000.0`, a provisional interval ending
at event time 21s, `operational_speed_unknown` utilization qualification,
withdrawal visibility through the same query, and `PermissionDenied` for a
foreign-device scoped read.

`src/ingest.rs::collector_forwarding_modes_preserve_session_bearing_metric_evidence`
parameterizes raw, debounced and summary mode. In each mode all four
session-bearing metric records, including speed evidence and explicit delete
evidence, reach the core without debounce/summary loss.

## Resource measurements

Final volatile processor workload measurements from the focused population:

```text
oi3_resource_workload updates=8411 wall_ms=730 rate_updates_per_sec=11506 active_series=64 pending_samples=184 duplicate_bookkeeping=320 invalid_interval_bookkeeping=0 retained_estimate_bytes=187476 evictions=7852 peak_or_current_rss_bytes=232329216
oi3_invalidation_workload updates=360 wall_ms=29 rate_updates_per_sec=12195 active_series=32 invalid_interval_bookkeeping=16 retained_estimate_bytes=43768 evictions=208 dropped_eviction_notices=0 peak_or_current_rss_bytes=31576064
```

The processor figures are measured bounded-workload results, not enterprise
throughput or durable-history claims. The values named `peak_or_current_rss`
in the test output are current-process sampler readings; they are not
independently established peak RSS. The canonical process peak RSS is the
`/usr/bin/time -v` value below.

## Canonical resource and wall-time measurements

Measured by `/usr/bin/time -v` around the complete trusted-lane gate
invocation:

- Wall-clock elapsed: 31:57.57 (1918 seconds; `canonical-wall-seconds.txt`)
- Maximum resident set size: 7,884,912 KiB
- CPU use: user 3,697.49s, system 526.70s, about 220% CPU
- Exit status: 0
- Swaps: 0

## Corrective closure represented by the frozen implementation

The frozen implementation closes the residual OI-3 review findings within the
existing architecture:

- One persisted authority fence covers current sample replacement and
  invalidation, finalized interval replacement and invalidation, provisional
  replacement and removal, eviction tombstones and legacy compatibility
  effects. `Keep` is not mutation permission; missing/stale invalidation
  authority is fail-closed.
- Eviction notices are routed by the evicted owner identity (target,
  interface, canonical scoped subject, continuity generation and authority),
  not by the triggering device or interface-name collision.
- Speed establishment/change/unknown/withdrawal/eviction/contradiction
  requalifies current provisional utilization immediately for graph
  persistence without rewriting finalized historical intervals.
- Event-time invalidation ordering distinguishes reorder-horizon correction,
  finalization-horizon lateness and pre-invalidation retransmission rejection.
- Counter/gauge insertion and invalidation enforce bounds after mutation;
  eviction of the current series is explicit resource coverage loss rather
  than a panic. Pending eviction notices are bounded.
- Legacy compatibility follows the accepted typed authority disposition;
  unverified, obsolete, scoped-colliding or unrepresentable raw values cannot
  independently mutate typed-authority-owned compatibility columns.
- A deterministic injected graph-write failure/retry regression verifies
  repair of both typed projection state and an eviction notice.

Exact source locations and test names are reported in the final OI-3 closure
report and visible in implementation commit `8c058a0ece14aec687a1e1008971dcb2cd00016d`.

## Evidence artifacts and integrity

- Canonical stdout/stderr: `canonical-gates-l0l3.log`
- Canonical exit status: `canonical-exit.txt`
- Canonical wall seconds: `canonical-wall-seconds.txt`
- `/usr/bin/time -v`: `canonical-time.txt`
- Test-count extraction: `test-count-summary.txt`
- Preflight output: `preflight.txt`
- Preflight executable specification: `preflight-script.sh`
- Focused logs: `focused-logs/`
- Environment: `environment.txt`
- sccache final counters: `sccache-stats-after.txt`
- Development/superseded-capture note: `superseded-attempts.txt`
- Implementation commit stat: `implementation-commit-stat.txt`
- PR diffstat versus merge-base: `pr-diffstat-vs-mergebase.txt`

SHA-256 sums for immutable evidence artifacts (computed before this README was
written; the README itself is not part of the hashed input set):

```text
9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa  canonical-exit.txt
720549bd81b3613923fd840eb7f5ec53a5d974d05fe5539cb04b7e1d290a8b98  canonical-gates-l0l3.log
a0b2b544ae29f70a9fe2bb74444c4fd4933c5ed81f2e634297700009c8e77bc7  canonical-start-epoch.txt
006147235df40ed98e3d74731c0f2ae9d8bebbb79b368c886c39366dc063bb42  canonical-time.txt
c88210b5f94a9aa7bb0c98700bb7416d3a2a0e4d941611177659ed87dc852a2b  canonical-wall-seconds.txt
49ba2e8763150a201888d224f1f3f1e6ed21ed0a8275ae46e17ad97dcfe1b595  environment.txt
384af3de5195b362c90e5d00058ad45ba5a84ae6b65c67c8f8e1ff6b571b07ac  focused-logs/bn021g-gnmi-integration.log
1b2b869503596f69fc06a07b29c5cea70984d7b9ea90a919fcc7d7de069ecc68  focused-logs/bn021g-gnmi-integration-time.txt
af6b4ff111340df8a3dad025b9dcdadf1ab60c6113dd68e20bec365c2cc90d20  focused-logs/focused-lib-tests.log
1918c79f4e21125c9da427f2ba3593b43b527eb53c6b09bca28777776fd4fc7b  implementation-commit-stat.txt
0d1eb959c79394bf011eb8affab08881e8ff55d709fc8e0c289831174ad2313b  pr-diffstat-vs-mergebase.txt
33e4e85a96ba427f00cf71c04ca3c335ea56968e2872c9438ac83bf71e749e02  preflight-script.sh
bd4b218c00dd81599ea31a9d16e85ff9fc0177845bab71e39ca5c8913f56f923  preflight.txt
550cd465641486a23414665038026be3be030c5f68aedd10c4e5b6acad13076c  sccache-stats-after.txt
9b68a14ef4d3f4e5da554ec4271da7c423da151036c04586dd1b96ae1307bf3f  superseded-attempts.txt
91ffcca5f33e0b3980eccc93f3c104b1348d2f31dda464c3738940c8aac52123  test-count-summary.txt
```
