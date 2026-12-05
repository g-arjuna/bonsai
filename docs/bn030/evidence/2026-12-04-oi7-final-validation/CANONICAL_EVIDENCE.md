# OI-7 final canonical validation evidence

Date: 2026-12-04/05 local time (UTC+05:30)

## Frozen validated implementation

- Implementation SHA: `a161a388c68898cac853354e7907297ae58727df`
- Integration base: `7b9a01586b35f545c7d2c337dae1b4b27c0a8249` (`main` at freeze time)
- Branch: `feat/bn030-oi7-operator-investigation-workbench`
- Canonical command: `scripts/ci/run-local.sh --trusted --shared-target-dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native l0 l1 l2 l3`
- Canonical mode: trusted local, shared warm build lane, prebuilt verified Ladybug native dependency
- Canonical exit status: `0`
- Wall clock: `57:40.42` (3460.42 seconds)
- Timing file: `canonical-l0-l3.time.txt`
- Complete raw output: `canonical-l0-l3.raw.txt`

## Gate outcome

```text
l0 PASS
l1 PASS
l2 PASS
l3 PASS
ALL REQUESTED GATES PASSED
```

L4/live qualification was not requested and remains NOT_EXECUTED. This is fixture-backed and synthetic-control evidence through real authenticated production HTTP/UI paths; it is not live NOS qualification.

## Executed test accounting

Rust canonical result lines: 68 result lines, 2084 passed, 0 failed, 18 ignored, 0 measured, 1178 filtered out. The filtered count is the existing library test-binary filter accounting, not skipped acceptance evidence.

Python canonical suites:

- 4 passed in 0.17s
- 61 passed, 25 skipped in 2.40s
- 316 passed, 3 skipped, 1 deselected, 8 warnings in 18.52s

Newly registered required suites executed:

| Suite | Executed tests | Failed | Ignored/skipped |
|---|---:|---:|---:|
| `event_time_correlation_resource` | 2 | 0 | 0 |
| `bn013_oi5_api` | 6 | 0 | 0 |
| `bn013_oi6_failure_investigation` | 17 | 0 | 0 |
| `gnmi_subscription_e2e` | 6 | 0 | 0 |
| `bn030_oi7_investigation_workbench_browser` Rust harness | 1 | 0 | 0 |

## Browser acceptance

The Rust browser harness executed the real Playwright runner against Chromium. There was no unavailable-browser early return and no opt-in skip environment was used. `playwright.stdout.log` records:

```text
Running 9 tests using 1 worker
9 passed (11.4s)
```

The nine executed journeys are:

1. operator completes positive and incomplete deterministic evidence journeys
2. viewer sees retained evidence but cannot create an investigation
3. episode reconciliation requests are independently fenced during rapid episode switching
4. device switching invalidates delayed creation and leaves the new subject usable
5. out-of-order exact investigation identity responses cannot replace the newest lookup
6. malformed success, unavailable backend, timeout and capacity UI states fail closed explicitly
7. scan metadata and unavailable historical detail are explicit rather than silent empty evidence
8. timestamp presentation preserves nanosecond identity and separates clock domains
9. actual revocation invalidates displayed stale investigation detail on refresh

Screenshots and Playwright stdout/stderr are preserved in this directory.

## Resource measurements

Resource sampler: 238 samples in `canonical-resource-samples.log`.

- Peak gate container memory: 6.179 GiB of the 24 GiB cgroup visible to the sampler
- Peak sampled CPU: 416.58%
- Maximum sampled process count: 155
- Minimum host MemAvailable during the run: 29.13 GiB
- `/usr/bin/time` wrapper maximum RSS: 42,280 KiB (wrapper only; container tree sampler above is the meaningful memory evidence)
- No OOM event appears in the preserved output.

## Evidence-boundary note

This evidence validates exact frozen implementation `a161a388c68898cac853354e7907297ae58727df`. Any later commit on the branch is publication/evidence reconciliation only unless explicitly stated otherwise; it is not represented as having been covered by this canonical run.
