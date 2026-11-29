# BN-026 PR #103 modern IGP operational evidence canonical validation evidence

Validated implementation SHA: `8729a03d9d89ca7740d59fde70147c6efd012250`.
Exact integration base at validation: `origin/main` / `36cf1628ede9e806bd010d97dba9b7e80acc64c1`. The implementation branch is a direct descendant of that base.

## Canonical disposition

Canonical result: PASS — all requested L0-L3 gates passed against the exact frozen implementation SHA above. The lane printed `ALL REQUESTED GATES PASSED` and exited 0.

| Gate | Result | Evidence |
|---|---|---|
| L0 | PASS | `canonical-gates-l0l3.log` |
| L1 | PASS | `canonical-gates-l0l3.log` |
| L2 | PASS | `canonical-gates-l0l3.log` |
| L3 | PASS | `canonical-gates-l0l3.log` |
| L4 | NOT_EXECUTED | live/lab qualification remains outside this offline/synthetic-control acceptance |

Canonical execution measurements: wall time 2,197.01s (36m37.01s); peak process-tree RSS 6,734,880 KiB. Cargo compilation phases inside the single canonical lane invocation were 1m45s (L1 workspace check), 6m26s plus 1.20s warm reuse (L1/L2 bonsai library invocations), 1m18s (rbmp crates), 11m14s (L2 integration-test binaries) and 1m27s (L3 integration-test binaries); the UI production build completed in 8.83s. L2 executed 1,706 Rust tests with 0 failures and 15 explicit ignores across 49 test-result binaries, including the required integration targets. L3 executed 82 Rust-hosted integration/browser tests with 0 failures and 1 explicit live-only ignore across 14 targets, followed by Python suites totaling 408 passed, 1 skipped and 1 deselected. No native Ladybug rebuild ran; the verified prebuilt bundle `2b38794b29bd` was reused.

Canonical command:

```text
scripts/ci/build-lane.sh --dir /home/arjuna/.cache/bonsai-ci/build-lane --lbug-native /home/arjuna/.cache/bonsai-ci/lbug-native -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=/home/arjuna/.cache/bonsai-ci/ms-playwright scripts/ci/gates.sh l0 l1 l2 l3
```

Canonical exit code: 0 (`canonical-exit.txt`). Resource measurement: `canonical-time.txt`.

Preflight: PASS with zero failures (`preflight.txt`, `preflight-script.sh`, `preflight-exit.txt`). It verified the exact frozen SHA, pushed branch SHA, exact base and merge-base, clean tracked implementation tree, trusted lane wrapper, verified prebuilt Ladybug bundle `2b38794b29bd`, sccache, mold, Python/pytest/SDK, Node, Playwright Chromium, memory headroom and disk headroom.

The canonical run regenerated four historical benchmark JSON files as test side effects. Because preflight had verified a clean tracked tree and those files were not implementation inputs, they were restored byte-for-byte from the validated HEAD after the run. No source, fixture or test file was changed after freezing the candidate.

## Focused verification on the final implementation content

| Check | Result | Evidence |
|---|---|---|
| Formatting | PASS, exit 0 | `fmt-final.log`, `fmt-final-exit.txt` |
| Focused library IGP regressions | PASS: 64 passed, 0 failed, 2 measurement-only ignored, 903 filtered; compile 6m05s, execution 0.73s, wall 374.59s, max RSS 6,414,920 KiB | `focused-lib-final.log`, `focused-lib-final-time.txt` |
| Operational integration regressions | PASS: 27 passed, 0 failed; compile 7m51s, execution 30.44s, wall 510.18s, max RSS 6,372,392 KiB | `focused-integration-final.log`, `focused-integration-final-time.txt` |
| Python capture and capability-matrix focused checks | PASS: 7 passed in 1.51s; wrapper wall 4.47s, max RSS 51,208 KiB | `python-capture-and-matrix.log`, `python-capture-and-matrix-time.txt` |
| Canonical L0-L3 | PASS, exit 0; wall 2,197.01s, max RSS 6,734,880 KiB | `canonical-gates-l0l3.log`, `canonical-time.txt`, `canonical-exit.txt` |

## Correctness closure demonstrated by the focused regressions

- Aliased TE numeric and administrative-group observations cannot silently overwrite one another; equivalent duplicates, malformed aliases and contradictory valid values are distinct.
- Indexed extended administrative-group words retain sparse source positions and bit numbering; overlapping base/EAG word-zero evidence is reconciled conservatively.
- Duplicate/conflicting unreserved-bandwidth priorities remain conflicts and do not establish false priority-population completeness.
- Delay and packet-loss anomaly states are tri-state; unrecognized anomaly evidence is never encoded as false.
- Bounded invalid or unknown typed TE evidence remains visible without unbounded retention.
- Adj-SID and Prefix-SID representation/flag consistency is explicit, including RFC 8667 V/L reconciliation and contradictory label-plus-index evidence.
- Legacy parser-revision SR evidence remains readable only as conservative non-resolution-eligible evidence; current revisions cannot use obsolete unscoped index semantics.
- Node SR capability composition does not use last-writer-wins. Contradictory SRGB/SRLB/algorithm/MSD/capability evidence is omitted from composed attributes and named as conflicting.
- Prefix-SID resolution eligibility is consistent with representation reconciliation and flag evidence.
- Typed resource omissions restrict topology/analysis eligibility instead of being hidden.
- OSPFv3 vertex-population limits cannot be bypassed through referenced prefix attachment.
- Unresolved OSPFv3 prefix references cannot fabricate direct advertiser attachment.
- Operational acquisition failure, genuine-empty scope, stale/partial retention and parser revision provenance remain explicit through persistence and query.

## Invalidated attempts not used for merge readiness

- `a8a4a4d` was the initial reviewed implementation and was corrected after independent semantic review.
- `06a7c3f` was an intermediate correction superseded by compatibility hardening for legacy persisted SR evidence and mixed malformed/valid alias evidence.

Neither invalidated attempt is cited as evidence of merge readiness.

## Restricted acceptance boundary

This validation covers offline/synthetic-control normalization, persistence lifecycle, authorized query, logical topology and bounded logical SPF behavior plus typed TE/SR advertisement evidence. It does not claim live device qualification, production topology authority, forwarding correctness, installed routing/LFIB state, CSPF execution, Flex-Algo intelligence, SR label resolution, LFIB correlation, complete extension/TLV semantics or operator UI readiness. L4 remains NOT_EXECUTED.
