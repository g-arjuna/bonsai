


# Development contract

- Product: Bonsai. Routing protocol/history components originate in RustyBMP (`crates/rbmp-core`, `crates/rbmp-rib`, `crates/rbmp-store`).
- Read `BONSAI_BACKLOG.md` and `docs/STATUS.md` (older planning documents are historical references); inspect current Git state before making changes.
- Work on one task at a time. Preserve unrelated local changes.
- Repository branch hygiene: following successful task integration, verify branch ancestry/content, dependent PRs, worktree state and unique changes; delete conclusively integrated and unused task branches, prune stale tracking references, and report retained branches with their reason. Never delete active stacked bases or unmerged work.
- Reproduce correctness bugs before fixing them; use independent expected values.
- Protocol parsers must reject malformed input without panic or unbounded allocation (`validate_bmp_header`, `read_bmp_frame`).
- Preserve exporter (`ObservationSource`), instance/VRF (`PeerKey`), view (`ViewKey`), family (`CanonicalNlri`), path (`path_id`) and session epoch identity end to end.
- Unknown/unsupported/stale/gap must remain explicit (`completeness_state`, `FamilySupportStatus`, `BgpsecVerdict::Unverified`); never fabricate a success state or synthesize BGP withdrawals on BMP TCP EOF.
- Do not use disposable broadcast as the sole path to durable history (`BmpJournal`, `RibEventJournal`, `RoutingProjectionCheckpoint`).
- No live device writes, broad lab teardown, data deletion or force-push.
- Use only the task's dedicated containerlab resources.
- Do not weaken assertions, hide failures, change goldens blindly or count skips as passes.
- Run focused checks during implementation, obtain independent review, then run the task's required canonical gates before merge, as described below. Report unexecuted checks honestly.
- No broad dependency updates, cosmetic rewrites or new infrastructure without task need.
- **Operator-facing feature co-delivery (BN-030):** read [Operator Experience Strategy](docs/architecture/BONSAI_OPERATOR_EXPERIENCE_STRATEGY_2026-11-24.md). For every changed operator-facing capability, specify the existing/new primary and contextual UI surface, typed authorized API, scope/time/evidence/coverage, error/empty/partial/stale/unsupported/denied states, safe next action and relevant browser acceptance. Do not claim a backend-only implementation is operator-ready. Pure offline ABI/normalization/research slices may explicitly defer UI with owning backlog item and dependency; do not interrupt an in-flight trusted build/gate or require a full UI rewrite for each parser. Keep feature metadata and identity in the existing authority, not a browser-side inference registry. Use existing design tokens, accessible shared patterns and measured performance; avoid new pages per backend module. No network device writes.
- **MCP tool registration:** when adding or changing an advertised MCP tool, update and test the complete existing registration chain in the same change: tool schema, required role, supported tenant/VRF/speaker scope matrix, runtime dispatcher, scoped argument enforcement, output limits, negative authorization controls and the advertised-tool policy matrix test. Do not create a parallel authorization framework.
- Finish with changed files, executed commands/results, evidence path and next step.

## Build and test discipline

### Host resource policy (OOM prevention, 2026-11-14)

The dev host is 8 CPU / ~46 GB RAM with desktop + lab services running; a
prior parallel build OOM-killed the desktop session. Rules:

- `.cargo/config.toml` caps `jobs = 6`. For heavyweight test compilation
  prefer `CARGO_BUILD_JOBS=2` (e.g. the final gate run
  `CARGO_BUILD_JOBS=2 scripts/ci/gates.sh l0 l1 l2 l3`).
- One heavyweight Cargo owner per shared `target`; never run two cargo
  builds concurrently. Lightweight `cargo check -p <crate>` may use up to
  4–6 jobs when measured safe.
- Keep ≥8–10 GB available memory during builds; record peak process-tree
  RSS, min available memory, concurrent links and OOM events in
  `docs/build-times/runs.csv` for expensive runs.
- Native builds: the lbug CMake build inherits cargo's job cap; do not
  raise `CMAKE_BUILD_PARALLEL_LEVEL` beyond it on this host.
- Where supported, contain build trees in a user systemd scope with
  `MemoryHigh`/`MemoryMax` (e.g. `systemd-run --user --scope -p
  MemoryHigh=32G -p MemoryMax=40G ...`) — never modify system OOM
  policies, swap, or privileged settings without owner authorization.

**Required for Devin and other agents:** [Bonsai Build Acceleration Playbook](docs/BUILD_ACCELERATION_PLAYBOOK_2026-11-11.md) documents the source-measured bottlenecks, safe iteration lanes, cache/worktree ownership, performance experiments and BN-019 acceptance. It complements (does not relax) the correctness/test gates below.

### Review-first canonical validation (2026-11-26)

- Retain the manual feedback loop: Devin implements, the owner relays the checkpoint to ChatGPT for independent research/review, and Devin implements the consolidated review findings. No automated agent-to-agent loop or additional orchestration is required.
- **Implementation / REVIEW_READY:** use existing fast checks, scoped behavioral tests and risk-linked regressions appropriate to the change. Publish a reviewable committed candidate (draft PR or existing task branch), with baseline and candidate SHA, scope, focused results, evidence paths, known gaps and required remaining gates. Explicitly mark deferred gates NOT_EXECUTED; review readiness is not merge readiness.
- **Default gate timing:** defer the expensive full canonical L0–L3 cycle until independent semantic review and substantive corrections are complete. Do not repeat the full cycle for each intermediate commit or merely to produce a review checkpoint. Cheap formatting/policy checks, targeted compilation and regression testing remain part of the inner loop. Run broader checks earlier when the task's acceptance criteria, security/correctness risk, cross-component changes or reviewer explicitly require them; do not interrupt an already-running trusted gate.
- **GATE_READY:** after reviewer clearance for final validation, freeze the candidate SHA and its intended integration base. Run every gate and acceptance test required by the existing task and repository policy against that candidate. Required L4/live/lab acceptance is not deferred past its acceptance boundary. Do not weaken test coverage, scripts, CI, trust settings or acceptance criteria to save time.
- **MERGE_READY:** provide exact tested SHA/base, commands, gate results (including failures, skips and NOT_EXECUTED), and evidence for the owner's final review. Do not merge merely because a draft was reviewed or focused tests passed. Any code, fixture, configuration or relevant base change after validation must be assessed for invalidated evidence and revalidated under existing policy; reuse of earlier gate results requires explicit reviewer acceptance and documented impact, never an assumed pass on a different SHA.
- Consolidate reviewer-requested fixes where practical rather than launching a full canonical cycle after each fix. Keep the existing one-task-at-a-time rule and single heavyweight build owner. If blocked, report the specific blocker and next decision rather than repeatedly rebuilding or polling.

### Fast feedback without false-green verification

- Start with `git status --short`, `git worktree list`, `df -h .`, `rustc -Vv`, and `sccache --show-stats`. **Never** modify the protected BN-009 soak metrics CSV or another agent's build directory; do not use `make build-time` on the shared workspace because it invokes `cargo clean`.
- For every edit: formatting/wiring and the **smallest owning crate** (`cargo check -p rbmp-core --offline`, or `cargo check -p bonsai --lib --offline`). For changed behavior: compile and execute the smallest *named* unit/integration test, then all risk-linked regressions **before merge**. A focused `cargo test --test X` still links a heavyweight Bonsai test binary the first time; a test-name filter does not skip its build.
- One **active heavy Cargo build** per shared `target`. Coordinate build ownership across worktrees. Separate targets avoid lock contention but consume massive disk and have caused ENOSPC; do not create new cold targets just to run another compiler concurrently. Use parallel agents for review/fixtures/docs while the single build owner compiles.
- Keep toolchain, features, profile, target-dir and `RUSTFLAGS` stable during an iteration; don't mix `dev` with `release` or flip `CARGO_INCREMENTAL` per invocation. sccache reuses cacheable crates, **not** incremental objects or the final linked Bonsai binary. Benchmark cache/profile changes in an isolated quota-bounded directory before proposing shared settings.
- Avoid building release Docker images on each Rust edit. Use scoped tests while coding; do a pinned SHA-based image/lab/replay run when named by the acceptance criteria. Never label `cargo check`, `--no-run`, or a cached build as executed tests.
- Capture actual wall time, build-versus-run time, sccache hits/misses, disk and peak RSS for expensive targets; append to `docs/build-times/runs.csv` and preserve extended evidence. Run `cargo ... --timings` to identify compiler/link critical paths before optimizing.
- The canonical fail-closed validation gates are `scripts/ci/gates.sh` tiers L0–L4 (`just gate <tier>` / `just gate-all` wrap them; `.github/workflows/ci.yml` runs the same script). A green gate means the named tests compiled, executed and passed — never infer L4 lab acceptance from L0–L3. See `docs/DEVELOPMENT.md` "Canonical Validation Gates".


- Inner loop: prefer justfile recipes (`check-fast`, `test-protocol`,
  `test-replay`) or focused targets — `cargo test -p <crate>` /
  `cargo test --test <name>`. Never bare `cargo build`/`cargo test` on the
  `bonsai` package: it compiles ~600 deps + dev-deps + a ~1 GB dev binary.
- **Shared build lane (2026-11-16):** route heavyweight cargo through
  `scripts/ci/build-lane.sh --dir <lane> [--lbug-native <dir>] -- <cmd>`
  (flock single-owner + warm cross-worktree target reuse) and container
  gates through `run-local.sh --shared-target-dir/--lbug-native`. lbug's
  CMake build reruns per cargo unit kind (~35–77 min); `--lbug-native`
  prebuilt mode reduces that to a ~10 s cxx bridge. See
  `docs/DEVELOPMENT.md` "Trusted build lanes". Never mix bundled/prebuilt
  lbug modes on one target dir — the lane fails closed on a mode mismatch;
  `--lbug-native` dirs are content-verified (`lbug-native-prepare.sh
  --verify`) before use, and `scripts/ci/build_lane_selftest.sh` covers
  the negative cases.
- **Daily tests use `--profile ci` on the lane** (BN-019): dev-profile test
  executables are ~1 GB each vs ~50 MB under ci; the ci lane is what the
  canonical gates already warm. `cargo check`/debugging stays on dev.
  Documented workflow: `docs/DEVELOPMENT.md` "Standard development
  workflow (BN-019)".
- **Lane hygiene:** `scripts/ci/build-lane-gc.sh report` inventories the
  shared lane; `clean` is dry-run by default and `--apply` deletes only
  provably-safe artifact classes under the lane flock (`--stale-units`
  requires a Cargo probe and refuses the container-shared ci/ dir).
  `scripts/ci/build-benchmark.sh` is the safe warm-build measurement tool —
  `scripts/build_bench.sh` is a deprecated forwarding wrapper (the old
  `cargo clean`/`docker --no-cache` behavior is gone).
- sccache is the configured `rustc-wrapper` (`.cargo/config.toml`) and its
  server persists across sessions — sccache is MANDATORY, not optional. Never
  prefix cargo with `RUSTC_WRAPPER=` and never bypass the wrapper: if sccache
  errors (e.g. `Operation not permitted (os error 1)`), fix sccache itself —
  run `sccache --show-stats` or `sccache rustc -vV` to start/verify the
  server, check `SCCACHE_DIR`/socket permissions, restart it with
  `sccache --stop-server && sccache --start-server` if needed — then retry
  cargo normally. Cargo caches the `rustc -vV` probe (including failures) in
  `target/.rustc_info.json`: if cargo keeps replaying an old sccache error
  without spawning rustc, delete that file and retry. Report persistent
  sccache failures to the user instead of working around them.
- mold linker + codegen-units are already configured; they speed linking,
  not the hundreds of crate compilations — scope the test target instead.
- For long compiles, run cargo in a background shell and poll rather than
  blocking; report test status honestly if still running at handoff.
- Record build/check wall-times: after any verification command that takes
  meaningful time (cargo check/test/build, just recipes, image builds,
  large pytest runs), append a row to `docs/build-times/runs.csv`
  (format in `docs/build-times/README.md`). This is how we verify sccache,
  mold and codegen-units are actually helping rather than compilation
  times silently growing.

