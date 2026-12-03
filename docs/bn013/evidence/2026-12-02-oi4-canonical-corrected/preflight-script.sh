#!/usr/bin/env bash
set -u
cd /home/arjuna/Desktop/bonsai-oi
FROZEN_SHA="001682562c9a90e015ca9c37cce54d02957588d9"
VERIFIED_BASE_SHA="e33bbebe240ac686adf908c452ea25d8c083f4c9"
EXPECTED_ORIGIN_MAIN="e33bbebe240ac686adf908c452ea25d8c083f4c9"
BRANCH="feat/bn013-deterministic-event-time-correlation"
LANE="/home/arjuna/.cache/bonsai-ci/build-lane"
LBUG="/home/arjuna/.cache/bonsai-ci/lbug-native"
PLAYWRIGHT_BROWSERS_PATH="/home/arjuna/.cache/bonsai-ci/ms-playwright"
export PLAYWRIGHT_BROWSERS_PATH
failures=0
check() {
  local name="$1"; shift
  local out rc
  out="$({ "$@"; } 2>&1)"; rc=$?
  if [ "$rc" -eq 0 ]; then
    printf 'CHECK %-46s PASS\n' "$name"
    [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/  /' | head -35
  else
    printf 'CHECK %-46s FAIL rc=%s\n' "$name" "$rc"
    [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/  /' | head -35
    failures=$((failures + 1))
  fi
}

echo "OI-4 PR107 deterministic event-time correlation canonical preflight"
echo "started=$(date -Is)"
echo "frozen_sha=$FROZEN_SHA"
echo "verified_integration_base=$VERIFIED_BASE_SHA"
echo "origin_main_at_preflight_expected=$EXPECTED_ORIGIN_MAIN"
echo "worktree=$(pwd)"
echo "branch=$(git branch --show-current)"
echo "canonical_command=scripts/ci/build-lane.sh --dir $LANE --lbug-native $LBUG -- env CARGO_BUILD_JOBS=2 CARGO_PROFILE=ci GATE_BASE=origin/main PLAYWRIGHT_BROWSERS_PATH=$PLAYWRIGHT_BROWSERS_PATH scripts/ci/gates.sh l0 l1 l2 l3"
echo

echo "required identity/base"
check frozen_sha_is_exact test "$(git rev-parse HEAD)" = "$FROZEN_SHA"
check pushed_branch_sha_is_exact test "$(git ls-remote origin refs/heads/$BRANCH | awk '{print $1}')" = "$FROZEN_SHA"
check frozen_checkout_is_detached_or_task_branch bash -c 'b="$(git branch --show-current)"; test -z "$b" || test "$b" = "feat/bn013-deterministic-event-time-correlation"'
check merge_base_is_verified_base test "$(git merge-base origin/main HEAD)" = "$VERIFIED_BASE_SHA"
check origin_main_is_expected test "$(git rev-parse origin/main)" = "$EXPECTED_ORIGIN_MAIN"
check verified_base_is_ancestor_of_origin_main git merge-base --is-ancestor "$VERIFIED_BASE_SHA" origin/main
check base_has_not_advanced test "$(git rev-parse origin/main)" = "$VERIFIED_BASE_SHA"
check tracked_tree_clean bash -c 'git diff --quiet && git diff --cached --quiet'
check branch_diff_is_nonempty bash -c 'test -n "$(git merge-base origin/main HEAD)" && test -n "$(git diff --name-only $(git merge-base origin/main HEAD)...HEAD)"'
echo

echo "trusted lane and toolchain"
check build_lane_wrapper_executable test -x scripts/ci/build-lane.sh
check gates_script_executable test -x scripts/ci/gates.sh
check shared_lane_directory_present test -d "$LANE"
check lbug_native_manifest_present test -f "$LBUG/manifest.json"
check lbug_native_bundle_verified bash scripts/ci/lbug-native-prepare.sh --verify "$LBUG"
check sccache_binary_available command -v sccache
check sccache_server_responds sccache --show-stats
check mold_linker_available command -v mold
check cargo_available cargo --version
check rustc_available rustc -Vv
echo

echo "cargo configuration"
echo "cargo_config_jobs=$(sed -n 's/^jobs = //p' .cargo/config.toml | head -1)"
echo 'cargo_config_rustc_wrapper="sccache"'
echo "cargo_profile=ci"
echo "CARGO_BUILD_JOBS=2"
check rustc_wrapper_is_sccache grep -q 'rustc-wrapper = "sccache"' .cargo/config.toml
check mold_rustflag_configured grep -q -- '-fuse-ld=mold' .cargo/config.toml
echo

echo "single heavyweight cargo ownership"
check lane_lock_currently_available flock -n "$LANE/.lane.lock" -c true
echo

echo "python and browser dependencies"
check python_available python3 --version
check virtualenv_python_present test -x .venv/bin/python
check pytest_importable .venv/bin/python -m pytest --version
check python_sdk_importable bash -c 'cd python && ../.venv/bin/python -c "import bonsai_sdk; print(\"bonsai_sdk import OK\")"'
check node_available node --version
check npm_available npm --version
check playwright_driver_present test -x tests/ui_driver/node_modules/.bin/playwright
check playwright_chromium_resolves bash -c 'cd tests/ui_driver && node --input-type=module -e "import { chromium } from \"@playwright/test\"; console.log(chromium.executablePath())"'
check playwright_chromium_executable test -x "$PLAYWRIGHT_BROWSERS_PATH/chromium-1254/chrome-linux64/chrome"
echo

echo "host resources"
df -h . "$LANE" | sed -n '1,4p'
free -h | sed -n '1,3p'
mem_available_kib=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
disk_available_kib=$(df --output=avail -k . | tail -1 | tr -d ' ')
echo "mem_available_kib=$mem_available_kib"
echo "disk_available_kib=$disk_available_kib"
check memory_headroom_at_least_8gib test "$mem_available_kib" -ge 8388608
check disk_headroom_at_least_20gib test "$disk_available_kib" -ge 20971520
echo

echo "sccache_stats_before_canonical"
sccache --show-stats || true
echo
echo "preflight_failures=$failures"
if [ "$failures" -eq 0 ]; then
  echo "preflight_result=PASS"
else
  echo "preflight_result=FAIL"
fi
exit "$failures"
