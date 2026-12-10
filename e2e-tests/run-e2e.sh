#!/usr/bin/env bash
# Top-level opaque-box E2E test runner for Elemarket9/ELEPAY-IPN.
# Usage: ./e2e-tests/run-e2e.sh [tier1|tier2|tier3|tier4|all]
# Exit codes: 0 = all executed tests passed, 1 = >=1 test failed, 2 = invalid CLI usage.

set -euo pipefail

export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="${JAVA_HOME}/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IPN_JAR="${REPO_ROOT}/ipn-app/target/ipn-app.jar"

usage() {
  echo "Usage: $0 <tier1|tier2|tier3|tier4|all>" >&2
  exit 2
}

if [[ "$#" -ne 1 ]]; then
  usage
fi

TARGET="$1"
case "$TARGET" in
  tier1|tier2|tier3|tier4|all) ;;
  *) usage ;;
esac

if [[ ! -f "$IPN_JAR" || "${IPN_E2E_REBUILD:-0}" == "1" ]]; then
  echo "=== Building ipn-app/target/ipn-app.jar (JDK 25) ==="
  (cd "$REPO_ROOT" && mvn -B -q -DskipTests package)
fi

TOTAL_PASS=0
TOTAL_FAIL=0
SUITE_CRASHES=0
ACTIVE_CHILD_PID=""
RUN_TMP_DIR="$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/ipn-e2e-runner-$$-XXXXXX")"
_RUNNER_CLEANED=0

_runner_cleanup() {
  if [[ "$_RUNNER_CLEANED" -eq 1 ]]; then
    return 0
  fi
  _RUNNER_CLEANED=1
  if [[ -n "${ACTIVE_CHILD_PID:-}" ]] && kill -0 "$ACTIVE_CHILD_PID" 2>/dev/null; then
    kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
    wait "$ACTIVE_CHILD_PID" 2>/dev/null || true
  fi
  if [[ -n "${RUN_TMP_DIR:-}" && -d "$RUN_TMP_DIR" ]]; then
    rm -rf "$RUN_TMP_DIR"
  fi
}
trap _runner_cleanup EXIT
trap '_runner_cleanup; exit 130' INT
trap '_runner_cleanup; exit 143' TERM

run_suite() {
  local suite="$1"
  local rel="${suite#${REPO_ROOT}/}"
  echo ""
  echo ">>> Running ${rel}"
  local log_file="${RUN_TMP_DIR}/suite-${RANDOM}.log"
  local rc=0
  if [[ "$suite" == *.mjs ]]; then
    node "$suite" >"$log_file" 2>&1 &
  else
    bash "$suite" >"$log_file" 2>&1 &
  fi
  ACTIVE_CHILD_PID=$!
  wait "$ACTIVE_CHILD_PID" || rc=$?
  ACTIVE_CHILD_PID=""

  local out=""
  if [[ -f "$log_file" ]]; then
    out="$(cat "$log_file")"
    rm -f "$log_file"
  fi
  printf '%s\n' "$out"

  local p f
  p="$(printf '%s\n' "$out" | grep -c '^\[PASS\] ' || true)"
  f="$(printf '%s\n' "$out" | grep -c '^\[FAIL\] ' || true)"
  TOTAL_PASS=$((TOTAL_PASS + p))
  TOTAL_FAIL=$((TOTAL_FAIL + f))
  if [[ "$rc" -ne 0 && "$f" -eq 0 ]]; then
    SUITE_CRASHES=$((SUITE_CRASHES + 1))
    echo "[FAIL] SUITE-CRASH ${rel} — exited with code ${rc} without [FAIL] line"
    TOTAL_FAIL=$((TOTAL_FAIL + 1))
  fi
}

run_tier() {
  local tier="$1"
  echo "============================================================"
  echo "  RUNNING ${tier^^}"
  echo "============================================================"
  local suite
  for suite in "$SCRIPT_DIR/$tier"/*; do
    [[ -f "$suite" ]] || continue
    run_suite "$suite"
  done
}

case "$TARGET" in
  tier1|tier2|tier3|tier4)
    run_tier "$TARGET"
    ;;
  all)
    run_tier tier1
    run_tier tier2
    run_tier tier3
    run_tier tier4
    ;;
esac

echo ""
echo "============================================================"
printf 'E2E OVERALL (%s): PASS=%d FAIL=%d CRASHES=%d\n' "$TARGET" "$TOTAL_PASS" "$TOTAL_FAIL" "$SUITE_CRASHES"
echo "============================================================"

if [[ "$TOTAL_FAIL" -gt 0 || "$SUITE_CRASHES" -gt 0 || "$TOTAL_PASS" -eq 0 ]]; then
  exit 1
fi
exit 0
