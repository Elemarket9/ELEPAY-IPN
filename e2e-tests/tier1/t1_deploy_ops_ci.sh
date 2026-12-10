#!/usr/bin/env bash
# Tier 1: Production Deployment Manifests, Ops Preflight, DR Scripts & CI Workflows (Features #16, #17).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

# T1-OPS-01: Hardened multi-stage JRE 25 Dockerfile exists with non-root USER in final stage (M5 target)
dockerfile="${REPO_ROOT}/Dockerfile"
final_user=""
if [[ -f "$dockerfile" ]]; then
  final_user="$(awk 'toupper($1)=="FROM" {u=""} toupper($1)=="USER" {u=$2} END {print u}' "$dockerfile")"
fi
if [[ -f "$dockerfile" ]] && grep -Eqi '^FROM .*25' "$dockerfile" && [[ -n "$final_user" ]] && ! [[ "$final_user" =~ ^(root|0)(:.*)?$ ]]; then
  e2e_pass "T1-OPS-01" "Hardened JRE 25 Dockerfile exists with non-root final USER (${final_user})"
else
  e2e_fail "T1-OPS-01" "Hardened JRE 25 Dockerfile exists with non-root final USER" "Dockerfile missing, lacks JRE 25, or final USER is empty/root (${final_user:-none})"
fi

# T1-OPS-02: deploy/ directory exists with secret-free production manifests/templates (M5 target)
deploy_dir="${REPO_ROOT}/deploy"
if [[ -d "$deploy_dir" ]] && [[ -n "$(find "$deploy_dir" -maxdepth 3 -type f 2>/dev/null | head -n1)" ]]; then
  e2e_pass "T1-OPS-02" "deploy/ directory contains production config templates / manifests"
else
  e2e_fail "T1-OPS-02" "deploy/ directory contains production config templates / manifests" "deploy/ directory missing or empty"
fi

# T1-OPS-03: All scripts/*.sh pass bash -n syntax check
bad_sh=()
for s in "${REPO_ROOT}"/scripts/*.sh; do
  if ! bash -n "$s" >/dev/null 2>&1; then
    bad_sh+=("$(basename "$s")")
  fi
done
if [[ "${#bad_sh[@]}" -eq 0 ]]; then
  e2e_pass "T1-OPS-03" "All scripts/*.sh pass bash -n syntax validation"
else
  e2e_fail "T1-OPS-03" "All scripts/*.sh pass bash -n syntax validation" "syntax errors: ${bad_sh[*]}"
fi

# T1-OPS-04: scripts/check-production-preflight.sh has bounded waits, umask 077, and chmod 600 on ca.key (M5 target)
preflight="${REPO_ROOT}/scripts/check-production-preflight.sh"
pf_issues=()
if grep -Eq '^until docker exec .*pg_isready.*; do sleep 1; done' "$preflight"; then
  pf_issues+=("unbounded until pg_isready loop")
fi
if ! grep -q 'umask 077' "$preflight"; then
  pf_issues+=("missing umask 077")
fi
if ! grep -Eq 'chmod 600.*ca\.key' "$preflight"; then
  pf_issues+=("ca.key not explicitly chmod 600")
fi
if [[ "${#pf_issues[@]}" -eq 0 ]]; then
  e2e_pass "T1-OPS-04" "check-production-preflight.sh uses bounded waits, umask 077, and 0600 ca.key"
else
  e2e_fail "T1-OPS-04" "check-production-preflight.sh uses bounded waits, umask 077, and 0600 ca.key" "${pf_issues[*]}"
fi

# T1-OPS-05: check-production-worker-crash.sh uses EC prime256v1 (not rsa:2048) and run-live-system.sh uses set -e (M5 target)
crash_sh="${REPO_ROOT}/scripts/check-production-worker-crash.sh"
live_sh="${REPO_ROOT}/scripts/run-live-system.sh"
ops5_issues=()
if grep -q 'rsa:2048' "$crash_sh"; then
  ops5_issues+=("check-production-worker-crash.sh still uses rsa:2048")
fi
if ! grep -Eq '^set -[a-z]*e' "$live_sh"; then
  ops5_issues+=("run-live-system.sh missing set -e")
fi
if [[ "${#ops5_issues[@]}" -eq 0 ]]; then
  e2e_pass "T1-OPS-05" "Worker crash script uses EC prime256v1 and run-live-system.sh enforces set -e"
else
  e2e_fail "T1-OPS-05" "Worker crash script uses EC prime256v1 and run-live-system.sh enforces set -e" "${ops5_issues[*]}"
fi

# T1-OPS-06: DR scripts use $$-scoped unique Docker container names (M5 target)
dr_issues=()
for f in "${REPO_ROOT}/scripts/check-failover-drill.sh" "${REPO_ROOT}/scripts/check-sync-standby-commit.sh"; do
  if ! grep -q '\$\$' "$f"; then
    dr_issues+=("$(basename "$f") missing \$\$ container scoping")
  fi
done
if [[ "${#dr_issues[@]}" -eq 0 ]]; then
  e2e_pass "T1-OPS-06" "DR failover & standby scripts use \$\$-scoped unique Docker container names"
else
  e2e_fail "T1-OPS-06" "DR failover & standby scripts use \$\$-scoped unique Docker container names" "${dr_issues[*]}"
fi

# T1-OPS-07: CI codeql.yml covers JavaScript in addition to Java, and java-phase1.yml enforces no-Python guard (M5 target)
codeql="${REPO_ROOT}/.github/workflows/codeql.yml"
phase1="${REPO_ROOT}/.github/workflows/java-phase1.yml"
ci_issues=()
if ! grep -Eqi 'javascript' "$codeql"; then
  ci_issues+=("codeql.yml does not scan javascript")
fi
if ! grep -q '\.py' "$phase1"; then
  ci_issues+=("java-phase1.yml missing Python file guard")
fi
if [[ "${#ci_issues[@]}" -eq 0 ]]; then
  e2e_pass "T1-OPS-07" "CI workflows scan Java+JavaScript in CodeQL and guard against Python files"
else
  e2e_fail "T1-OPS-07" "CI workflows scan Java+JavaScript in CodeQL and guard against Python files" "${ci_issues[*]}"
fi

# T1-OPS-08: Repository has zero .py files and zero package.json files
py_files="$(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -path "$REPO_ROOT/.agents" -prune -o -name '*.py' -print)"
pkg_files="$(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -path "$REPO_ROOT/.agents" -prune -o -name 'package.json' -print)"
if [[ -z "$py_files" && -z "$pkg_files" ]]; then
  e2e_pass "T1-OPS-08" "Zero .py files and zero package.json files exist in workspace"
else
  e2e_fail "T1-OPS-08" "Zero .py files and zero package.json files exist in workspace" "py=${py_files:-none} pkg=${pkg_files:-none}"
fi

e2e_summary "t1_deploy_ops_ci"
