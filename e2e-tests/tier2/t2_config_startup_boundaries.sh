#!/usr/bin/env bash
# Tier 2: Configuration & Startup Boundary Cases (T2-CFG-01..06).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# T2-CFG-01: Non-integer setting rejected by Settings.validate() naming the variable
rc=0
out="$(env IPN_ENV=development IPN_GATEWAY_WORKERS=not_a_number "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]] && grep -q 'IPN_GATEWAY_WORKERS' <<<"$out"; then
  e2e_pass "T2-CFG-01" "Non-integer IPN_GATEWAY_WORKERS rejected naming the variable"
else
  e2e_fail "T2-CFG-01" "Non-integer IPN_GATEWAY_WORKERS rejected naming the variable" "rc=${rc} out=${out}"
fi

# T2-CFG-02: Cross-setting invariant (validation timeout > connection timeout) rejected
rc=0
out="$(env IPN_ENV=development IPN_DB_POOL_CONNECTION_TIMEOUT_MS=2000 IPN_DB_POOL_VALIDATION_TIMEOUT_MS=3000 \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]] && grep -q 'IPN_DB_POOL_VALIDATION_TIMEOUT_MS' <<<"$out"; then
  e2e_pass "T2-CFG-02" "Cross-setting invariant validation_timeout >= connection_timeout rejected"
else
  e2e_fail "T2-CFG-02" "Cross-setting invariant validation_timeout >= connection_timeout rejected" "rc=${rc} out=${out}"
fi

# T2-CFG-03: Invalid IPN_ENV values (unset, Production, staging) all fail closed
bad_env=()
for spec in "" "Production" "staging"; do
  rc=0
  if [[ -z "$spec" ]]; then
    out="$(env -u IPN_ENV "${IPN_RUN[@]}" clearing-production 2>&1)" || rc=$?
  else
    out="$(env IPN_ENV="$spec" "${IPN_RUN[@]}" clearing-production 2>&1)" || rc=$?
  fi
  if [[ "$rc" -eq 0 ]]; then
    bad_env+=("${spec:-<unset>}")
  fi
done
if [[ "${#bad_env[@]}" -eq 0 ]]; then
  e2e_pass "T2-CFG-03" "Unset and non-canonical IPN_ENV values fail closed"
else
  e2e_fail "T2-CFG-03" "Unset and non-canonical IPN_ENV values fail closed" "accepted=${bad_env[*]}"
fi

# T2-CFG-04: World-readable (0644) password file rejected in IPN_ENV=production
printf '%s' 'disposable-secret' > "$work/world.pw"
chmod 644 "$work/world.pw"
rc=0
out="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=e2e-cfg \
  IPN_RECOVERY_DB_URL='jdbc:postgresql://127.0.0.1:5432/e2e_unused?sslmode=verify-full' \
  IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$work/world.pw" \
  "${IPN_RUN[@]}" recovery-checkpoint-production 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]] && grep -q 'IPN_RECOVERY_DB_PASSWORD_FILE' <<<"$out"; then
  e2e_pass "T2-CFG-04" "World-readable (0644) DB password file rejected in production"
else
  e2e_fail "T2-CFG-04" "World-readable (0644) DB password file rejected in production" "rc=${rc} out=${out}"
fi

# T2-CFG-05: Raw password env var (IPN_RECOVERY_DB_PASSWORD) rejected in IPN_ENV=production
chmod 600 "$work/world.pw"
rc=0
out="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=e2e-cfg \
  IPN_RECOVERY_DB_URL='jdbc:postgresql://127.0.0.1:5432/e2e_unused?sslmode=verify-full' \
  IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD=inline-secret \
  "${IPN_RUN[@]}" recovery-checkpoint-production 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]] && grep -q 'IPN_RECOVERY_DB_PASSWORD' <<<"$out"; then
  e2e_pass "T2-CFG-05" "Inline IPN_RECOVERY_DB_PASSWORD env var rejected in production"
else
  e2e_fail "T2-CFG-05" "Inline IPN_RECOVERY_DB_PASSWORD env var rejected in production" "rc=${rc} out=${out}"
fi

# T2-CFG-06: V001..V064 migrations are intact and unmodified (plan-cache freeze guard)
mig_dir="${REPO_ROOT}/ipn-schema/src/main/resources/db/migration"
v64_count="$(find "$mig_dir" -maxdepth 1 -name 'V0[0-5][0-9]*.sql' -o -name 'V06[0-4]*.sql' | wc -l)"
dirty_v64="$(git -C "$REPO_ROOT" status --porcelain -- 'ipn-schema/src/main/resources/db/migration/V0[0-5][0-9]*' 'ipn-schema/src/main/resources/db/migration/V06[0-4]*' 2>/dev/null || true)"
if [[ "$v64_count" -ge 60 && -z "$dirty_v64" ]]; then
  e2e_pass "T2-CFG-06" "V001..V064 migrations remain intact and unmodified"
else
  e2e_fail "T2-CFG-06" "V001..V064 migrations remain intact and unmodified" "count=${v64_count} dirty=${dirty_v64}"
fi

e2e_summary "t2_config_startup_boundaries"
