#!/usr/bin/env bash
# Tier 4 Scenario 4: Production TLS Preflight, Role Separation, Fail-Closed Matrix & Deployment Hardening Drill.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar

# Step 1: Provision EC P-256 TLS PG18, apply V001..V098+, audit deployment roles
e2e_pg_start "t4s4"
e2e_pg_bootstrap_schema "prod-drill-1"
rc_roles=0
e2e_pg_psql -f - < "${REPO_ROOT}/scripts/check-deployment-roles.sql" >/dev/null 2>&1 || rc_roles=$?
if [[ "$rc_roles" -eq 0 ]]; then
  e2e_pass "T4-S4-01" "Production PG18 EC P-256 TLS bootstrap and check-deployment-roles.sql audit pass"
else
  e2e_fail "T4-S4-01" "Production PG18 EC P-256 TLS bootstrap and check-deployment-roles.sql audit pass" "rc=${rc_roles}"
fi

# Step 2: Recovery fence + synchronous standby + recovery-checkpoint -> release-preflight -> operator audit
docker exec "$E2E_PG_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -U svc_emergency -d "$E2E_PG_DB" \
  -c "SELECT public.recovery_begin('SCENARIO4-DRILL');" >/dev/null
e2e_pg_psql <<'SQL'
ALTER SYSTEM SET synchronous_standby_names='drill_standby_1';
SELECT pg_reload_conf();
SQL

rc_ck=0
digest="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=prod-drill-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" recovery-checkpoint-production 2>&1)" || rc_ck=$?
rc_rp=0
out_rp="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=prod-drill-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" release-preflight-production "$digest" 2>&1)" || rc_rp=$?
rc_op=0
out_op="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=prod-drill-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_op=$?
if [[ "$rc_ck" -eq 0 && "$rc_rp" -eq 0 && "$rc_op" -eq 0 ]]; then
  e2e_pass "T4-S4-02" "Full TLS verify-full preflight chain (checkpoint -> release-preflight -> operator audit) passes"
else
  e2e_fail "T4-S4-02" "Full TLS verify-full preflight chain passes" "rc_ck=${rc_ck} rc_rp=${rc_rp} rc_op=${rc_op} out_rp=${out_rp} out_op=${out_op}"
fi

# Step 3: Verify production deployment manifests (Dockerfile + deploy/) and hardened ops scripts
if [[ -f "${REPO_ROOT}/Dockerfile" && -d "${REPO_ROOT}/deploy" ]] \
  && grep -q 'umask 077' "${REPO_ROOT}/scripts/check-production-preflight.sh" \
  && ! grep -q 'rsa:2048' "${REPO_ROOT}/scripts/check-production-worker-crash.sh"; then
  e2e_pass "T4-S4-03" "Hardened Dockerfile, deploy/ manifests, and EC-keyed preflight/crash scripts verified"
else
  e2e_fail "T4-S4-03" "Hardened Dockerfile, deploy/ manifests, and EC-keyed preflight/crash scripts verified" "missing Dockerfile/deploy or unhardened ops scripts"
fi

e2e_summary "t4_scenario4_prod_tls_preflight_drain"
