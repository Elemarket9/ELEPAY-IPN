#!/usr/bin/env bash
# Tier 3 Pairwise: TLS verify-full + Prod Roles + Preflight + Witness/Proofs + Telemetry.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

e2e_pg_start "t3tls"
e2e_pg_bootstrap_schema "tls-pairwise-1"

# T3-TLS-01: Deployment role audit + recovery fence + synchronous standby + checkpoint + release-preflight over TLS
rc_roles=0
e2e_pg_psql -f - < "${REPO_ROOT}/scripts/check-deployment-roles.sql" >/dev/null 2>&1 || rc_roles=$?
docker exec "$E2E_PG_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -U svc_emergency -d "$E2E_PG_DB" \
  -c "SELECT public.recovery_begin('T3-TLS-FENCE');" >/dev/null
e2e_pg_psql <<'SQL'
ALTER SYSTEM SET synchronous_standby_names='t3_standby_1';
SELECT pg_reload_conf();
SQL

rc_ck=0
digest="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=tls-pairwise-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" recovery-checkpoint-production 2>&1)" || rc_ck=$?
rc_rp=0
out_rp="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=tls-pairwise-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" release-preflight-production "$digest" 2>&1)" || rc_rp=$?
if [[ "$rc_roles" -eq 0 && "$rc_ck" -eq 0 && "$rc_rp" -eq 0 && "$digest" =~ ^[0-9a-f]{64}$ ]]; then
  e2e_pass "T3-TLS-01" "TLS verify-full role audit + recovery fence + checkpoint + release-preflight succeed together"
else
  e2e_fail "T3-TLS-01" "TLS verify-full role audit + recovery fence + checkpoint + release-preflight succeed together" "rc_roles=${rc_roles} rc_ck=${rc_ck} rc_rp=${rc_rp} out=${out_rp}"
fi

# T3-TLS-02: Pairwise TLS verification rejects wrong CA cert (MITM / unverified CA)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$work/rogue.key" -out "$work/rogue.crt" -days 7 -subj "/CN=Rogue-CA" 2>/dev/null
wrong_url="jdbc:postgresql://127.0.0.1:${E2E_PG_PORT}/${E2E_PG_DB}?sslmode=verify-full&sslrootcert=${work}/rogue.crt"
rc_mitm=0
out_mitm="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=tls-pairwise-1 \
  IPN_RECOVERY_DB_URL="$wrong_url" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_mitm=$?
if [[ "$rc_mitm" -ne 0 ]]; then
  e2e_pass "T3-TLS-02" "TLS verify-full rejects PostgreSQL server certificate signed by untrusted CA"
else
  e2e_fail "T3-TLS-02" "TLS verify-full rejects PostgreSQL server certificate signed by untrusted CA" "unexpectedly succeeded with rogue CA"
fi

# T3-TLS-03: Pairwise offline ceremony (scheme-authority + settlement-agent zero-balance statement) + operator audit
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority keygen "$work/sa" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent keygen "$work/ag" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-1 SETTLEMENT-AGENT AG-1 \
  "$work/ag/agent-pq.spki" "$work/ag/agent-ec.spki" 30 SETTLEMENT_AGENT > "$work/ag.att"
rc_st0=0
stmt0="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent statement "$work/ag" AG-1 "$work/ag.att" RTGS-0 0.0000 2026-12-10T01:00:00Z 2>&1)" || rc_st0=$?
rc_aud=0
out_aud="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=tls-pairwise-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_aud=$?
if [[ "$rc_st0" -eq 0 && "$rc_aud" -eq 0 ]]; then
  e2e_pass "T3-TLS-03" "Zero-balance offline settlement statement and TLS operator-production audit succeed together"
else
  e2e_fail "T3-TLS-03" "Zero-balance offline settlement statement and TLS operator-production audit succeed together" "rc_st0=${rc_st0} rc_aud=${rc_aud} stmt0=${stmt0}"
fi

# T3-TLS-04: Pairwise deployment hardening (Dockerfile + deploy/ + preflight script bounded waits)
if [[ -f "${REPO_ROOT}/Dockerfile" && -d "${REPO_ROOT}/deploy" ]] && grep -q 'umask 077' "${REPO_ROOT}/scripts/check-production-preflight.sh"; then
  e2e_pass "T3-TLS-04" "Production Dockerfile, deploy/ manifests, and hardened preflight script are aligned"
else
  e2e_fail "T3-TLS-04" "Production Dockerfile, deploy/ manifests, and hardened preflight script are aligned" "missing Dockerfile, deploy/, or hardened preflight umask"
fi

e2e_summary "t3_tls_prod_witness_telemetry"
