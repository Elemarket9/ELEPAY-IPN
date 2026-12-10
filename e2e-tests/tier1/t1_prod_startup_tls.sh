#!/usr/bin/env bash
# Tier 1: Fail-Closed Production Startup & TLS verify-full Enforcement (Features #12, #17).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar

# Discover all *-production roles from the CLI usage output (pure opaque-box)
usage_out="$("${IPN_RUN[@]}" 2>&1 || true)"
mapfile -t PROD_ROLES < <(printf '%s\n' "$usage_out" | grep -oE '[a-z0-9-]+-production' | sort -u)

# T1-PRD-01: All 29 *-production roles refuse IPN_ENV=development
bad_dev=()
for role in "${PROD_ROLES[@]}"; do
  rc=0
  out="$(env IPN_ENV=development IPN_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused "${IPN_RUN[@]}" "$role" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out"; then
    bad_dev+=("${role}(rc=${rc})")
  fi
done
if [[ "${#PROD_ROLES[@]}" -ge 29 && "${#bad_dev[@]}" -eq 0 ]]; then
  e2e_pass "T1-PRD-01" "All ${#PROD_ROLES[@]} *-production roles fail closed under IPN_ENV=development"
else
  e2e_fail "T1-PRD-01" "All *-production roles fail closed under IPN_ENV=development" "count=${#PROD_ROLES[@]} failures=${bad_dev[*]:-none}"
fi

# T1-PRD-02: All 29 *-production roles + witness refuse software key IPN_RESPONSE_PQ_PKCS8 in production
bad_key=()
for role in "${PROD_ROLES[@]}" witness; do
  rc=0
  out="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-net IPN_RESPONSE_PQ_PKCS8=/nonexistent/dev.pk8 \
    IPN_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused?sslmode=verify-full \
    "${IPN_RUN[@]}" "$role" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -q 'IPN_RESPONSE_PQ_PKCS8' <<<"$out"; then
    bad_key+=("${role}(rc=${rc})")
  fi
done
if [[ "${#bad_key[@]}" -eq 0 ]]; then
  e2e_pass "T1-PRD-02" "All ${#PROD_ROLES[@]} *-production roles + witness reject software keys in production"
else
  e2e_fail "T1-PRD-02" "All *-production roles + witness reject software keys in production" "failures=${bad_key[*]}"
fi

# T1-PRD-03: Development-only roles refuse IPN_ENV=production
bad_prod=()
for role in clearing finality authority gateway; do
  rc=0
  out="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-net "${IPN_RUN[@]}" "$role" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out"; then
    bad_prod+=("${role}(rc=${rc})")
  fi
done
if [[ "${#bad_prod[@]}" -eq 0 ]]; then
  e2e_pass "T1-PRD-03" "Development-only roles (clearing, finality, authority, gateway) refuse IPN_ENV=production"
else
  e2e_fail "T1-PRD-03" "Development-only roles refuse IPN_ENV=production" "failures=${bad_prod[*]}"
fi

# T1-PRD-04: gateway-production refuses plaintext DB URL (no sslmode=verify-full) in production
rc_gw=0
out_gw="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-net IPN_GATEWAY_BIND=10.0.0.5:8443 \
  IPN_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused \
  "${IPN_RUN[@]}" gateway-production BANK-A 2>&1)" || rc_gw=$?
if [[ "$rc_gw" -ne 0 ]] && grep -q 'IPN_DB_URL' <<<"$out_gw"; then
  e2e_pass "T1-PRD-04" "gateway-production rejects DB URL without sslmode=verify-full"
else
  e2e_fail "T1-PRD-04" "gateway-production rejects DB URL without sslmode=verify-full" "rc=${rc_gw} out=${out_gw}"
fi

# T1-PRD-05: authority-production requires explicit scheme trust anchor before DB access
rc_auth=0
out_auth="$(env -u IPN_AUTHORITY_ANCHOR_KEY_ID -u IPN_AUTHORITY_ANCHOR_PQ -u IPN_AUTHORITY_ANCHOR_EC \
  IPN_ENV=production IPN_NETWORK_ID=e2e-net \
  IPN_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused?sslmode=verify-full \
  IPN_OWNER_URL=jdbc:postgresql://127.0.0.1/e2e_unused?sslmode=verify-full \
  "${IPN_RUN[@]}" authority-production 2>&1)" || rc_auth=$?
if [[ "$rc_auth" -ne 0 ]] && grep -q 'IPN_AUTHORITY_ANCHOR_KEY_ID' <<<"$out_auth"; then
  e2e_pass "T1-PRD-05" "authority-production enforces explicit trust anchor before DB access"
else
  e2e_fail "T1-PRD-05" "authority-production enforces explicit trust anchor before DB access" "rc=${rc_auth} out=${out_auth}"
fi

# T1-PRD-06: Live PG18 TLS verify-full preflight: recovery-checkpoint -> release-preflight -> operator-production audit
e2e_pg_start "t1prd"
e2e_pg_bootstrap_schema "e2e-prd-net"
docker exec "$E2E_PG_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -U svc_emergency -d "$E2E_PG_DB" \
  -c "SELECT public.recovery_begin('E2E-PREFLIGHT-FENCE');" >/dev/null
e2e_pg_psql <<'SQL'
ALTER SYSTEM SET synchronous_standby_names='e2e_standby_1';
SELECT pg_reload_conf();
SQL

rc_ckpt=0
digest="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=e2e-prd-net \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" recovery-checkpoint-production 2>&1)" || rc_ckpt=$?

if [[ "$rc_ckpt" -eq 0 && "$digest" =~ ^[0-9a-f]{64}$ ]]; then
  rc_rel=0
  out_rel="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
    IPN_ENV=production IPN_NETWORK_ID=e2e-prd-net \
    IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
    "${IPN_RUN[@]}" release-preflight-production "$digest" 2>&1)" || rc_rel=$?
  rc_aud=0
  out_aud="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
    IPN_ENV=production IPN_NETWORK_ID=e2e-prd-net \
    IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
    "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_aud=$?
  if [[ "$rc_rel" -eq 0 && "$rc_aud" -eq 0 ]]; then
    e2e_pass "T1-PRD-06" "Live PG18 TLS verify-full checkpoint, release-preflight, and operator audit succeed"
  else
    e2e_fail "T1-PRD-06" "Live PG18 TLS verify-full checkpoint, release-preflight, and operator audit succeed" "rc_rel=${rc_rel} rc_aud=${rc_aud} out_rel=${out_rel} out_aud=${out_aud}"
  fi
else
  e2e_fail "T1-PRD-06" "Live PG18 TLS verify-full checkpoint, release-preflight, and operator audit succeed" "rc_ckpt=${rc_ckpt} digest=${digest}"
fi

e2e_summary "t1_prod_startup_tls"
