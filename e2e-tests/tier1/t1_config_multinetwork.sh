#!/usr/bin/env bash
# Tier 1: Centralized Settings & Multi-Network Profile + Forward Schema Parameterization (Features #1, #2).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar

# T1-CFG-01: CLI rejects unknown/missing role with exit 2 and prints role list
rc=0
out="$("${IPN_RUN[@]}" 2>&1)" || rc=$?
if [[ "$rc" -eq 2 ]] && grep -q 'iso8583-translate' <<<"$out" && grep -q 'portal-production' <<<"$out"; then
  e2e_pass "T1-CFG-01" "CLI exits 2 on missing role and advertises registered roles"
else
  e2e_fail "T1-CFG-01" "CLI exits 2 on missing role and advertises registered roles" "rc=${rc} out=${out}"
fi

# T1-CFG-02: docs/CONFIGURATION.md externalizes multi-network profile settings (currency, timezone, BizSvc, ID pattern)
cfg_doc="${REPO_ROOT}/docs/CONFIGURATION.md"
missing_keys=()
for pat in "IPN_ISO_BIZ_SVC" "CURRENCY|DOMESTIC_CURRENCY|SETTLEMENT_CURRENCY" "TIMEZONE|ZONE_ID" "NATIONAL_ID|IDENTITY_"; do
  if ! grep -Eq "$pat" "$cfg_doc"; then
    missing_keys+=("$pat")
  fi
done
if [[ "${#missing_keys[@]}" -eq 0 ]]; then
  e2e_pass "T1-CFG-02" "docs/CONFIGURATION.md documents multi-network profile settings"
else
  e2e_fail "T1-CFG-02" "docs/CONFIGURATION.md documents multi-network profile settings" "missing patterns: ${missing_keys[*]}"
fi

# T1-CFG-03: Settings.validate() accepts valid numeric overrides and rejects out-of-bounds values before role dispatch
rc_bad=0
out_bad="$(env IPN_ENV=development IPN_GATEWAY_WORKERS=99999 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_bad=$?
rc_ok=0
out_ok="$(env IPN_ENV=development IPN_GATEWAY_WORKERS=8 IPN_CLEARING_PAYMENT_BATCH=64 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_ok=$?
if [[ "$rc_bad" -ne 0 ]] && grep -q 'IPN_GATEWAY_WORKERS' <<<"$out_bad" && [[ "$rc_ok" -eq 2 ]] && grep -q 'Usage:' <<<"$out_ok"; then
  e2e_pass "T1-CFG-03" "Settings.validate() enforces bounds and accepts valid overrides before role dispatch"
else
  e2e_fail "T1-CFG-03" "Settings.validate() enforces bounds and accepts valid overrides before role dispatch" "rc_bad=${rc_bad} rc_ok=${rc_ok} out_bad=${out_bad}"
fi

# T1-CFG-04: Multi-network USD + IPN_CURRENCY_NUMERIC_CODE + Settings.validate() IPN_ISO_BIZ_SVC enforcement
work="$(e2e_mktemp_dir)"
usd_msg="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000015000 7=1210010203 11=123456 32=BANK-A 33=BANK-B \
  37=123456789012 41=TERM0001 48="E2E=E2E-USD-1;UETR=11111111-1111-4111-8111-111111111111;" \
  49=840 102=ACCT-SRC-1 103=ACCT-DST-1)"
printf '%s\n' "$usd_msg" > "$work/usd0200.txt"
rc_usd=0
out_usd="$(env IPN_ENV=development IPN_SETTLEMENT_CURRENCY=USD IPN_CURRENCY_NUMERIC_CODE=840 IPN_ISO_BIZ_SVC=elepay.ipn.usd.v1 IPN_SETTLEMENT_TIMEZONE=America/New_York \
  "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/usd0200.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_usd=$?
rc_dev_prod=0
out_dev_prod="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-usd IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_dev_prod=$?
rc_bad_svc=0
out_bad_svc="$(env IPN_ENV=development IPN_ISO_BIZ_SVC='bad biz svc!' \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_bad_svc=$?
if [[ "$rc_usd" -eq 0 ]] && grep -q 'Ccy="USD"' <<<"$out_usd" && ! grep -q 'GHS' <<<"$out_usd" \
  && [[ "$rc_dev_prod" -ne 0 ]] && grep -q 'must not contain .dev.' <<<"$out_dev_prod" \
  && [[ "$rc_bad_svc" -ne 0 ]] && grep -q 'IPN_ISO_BIZ_SVC' <<<"$out_bad_svc"; then
  e2e_pass "T1-CFG-04" "Multi-network USD translation and Settings.validate() IPN_ISO_BIZ_SVC rules enforced"
else
  e2e_fail "T1-CFG-04" "Multi-network USD translation and Settings.validate() IPN_ISO_BIZ_SVC rules enforced" "rc_usd=${rc_usd} rc_dev_prod=${rc_dev_prod} rc_bad_svc=${rc_bad_svc} out_usd=${out_usd}"
fi

# T1-CFG-05: Forward migration V099+ exists for schema parameterization (V001..V064 untouched)
v099_files=("$REPO_ROOT"/ipn-schema/src/main/resources/db/migration/V099*.sql "$REPO_ROOT"/ipn-schema/src/main/resources/db/migration/V1*.sql)
found_v099=0
for f in "${v099_files[@]}"; do
  if [[ -f "$f" ]]; then
    found_v099=1
    break
  fi
done
if [[ "$found_v099" -eq 1 ]]; then
  e2e_pass "T1-CFG-05" "Forward schema parameterization migration V099+ present"
else
  e2e_fail "T1-CFG-05" "Forward schema parameterization migration V099+ present" "no V099+ migration found under ipn-schema/src/main/resources/db/migration/"
fi

# T1-CFG-06: Live PG18 TLS bootstrap applies all migrations and passes check-deployment-roles.sql
e2e_pg_start "t1cfg"
e2e_pg_bootstrap_schema "e2e-cfg-net"
rc_roles=0
out_roles="$(e2e_pg_psql -f - < "${REPO_ROOT}/scripts/check-deployment-roles.sql" 2>&1)" || rc_roles=$?
if [[ "$rc_roles" -eq 0 ]]; then
  e2e_pass "T1-CFG-06" "All SQL migrations apply cleanly on PG18 TLS and pass check-deployment-roles.sql"
else
  e2e_fail "T1-CFG-06" "All SQL migrations apply cleanly on PG18 TLS and pass check-deployment-roles.sql" "rc=${rc_roles} out=${out_roles}"
fi

# T1-CFG-07: ipn_settings table contains parameterized freshness/currency/verification settings from V099+
settings_dump="$(e2e_pg_psql -t -A -c "SELECT key FROM public.ipn_settings ORDER BY key;" 2>&1 || true)"
if grep -Eqi 'freshness|verification_method|settlement_currency|domestic_currency|default_currency' <<<"$settings_dump"; then
  e2e_pass "T1-CFG-07" "ipn_settings table exposes parameterized multi-network/freshness keys"
else
  e2e_fail "T1-CFG-07" "ipn_settings table exposes parameterized multi-network/freshness keys" "no currency/freshness/verification_method keys found in ipn_settings"
fi

e2e_summary "t1_config_multinetwork"
