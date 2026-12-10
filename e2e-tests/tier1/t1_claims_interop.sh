#!/usr/bin/env bash
# Tier 1: Production Claims Services, Cross-Scheme Interop & Operations/Clearing (Features #9, #13).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar

# T1-CLM-01: All 7 claims production roles registered and enforce IPN_ENV=production
claims_roles=(
  platform-claims-production
  platform-status-production
  platform-fx-production
  platform-webhook-production
  claim-gateway-production
  claim-clearing-production
  sponsor-funding-production
)
bad_roles=()
for r in "${claims_roles[@]}"; do
  rc=0
  out="$(env IPN_ENV=development "${IPN_RUN[@]}" "$r" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out"; then
    bad_roles+=("${r}(rc=${rc})")
  fi
done
if [[ "${#bad_roles[@]}" -eq 0 ]]; then
  e2e_pass "T1-CLM-01" "All 7 claims production roles enforce IPN_ENV=production fail-closed"
else
  e2e_fail "T1-CLM-01" "All 7 claims production roles enforce IPN_ENV=production fail-closed" "failures=${bad_roles[*]}"
fi

# T1-CLM-02: Claims production services reject plaintext DB URL (missing sslmode=verify-full)
rc_db=0
out_db="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-clm \
  IPN_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused \
  "${IPN_RUN[@]}" platform-claims-production 2>&1)" || rc_db=$?
if [[ "$rc_db" -ne 0 ]] && grep -Eqi 'sslmode=verify-full|IPN_DB_URL|IPN_PLATFORM_CLAIMS' <<<"$out_db"; then
  e2e_pass "T1-CLM-02" "platform-claims-production refuses non-TLS DB configuration in production"
else
  e2e_fail "T1-CLM-02" "platform-claims-production refuses non-TLS DB configuration in production" "rc=${rc_db} out=${out_db}"
fi

# T1-CLM-03: governance-connector-production enforces prod mode and Settings.validate() enforces IPN_HTTP_SHUTDOWN_DRAIN_SECONDS bounds
rc_gc=0
out_gc="$(env IPN_ENV=development "${IPN_RUN[@]}" governance-connector-production 2>&1)" || rc_gc=$?
rc_dr_bad=0
out_dr_bad="$(env IPN_ENV=development IPN_HTTP_SHUTDOWN_DRAIN_SECONDS=999 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_dr_bad=$?
rc_dr_ok=0
out_dr_ok="$(env IPN_ENV=development IPN_HTTP_SHUTDOWN_DRAIN_SECONDS=10 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_dr_ok=$?
if [[ "$rc_gc" -ne 0 ]] && grep -q 'IPN_ENV' <<<"$out_gc" \
  && [[ "$rc_dr_bad" -ne 0 ]] && grep -q 'IPN_HTTP_SHUTDOWN_DRAIN_SECONDS' <<<"$out_dr_bad" \
  && [[ "$rc_dr_ok" -eq 2 ]] && grep -q 'Usage:' <<<"$out_dr_ok"; then
  e2e_pass "T1-CLM-03" "governance-connector-production enforces prod mode and Settings.validate() enforces IPN_HTTP_SHUTDOWN_DRAIN_SECONDS"
else
  e2e_fail "T1-CLM-03" "governance-connector-production enforces prod mode and Settings.validate() enforces IPN_HTTP_SHUTDOWN_DRAIN_SECONDS" "rc_gc=${rc_gc} rc_dr_bad=${rc_dr_bad} rc_dr_ok=${rc_dr_ok}"
fi

# T1-CLM-04: Live PG18 schema includes cross-scheme claim interop (LOCAL_NONCREDIT / FX execution)
e2e_pg_start "t1clm"
e2e_pg_bootstrap_schema "e2e-clm-net"
claim_funcs="$(e2e_pg_psql -t -A -c "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND (proname LIKE '%claim%' OR proname LIKE '%fx%') ORDER BY proname;" 2>&1 || true)"
if grep -qi 'claim' <<<"$claim_funcs" && grep -qi 'fx' <<<"$claim_funcs"; then
  e2e_pass "T1-CLM-04" "Live PG18 schema provisions claim and FX execution SQL surface"
else
  e2e_fail "T1-CLM-04" "Live PG18 schema provisions claim and FX execution SQL surface" "claim_funcs empty or missing fx"
fi

# T1-CLM-05: sponsor-funding-production rejects loopback/wildcard bind.host and accepts IPv6 ULA & CGNAT private binds
work_clm="$(e2e_mktemp_dir)"
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority keygen "$work_clm/sa" >/dev/null 2>&1
sponsor_pin="$(printf '%064d' 0)"
sf_failures=()

for bad_host in 127.0.0.1 0.0.0.0; do
  cfg="$work_clm/sf-${bad_host}.properties"
  (
    umask 077
    cat >"$cfg" <<EOF
sponsor.id=SPONSOR-E2E
sponsor.certificate.sha256=${sponsor_pin}
anchor.key.id=AUTH-K1
anchor.pq.file=${work_clm}/sa/authority-pq.spki
anchor.ec.file=${work_clm}/sa/authority-ec.spki
bind.host=${bad_host}
EOF
    chmod 600 "$cfg"
  )
  rc_sf=0
  out_sf="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
    IPN_ENV=production IPN_NETWORK_ID=e2e-clm-net \
    IPN_AUTHORITY_DB_URL="$E2E_PG_URL_BASE" IPN_AUTHORITY_DB_USER=svc_authority IPN_AUTHORITY_DB_PASSWORD_FILE="$E2E_PG_WORK/authority.pw" \
    "${IPN_RUN[@]}" sponsor-funding-production "$cfg" 2>&1)" || rc_sf=$?
  if [[ "$rc_sf" -eq 0 ]] || ! grep -q 'explicit private interface required' <<<"$out_sf"; then
    sf_failures+=("bad=${bad_host}(rc=${rc_sf})")
  fi
done

for good_host in "fd00:1234::1" "100.64.0.1"; do
  cfg="$work_clm/sf-${good_host//:/_}.properties"
  (
    umask 077
    cat >"$cfg" <<EOF
sponsor.id=SPONSOR-E2E
sponsor.certificate.sha256=${sponsor_pin}
anchor.key.id=AUTH-K1
anchor.pq.file=${work_clm}/sa/authority-pq.spki
anchor.ec.file=${work_clm}/sa/authority-ec.spki
bind.host=${good_host}
EOF
    chmod 600 "$cfg"
  )
  rc_sf=0
  out_sf="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
    IPN_ENV=production IPN_NETWORK_ID=e2e-clm-net \
    IPN_AUTHORITY_DB_URL="$E2E_PG_URL_BASE" IPN_AUTHORITY_DB_USER=svc_authority IPN_AUTHORITY_DB_PASSWORD_FILE="$E2E_PG_WORK/authority.pw" \
    "${IPN_RUN[@]}" sponsor-funding-production "$cfg" 2>&1)" || rc_sf=$?
  if [[ "$rc_sf" -eq 0 ]] || grep -q 'explicit private interface required' <<<"$out_sf" || ! grep -q 'missing configuration bind.port' <<<"$out_sf"; then
    sf_failures+=("good=${good_host}(rc=${rc_sf},out=${out_sf:0:120})")
  fi
done

if [[ "${#sf_failures[@]}" -eq 0 ]]; then
  e2e_pass "T1-CLM-05" "sponsor-funding-production rejects loopback/wildcard and accepts IPv6 ULA & CGNAT binds"
else
  e2e_fail "T1-CLM-05" "sponsor-funding-production rejects loopback/wildcard and accepts IPv6 ULA & CGNAT binds" "${sf_failures[*]}"
fi

# T1-CLM-06: Claims worker/batch/identity settings enforced by live Settings.validate()
clm_cfg_failures=()
for pair in "IPN_CLAIM_PLATFORM_MAX_BATCH_ITEMS=99999" "IPN_CLAIM_GATEWAY_BATCH=99999" "IPN_IDENTITY_ID_PATTERN=[unclosed"; do
  key="${pair%%=*}"
  val="${pair#*=}"
  rc_c=0
  out_c="$(env IPN_ENV=development "${key}=${val}" "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_c=$?
  if [[ "$rc_c" -eq 0 ]] || ! grep -q "$key" <<<"$out_c"; then
    clm_cfg_failures+=("${key}(rc=${rc_c})")
  fi
done
if [[ "${#clm_cfg_failures[@]}" -eq 0 ]]; then
  e2e_pass "T1-CLM-06" "Settings.validate() enforces bounds on claims batch and identity pattern settings"
else
  e2e_fail "T1-CLM-06" "Settings.validate() enforces bounds on claims batch and identity pattern settings" "failures=${clm_cfg_failures[*]}"
fi

e2e_summary "t1_claims_interop"
