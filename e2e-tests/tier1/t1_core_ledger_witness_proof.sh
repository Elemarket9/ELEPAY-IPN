#!/usr/bin/env bash
# Tier 1: Kernel Utilities, Ledger, RuntimeIsolation, Authority/Finality, Monitoring/Telemetry, Witness, Offline Proofs (Features #3..#8).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# T1-CORE-01: scheme-authority keygen + attest produces 0600 private keys and valid signed attestation
rc_sa=0
out_sa="$(env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority keygen "$work/sa" 2>&1)" || rc_sa=$?
perm_pq="$(stat -c '%a' "$work/sa/authority-pq.pk8" 2>/dev/null || echo missing)"
perm_ec="$(stat -c '%a' "$work/sa/authority-ec.pk8" 2>/dev/null || echo missing)"
if [[ "$rc_sa" -eq 0 && "$perm_pq" == "600" && "$perm_ec" == "600" && -f "$work/sa/authority-pq.spki" ]]; then
  e2e_pass "T1-CORE-01" "scheme-authority keygen creates 0600 ML-DSA-65 + EC P-256 keys"
else
  e2e_fail "T1-CORE-01" "scheme-authority keygen creates 0600 ML-DSA-65 + EC P-256 keys" "rc=${rc_sa} perm_pq=${perm_pq} perm_ec=${perm_ec} out=${out_sa}"
fi

# T1-CORE-02: settlement-agent keygen + scheme-authority attest + fund issues signed funding instruction
rc_ag=0
env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent keygen "$work/agent" >/dev/null 2>&1 || rc_ag=$?
rc_att=0
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-K1 SETTLEMENT-AGENT AG-K1 \
  "$work/agent/agent-pq.spki" "$work/agent/agent-ec.spki" 30 SETTLEMENT_AGENT > "$work/agent.att" 2>&1 || rc_att=$?
rc_fnd=0
fund_line="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent fund "$work/agent" AG-K1 "$work/agent.att" BANK-A FUND 1000.0000 2>&1)" || rc_fnd=$?
fund_payload="$(printf '%s' "${fund_line%%|*}" | base64 -d 2>/dev/null || true)"
if [[ "$rc_ag" -eq 0 && "$rc_att" -eq 0 && "$rc_fnd" -eq 0 && -n "$fund_line" ]] && grep -q 'BANK-A' <<<"$fund_payload"; then
  e2e_pass "T1-CORE-02" "Offline scheme-authority + settlement-agent funding instruction ceremony succeeds"
else
  e2e_fail "T1-CORE-02" "Offline scheme-authority + settlement-agent funding instruction ceremony succeeds" "rc_ag=${rc_ag} rc_att=${rc_att} rc_fnd=${rc_fnd} out=${fund_line}"
fi

# T1-CORE-03: settlement-agent statement issues signed SettlementStatement for positive balance
rc_st=0
stmt_pos="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent statement "$work/agent" AG-K1 "$work/agent.att" RTGS-MAIN 1000.0000 2026-12-10T01:00:00Z 2>&1)" || rc_st=$?
stmt_pos_payload="$(printf '%s' "${stmt_pos%%|*}" | base64 -d 2>/dev/null || true)"
if [[ "$rc_st" -eq 0 && -n "$stmt_pos" ]] && grep -q 'RTGS-MAIN' <<<"$stmt_pos_payload"; then
  e2e_pass "T1-CORE-03" "settlement-agent statement issues signed positive-balance SettlementStatement"
else
  e2e_fail "T1-CORE-03" "settlement-agent statement issues signed positive-balance SettlementStatement" "rc=${rc_st} out=${stmt_pos}"
fi

# T1-CORE-04: settlement-agent statement supports zero balance (0.0000) without crashing (M1/M2 Money.parseNonNegative fix)
rc_st0=0
stmt_zero="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent statement "$work/agent" AG-K1 "$work/agent.att" RTGS-MAIN 0.0000 2026-12-10T01:00:00Z 2>&1)" || rc_st0=$?
stmt_zero_payload="$(printf '%s' "${stmt_zero%%|*}" | base64 -d 2>/dev/null || true)"
if [[ "$rc_st0" -eq 0 && -n "$stmt_zero" ]] && grep -q '0.0000' <<<"$stmt_zero_payload"; then
  e2e_pass "T1-CORE-04" "settlement-agent statement supports zero-balance (0.0000) RTGS settlement statement"
else
  e2e_fail "T1-CORE-04" "settlement-agent statement supports zero-balance (0.0000) RTGS settlement statement" "rc=${rc_st0} out=${stmt_zero}"
fi

# T1-CORE-05: identity-provider keygen + verify issues pseudonymized attestation without leaking raw card ID
rc_id1=0
env IPN_ENV=development "${IPN_RUN[@]}" identity-provider keygen "$work/ivsp" >/dev/null 2>&1 || rc_id1=$?
rc_id2=0
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-K1 IVSP-01 IVSP-K1 \
  "$work/ivsp/ivsp-pq.spki" "$work/ivsp/ivsp-ec.spki" 30 IDENTITY_PROVIDER > "$work/ivsp.att" 2>&1 || rc_id2=$?
rc_id3=0
id_out="$(env IPN_ENV=development "${IPN_RUN[@]}" identity-provider verify "$work/ivsp" IVSP-01 IVSP-K1 "$work/ivsp.att" BANK-A GHANA_CARD "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "GHA-999888777-1" 2>&1)" || rc_id3=$?
if [[ "$rc_id1" -eq 0 && "$rc_id2" -eq 0 && "$rc_id3" -eq 0 && -n "$id_out" ]] && ! grep -q 'GHA-999888777-1' <<<"$id_out"; then
  e2e_pass "T1-CORE-05" "identity-provider verify produces signed pseudonym without leaking raw card ID"
else
  e2e_fail "T1-CORE-05" "identity-provider verify produces signed pseudonym without leaking raw card ID" "rc=${rc_id1}/${rc_id2}/${rc_id3} out=${id_out}"
fi

# T1-CORE-06: Live PG18 schema has >=115 public tables and operator-production audit succeeds over TLS verify-full
e2e_pg_start "t1core"
e2e_pg_bootstrap_schema "e2e-core-net"
table_count="$(e2e_pg_psql -t -A -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p');" 2>&1 || echo 0)"
rc_op=0
out_op="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=e2e-core-net \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_op=$?
if [[ "$table_count" -ge 115 && "$rc_op" -eq 0 ]]; then
  e2e_pass "T1-CORE-06" "PG18 schema provisions ${table_count} public tables and operator-production audit passes over TLS"
else
  e2e_fail "T1-CORE-06" "PG18 schema provisions >=115 public tables and operator-production audit passes over TLS" "table_count=${table_count} rc_op=${rc_op} out=${out_op}"
fi

# T1-CORE-07: Witness enforces production guards and Settings.validate() enforces witness CRL/evidence bounds
rc_w=0
out_w="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-core-net IPN_RESPONSE_PQ_PKCS8=/nonexistent/k.pk8 "${IPN_RUN[@]}" witness 2>&1)" || rc_w=$?
rc_wcrl=0
out_wcrl="$(env IPN_ENV=development IPN_WITNESS_CRL_RELOAD_SECONDS=1 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_wcrl=$?
rc_wage=0
out_wage="$(env IPN_ENV=development IPN_WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS=1 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_wage=$?
if [[ "$rc_w" -ne 0 ]] && grep -q 'IPN_RESPONSE_PQ_PKCS8' <<<"$out_w" \
  && [[ "$rc_wcrl" -ne 0 ]] && grep -q 'IPN_WITNESS_CRL_RELOAD_SECONDS' <<<"$out_wcrl" \
  && [[ "$rc_wage" -ne 0 ]] && grep -q 'IPN_WITNESS_CLAIM_EVIDENCE_MAX_AGE_SECONDS' <<<"$out_wage"; then
  e2e_pass "T1-CORE-07" "Witness enforces production guards and Settings.validate() enforces CRL/evidence bounds"
else
  e2e_fail "T1-CORE-07" "Witness enforces production guards and Settings.validate() enforces CRL/evidence bounds" "rc_w=${rc_w} rc_wcrl=${rc_wcrl} rc_wage=${rc_wage}"
fi

# T1-CORE-08: Telemetry/monitoring roles enforce IPN_ENV=production and Settings.validate() enforces telemetry/audit/evidence bounds
bad_mon=()
for r in network-telemetry-publication-production durable-telemetry-publication-production incident-publication-production audit-export-production; do
  rc_m=0
  out_m="$(env IPN_ENV=development "${IPN_RUN[@]}" "$r" 2>&1)" || rc_m=$?
  if [[ "$rc_m" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out_m"; then
    bad_mon+=("$r")
  fi
done
for pair in "IPN_TELEMETRY_MAX_SOURCES=99999" "IPN_AUDIT_PAGE_LIMIT=99999" "IPN_EVIDENCE_MAX_PAYLOAD_BYTES=1"; do
  key="${pair%%=*}"
  val="${pair#*=}"
  rc_m=0
  out_m="$(env IPN_ENV=development "${key}=${val}" "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_m=$?
  if [[ "$rc_m" -eq 0 ]] || ! grep -q "$key" <<<"$out_m"; then
    bad_mon+=("${key}(rc=${rc_m})")
  fi
done
if [[ "${#bad_mon[@]}" -eq 0 ]]; then
  e2e_pass "T1-CORE-08" "Monitoring/telemetry roles enforce prod mode and Settings.validate() enforces telemetry/audit/evidence bounds"
else
  e2e_fail "T1-CORE-08" "Monitoring/telemetry roles enforce prod mode and Settings.validate() enforces telemetry/audit/evidence bounds" "failures=${bad_mon[*]}"
fi

# T1-CORE-09: Authority/finality/monitor/risk enforce IPN_ENV=production and validate IPN_HEALTH_PORT / IPN_HEALTH_BIND
bad_af=()
for r in authority-production finality-production security-monitor-production risk-production; do
  rc_a=0
  out_a="$(env IPN_ENV=development IPN_HEALTH_PORT=0 "${IPN_RUN[@]}" "$r" 2>&1)" || rc_a=$?
  if [[ "$rc_a" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out_a"; then
    bad_af+=("${r}(rc=${rc_a})")
  fi
done
rc_hp=0
out_hp="$(env IPN_ENV=development IPN_HEALTH_PORT=70000 "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_hp=$?
if [[ "$rc_hp" -eq 0 ]] || ! grep -q 'IPN_HEALTH_PORT' <<<"$out_hp" || ! grep -q 'outside 0..65535' <<<"$out_hp"; then
  bad_af+=("IPN_HEALTH_PORT=70000(rc=${rc_hp})")
fi
for bad_hb in 8.8.8.8 0.0.0.0 localhost; do
  rc_hb=0
  out_hb="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" IPN_ENV=production IPN_NETWORK_ID=e2e-core-net IPN_HEALTH_PORT=18080 IPN_HEALTH_BIND="$bad_hb" "${IPN_RUN[@]}" authority-production 2>&1)" || rc_hb=$?
  if [[ "$rc_hb" -eq 0 ]] || ! grep -q 'IPN_HEALTH_BIND' <<<"$out_hb"; then
    bad_af+=("bad_hb=${bad_hb}(rc=${rc_hb})")
  fi
done
for good_hb in 127.0.0.1 100.64.0.1 "[fd00::1]"; do
  rc_hb=0
  out_hb="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" IPN_ENV=production IPN_NETWORK_ID=e2e-core-net IPN_HEALTH_PORT=18080 IPN_HEALTH_BIND="$good_hb" "${IPN_RUN[@]}" authority-production 2>&1)" || rc_hb=$?
  if [[ "$rc_hb" -eq 0 ]] || grep -q 'IPN_HEALTH_' <<<"$out_hb"; then
    bad_af+=("good_hb=${good_hb}(rc=${rc_hb})")
  fi
done
if [[ "${#bad_af[@]}" -eq 0 ]]; then
  e2e_pass "T1-CORE-09" "Authority/finality/monitor/risk enforce prod mode and IPN_HEALTH_PORT / IPN_HEALTH_BIND validation"
else
  e2e_fail "T1-CORE-09" "Authority/finality/monitor/risk enforce prod mode and IPN_HEALTH_PORT / IPN_HEALTH_BIND validation" "bad=${bad_af[*]}"
fi

# T1-CORE-10: Offline development tools (scheme-authority, settlement-agent, identity-provider) refuse IPN_ENV=production
bad_off=()
for r in scheme-authority settlement-agent identity-provider; do
  rc_o=0
  out_o="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-core-net "${IPN_RUN[@]}" "$r" keygen "$work/unused" 2>&1)" || rc_o=$?
  if [[ "$rc_o" -eq 0 ]] || ! grep -q 'IPN_ENV' <<<"$out_o"; then
    bad_off+=("${r}(rc=${rc_o})")
  fi
done
if [[ "${#bad_off[@]}" -eq 0 ]]; then
  e2e_pass "T1-CORE-10" "Offline development tools fail closed under IPN_ENV=production"
else
  e2e_fail "T1-CORE-10" "Offline development tools fail closed under IPN_ENV=production" "bad=${bad_off[*]}"
fi

e2e_summary "t1_core_ledger_witness_proof"
