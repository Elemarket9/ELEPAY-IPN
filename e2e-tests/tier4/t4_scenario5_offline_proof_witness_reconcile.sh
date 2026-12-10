#!/usr/bin/env bash
# Tier 4 Scenario 5: Offline Proof Verification, Zero-Balance Settlement Statement, Witness & Reconciliation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# Step 1: Full offline ceremony: scheme-authority + settlement-agent + identity-provider
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority keygen "$work/sa" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent keygen "$work/ag" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" identity-provider keygen "$work/ivsp" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-1 SETTLEMENT-AGENT AG-1 \
  "$work/ag/agent-pq.spki" "$work/ag/agent-ec.spki" 30 SETTLEMENT_AGENT > "$work/ag.att"
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-1 IVSP-1 IVSP-K1 \
  "$work/ivsp/ivsp-pq.spki" "$work/ivsp/ivsp-ec.spki" 30 IDENTITY_PROVIDER > "$work/ivsp.att"

rc_f=0; fund_out="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent fund "$work/ag" AG-1 "$work/ag.att" BANK-A FUND 5000.0000 2>&1)" || rc_f=$?
rc_id=0; id_out="$(env IPN_ENV=development "${IPN_RUN[@]}" identity-provider verify "$work/ivsp" IVSP-1 IVSP-K1 "$work/ivsp.att" BANK-A GHANA_CARD "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "GHA-123456789-0" 2>&1)" || rc_id=$?
if [[ "$rc_f" -eq 0 && "$rc_id" -eq 0 ]] && ! grep -q 'GHA-123456789-0' <<<"$id_out"; then
  e2e_pass "T4-S5-01" "Offline scheme-authority, settlement-agent funding, and pseudonymized IVSP ceremonies succeed"
else
  e2e_fail "T4-S5-01" "Offline scheme-authority, settlement-agent funding, and pseudonymized IVSP ceremonies succeed" "rc_f=${rc_f} rc_id=${rc_id}"
fi

# Step 2: Zero-balance (0.0000) RTGS settlement statement succeeds without crashing (M1/M2 fix)
rc_z=0
stmt_z="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent statement "$work/ag" AG-1 "$work/ag.att" RTGS-MAIN 0.0000 2026-12-10T02:00:00Z 2>&1)" || rc_z=$?
stmt_z_payload="$(printf '%s' "${stmt_z%%|*}" | base64 -d 2>/dev/null || true)"
if [[ "$rc_z" -eq 0 ]] && grep -q '0.0000' <<<"$stmt_z_payload"; then
  e2e_pass "T4-S5-02" "Zero-balance (0.0000) RTGS settlement statement issues cleanly"
else
  e2e_fail "T4-S5-02" "Zero-balance (0.0000) RTGS settlement statement issues cleanly" "rc=${rc_z} out=${stmt_z}"
fi

# Step 3: Live PG18 full-ledger table inventory (>=115 tables) + operator-production audit over TLS verify-full
e2e_pg_start "t4s5"
e2e_pg_bootstrap_schema "proof-reconcile-1"
tbl_cnt="$(e2e_pg_psql -t -A -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p');" 2>&1 || echo 0)"
rc_aud=0
out_aud="$(env -i PATH="$PATH" JAVA_HOME="$JAVA_HOME" \
  IPN_ENV=production IPN_NETWORK_ID=proof-reconcile-1 \
  IPN_RECOVERY_DB_URL="$E2E_PG_URL_BASE" IPN_RECOVERY_DB_USER=svc_recovery IPN_RECOVERY_DB_PASSWORD_FILE="$E2E_PG_WORK/recovery.pw" \
  "${IPN_RUN[@]}" operator-production audit 2>&1)" || rc_aud=$?
if [[ "$tbl_cnt" -ge 115 && "$rc_aud" -eq 0 ]]; then
  e2e_pass "T4-S5-03" "Full PG18 ledger (${tbl_cnt} public tables) passes operator-production audit over TLS verify-full"
else
  e2e_fail "T4-S5-03" "Full PG18 ledger passes operator-production audit over TLS verify-full" "tbl_cnt=${tbl_cnt} rc_aud=${rc_aud} out=${out_aud}"
fi

e2e_summary "t4_scenario5_offline_proof_witness_reconcile"
