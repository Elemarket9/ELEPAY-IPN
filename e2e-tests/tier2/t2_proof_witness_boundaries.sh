#!/usr/bin/env bash
# Tier 2: Offline Proof Verifiers & Witness Boundary Cases (T2-PRF-01..06).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# Bootstrap offline keys & attestation for boundary tests
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority keygen "$work/sa" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent keygen "$work/agent" >/dev/null
env IPN_ENV=development "${IPN_RUN[@]}" scheme-authority attest "$work/sa" AUTH-K1 SETTLEMENT-AGENT AG-K1 \
  "$work/agent/agent-pq.spki" "$work/agent/agent-ec.spki" 30 SETTLEMENT_AGENT > "$work/agent.att"

# T2-PRF-01: Negative balance (-1.0000) on settlement-agent statement is rejected
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent statement "$work/agent" AG-K1 "$work/agent.att" RTGS-MAIN -1.0000 2026-12-10T01:00:00Z 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-PRF-01" "Negative RTGS balance (-1.0000) is rejected by settlement-agent statement"
else
  e2e_fail "T2-PRF-01" "Negative RTGS balance (-1.0000) is rejected by settlement-agent statement" "unexpectedly succeeded"
fi

# T2-PRF-02: Zero amount (0.0000) on settlement-agent fund is rejected (funding must be strictly positive)
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent fund "$work/agent" AG-K1 "$work/agent.att" BANK-A FUND 0.0000 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-PRF-02" "Zero funding instruction (0.0000) is rejected by settlement-agent fund"
else
  e2e_fail "T2-PRF-02" "Zero funding instruction (0.0000) is rejected by settlement-agent fund" "unexpectedly succeeded"
fi

# T2-PRF-03: Corrupted/tampered attestation file is rejected
printf 'CORRUPTED-ATTESTATION-PAYLOAD\n' > "$work/bad.att"
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" settlement-agent fund "$work/agent" AG-K1 "$work/bad.att" BANK-A FUND 10.0000 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-PRF-03" "Tampered attestation file is rejected by settlement-agent fund"
else
  e2e_fail "T2-PRF-03" "Tampered attestation file is rejected by settlement-agent fund" "unexpectedly succeeded"
fi

# T2-PRF-04: identity-provider exits 2 on invalid/missing arguments
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" identity-provider verify 2>&1)" || rc=$?
if [[ "$rc" -eq 2 ]] && grep -q 'Usage:' <<<"$out"; then
  e2e_pass "T2-PRF-04" "identity-provider exits 2 with usage on missing arguments"
else
  e2e_fail "T2-PRF-04" "identity-provider exits 2 with usage on missing arguments" "rc=${rc} out=${out}"
fi

# T2-PRF-05: witness rejects out-of-bounds IPN_WITNESS_POLL_MS=1 and IPN_WITNESS_JOURNAL_BATCH=0 before DB access
rc1=0; out1="$(env IPN_ENV=development IPN_WITNESS_POLL_MS=1 "${IPN_RUN[@]}" witness 2>&1)" || rc1=$?
rc2=0; out2="$(env IPN_ENV=development IPN_WITNESS_JOURNAL_BATCH=0 "${IPN_RUN[@]}" witness 2>&1)" || rc2=$?
if [[ "$rc1" -ne 0 ]] && grep -q 'IPN_WITNESS_POLL_MS' <<<"$out1" && [[ "$rc2" -ne 0 ]] && grep -q 'IPN_WITNESS_JOURNAL_BATCH' <<<"$out2"; then
  e2e_pass "T2-PRF-05" "witness rejects out-of-bounds poll interval and journal batch at startup"
else
  e2e_fail "T2-PRF-05" "witness rejects out-of-bounds poll interval and journal batch at startup" "rc1=${rc1} rc2=${rc2}"
fi

# T2-PRF-06: operator-production rejects unknown subcommand cleanly without DB access
rc=0
out="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-prf \
  IPN_RECOVERY_DB_URL=jdbc:postgresql://127.0.0.1/e2e_unused?sslmode=verify-full \
  "${IPN_RUN[@]}" operator-production unknown-subcommand 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-PRF-06" "operator-production rejects unknown subcommand cleanly"
else
  e2e_fail "T2-PRF-06" "operator-production rejects unknown subcommand cleanly" "unexpectedly succeeded"
fi

e2e_summary "t2_proof_witness_boundaries"
