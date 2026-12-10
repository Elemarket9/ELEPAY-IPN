#!/usr/bin/env bash
# Tier 4 Scenario 3: ISO 8583 Switch Interop under Delay, Retry & Framing Boundaries.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# Step 1: 0200 switch retry without explicit UETR in DE 48 produces identical deterministic UETR across attempts
msg_retry="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000050000 7=1210080000 11=000777 32=BANK-A 33=BANK-B \
  37=777000000777 41=SWITCH01 48="E2E=E2E-SW-777;" \
  49=936 102=SW-ACCT-A 103=SW-ACCT-B)"
printf '%s\n' "$msg_retry" > "$work/retry.txt"

rc1=0; xml1="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/retry.txt" 2026-12-10T08:00:05Z 2>&1)" || rc1=$?
rc2=0; xml2="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/retry.txt" 2026-12-10T08:08:00Z 2>&1)" || rc2=$?
u1="$(grep -oE '<UETR>[^<]+</UETR>' <<<"$xml1" | head -n1 || true)"
u2="$(grep -oE '<UETR>[^<]+</UETR>' <<<"$xml2" | head -n1 || true)"

if [[ "$rc1" -eq 0 && "$rc2" -eq 0 && -n "$u1" && "$u1" == "$u2" ]]; then
  e2e_pass "T4-S3-01" "Switch 0200 initial delivery and +8m delayed retry produce identical deterministic UETR"
else
  e2e_fail "T4-S3-01" "Switch 0200 initial delivery and +8m delayed retry produce identical deterministic UETR" "rc1=${rc1} rc2=${rc2} u1=${u1} u2=${u2}"
fi

# Step 2: Follow-up 0100 status inquiry and 0420 reversal referencing the same payment succeed
uetr_val="${u1#<UETR>}"; uetr_val="${uetr_val%</UETR>}"
uetr_use="${uetr_val:-77777777-7777-4777-8777-777777777777}"
msg_inq="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0100 \
  3=310000 7=1210080900 11=000778 32=BANK-A 33=BANK-B \
  37=777000000778 41=SWITCH01 48="ORIG_MSG=MSG-SW-777;ORIG_E2E=E2E-SW-777;ORIG_TX=TX-SW-777;UETR=${uetr_use};")"
printf '%s\n' "$msg_inq" > "$work/inq.txt"
msg_rev="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0420 \
  3=200000 4=000000050000 7=1210081000 11=000779 32=BANK-B 33=BANK-A \
  37=777000000779 41=SWITCH01 48="ORIG_MSG=MSG-SW-777;ORIG_E2E=E2E-SW-777;ORIG_TX=TX-SW-777;UETR=${uetr_use};RSN=MS03;" \
  49=936 102=SW-ACCT-B 103=SW-ACCT-A)"
printf '%s\n' "$msg_rev" > "$work/rev.txt"

rc_i=0; xml_i="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/inq.txt" 2026-12-10T08:09:00Z 2>&1)" || rc_i=$?
rc_r=0; xml_r="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-B "$work/rev.txt" 2026-12-10T08:10:00Z 2>&1)" || rc_r=$?
if [[ "$rc_i" -eq 0 && "$rc_r" -eq 0 ]] && grep -q 'pacs.028' <<<"$xml_i" && grep -q 'pacs.004' <<<"$xml_r"; then
  e2e_pass "T4-S3-02" "Follow-up 0100 status inquiry (pacs.028) and 0420 reversal (pacs.004) translate cleanly"
else
  e2e_fail "T4-S3-02" "Follow-up 0100 status inquiry (pacs.028) and 0420 reversal (pacs.004) translate cleanly" "rc_i=${rc_i} rc_r=${rc_r}"
fi

# Step 3: End-to-end 65536 vs 65537 byte framing boundary round-trip and malformed bitmap rejection via ipn-app.jar
printf '%s' "$xml1" > "$work/s3_pacs008_base.xml"
node -e '
  const fs = require("node:fs");
  const base = fs.readFileSync(process.argv[1]);
  const padTo = (buf, target) => {
    if (buf.length > target) throw new Error("base exceeds " + target);
    return Buffer.concat([buf, Buffer.alloc(target - buf.length, 0x20)]);
  };
  fs.writeFileSync(process.argv[2], padTo(base, 65536));
  fs.writeFileSync(process.argv[3], padTo(base, 65537));
  fs.writeFileSync(process.argv[4], Buffer.from("0200" + "A".repeat(65533), "ascii"));
' "$work/s3_pacs008_base.xml" "$work/s3_pacs008_65536.xml" "$work/s3_pacs008_65537.xml" "$work/s3_wire_65537.txt"
printf '0200BADBITMAP\n' > "$work/malformed.txt"
rc_65536=0; out_65536="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/s3_pacs008_65536.xml" 2026-12-10T08:00:05Z 2>&1)" || rc_65536=$?
rc_65537=0; out_65537="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/s3_pacs008_65537.xml" 2026-12-10T08:00:05Z 2>&1)" || rc_65537=$?
rc_wire65537=0; out_wire65537="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/s3_wire_65537.txt" 2026-12-10T08:10:00Z 2>&1)" || rc_wire65537=$?
rc_mal=0; out_mal="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/malformed.txt" 2026-12-10T08:10:00Z 2>&1)" || rc_mal=$?
if [[ "$rc1" -eq 0 && "$rc_65536" -eq 0 && "$out_65536" == 0200* && "$rc_65537" -ne 0 && "$rc_wire65537" -ne 0 && "$rc_mal" -ne 0 ]] \
  && grep -q 'iso_profile_invalid' <<<"$out_65537" \
  && grep -q 'Invalid ISO 8583 message length' <<<"$out_wire65537"; then
  e2e_pass "T4-S3-03" "Switch 65536-byte pacs.008 round-trips to 0200 while 65537-byte XML/wire and malformed bitmap are rejected"
else
  e2e_fail "T4-S3-03" "Switch 65536-byte pacs.008 round-trips to 0200 while 65537-byte XML/wire and malformed bitmap are rejected" \
    "rc1=${rc1} rc_65536=${rc_65536} out_65536=${out_65536:0:20} rc_65537=${rc_65537} rc_wire65537=${rc_wire65537} rc_mal=${rc_mal} out_65537=${out_65537:0:100} out_wire65537=${out_wire65537:0:100}"
fi

e2e_summary "t4_scenario3_iso8583_delay_retry"
