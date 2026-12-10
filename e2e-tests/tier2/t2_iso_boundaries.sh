#!/usr/bin/env bash
# Tier 2: ISO 8583 / ISO 20022 Boundary & Corner Cases (T2-ISO-01..06).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# T2-ISO-01: Zero amount (000000000000) in 0200 is rejected
msg_zero="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000000000 7=1210010203 11=000001 32=BANK-A 33=BANK-B \
  37=100000000001 41=TERM0001 48="E2E=E2E-ZERO;UETR=11111111-1111-4111-8111-111111111111;" \
  49=936 102=ACCT-A 103=ACCT-B)"
printf '%s\n' "$msg_zero" > "$work/zero.txt"
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/zero.txt" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-ISO-01" "Zero-amount 0200 message is rejected"
else
  e2e_fail "T2-ISO-01" "Zero-amount 0200 message is rejected" "unexpectedly succeeded: ${out}"
fi

# T2-ISO-02: Unknown currency numeric code (999) is rejected
msg_badccy="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000010000 7=1210010203 11=000002 32=BANK-A 33=BANK-B \
  37=100000000002 41=TERM0001 48="E2E=E2E-CCY;UETR=11111111-1111-4111-8111-111111111111;" \
  49=999 102=ACCT-A 103=ACCT-B)"
printf '%s\n' "$msg_badccy" > "$work/badccy.txt"
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/badccy.txt" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-ISO-02" "Unsupported ISO 4217 numeric currency (999) is rejected"
else
  e2e_fail "T2-ISO-02" "Unsupported ISO 4217 numeric currency (999) is rejected" "unexpectedly succeeded"
fi

# T2-ISO-03: Truncated/malformed ASCII bitmap is rejected
printf '0200FFFFFFFF\n' > "$work/trunc.txt"
rc=0
out="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/trunc.txt" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]]; then
  e2e_pass "T2-ISO-03" "Truncated/malformed ISO 8583 ASCII frame is rejected"
else
  e2e_fail "T2-ISO-03" "Truncated/malformed ISO 8583 ASCII frame is rejected" "unexpectedly succeeded"
fi

# T2-ISO-04: .dev. BizSvc is rejected in IPN_ENV=production (M3 target)
msg_ok="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000010000 7=1210010203 11=000004 32=BANK-A 33=BANK-B \
  37=100000000004 41=TERM0001 48="E2E=E2E-BIZ;UETR=11111111-1111-4111-8111-111111111111;" \
  49=936 102=ACCT-A 103=ACCT-B)"
printf '%s\n' "$msg_ok" > "$work/ok.txt"
rc=0
out="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-prod IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
  "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/ok.txt" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
if [[ "$rc" -ne 0 ]] && grep -Eqi 'BizSvc|IPN_ISO_BIZ_SVC|\.dev\.' <<<"$out"; then
  e2e_pass "T2-ISO-04" "Production mode rejects .dev. IPN_ISO_BIZ_SVC"
else
  e2e_fail "T2-ISO-04" "Production mode rejects .dev. IPN_ISO_BIZ_SVC" "rc=${rc} out=${out}"
fi

# T2-ISO-05: Strict 65536 vs 65537 byte boundary on to-iso8583 (pacs.008) and to-iso20022 (ISO 8583 wire)
rc_b0=0
xml_base="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/ok.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_b0=$?
printf '%s' "$xml_base" > "$work/pacs008_base.xml"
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
' "$work/pacs008_base.xml" "$work/pacs008_65536.xml" "$work/pacs008_65537.xml" "$work/wire_65537.txt"
rc_65536=0
out_65536="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/pacs008_65536.xml" 2026-12-10T01:02:03Z 2>&1)" || rc_65536=$?
rc_65537=0
out_65537="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/pacs008_65537.xml" 2026-12-10T01:02:03Z 2>&1)" || rc_65537=$?
rc_wire65537=0
out_wire65537="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/wire_65537.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_wire65537=$?
if [[ "$rc_b0" -eq 0 && "$rc_65536" -eq 0 && "$rc_65537" -ne 0 && "$rc_wire65537" -ne 0 ]] \
  && grep -q 'iso_profile_invalid' <<<"$out_65537" \
  && grep -q 'Invalid ISO 8583 message length' <<<"$out_wire65537"; then
  e2e_pass "T2-ISO-05" "ipn-app.jar accepts 65536-byte pacs.008 and rejects 65537-byte pacs.008 (iso_profile_invalid) and 65537-byte ISO 8583 wire (Invalid ISO 8583 message length)"
else
  e2e_fail "T2-ISO-05" "ipn-app.jar accepts 65536-byte pacs.008 and rejects 65537-byte pacs.008 (iso_profile_invalid) and 65537-byte ISO 8583 wire (Invalid ISO 8583 message length)" \
    "rc_b0=${rc_b0} rc_65536=${rc_65536} rc_65537=${rc_65537} rc_wire65537=${rc_wire65537} out_65537=${out_65537:0:120} out_wire65537=${out_wire65537:0:120}"
fi

# T2-ISO-06: Timestamp skew boundary on to-iso8583 (+480s rejected at default 300s skew, accepted at IPN_ISO_MAX_SKEW_SECONDS=600)
rc_gen=0
out_gen="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/ok.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_gen=$?
printf '%s\n' "$out_gen" > "$work/pacs008_t0.xml"
rc_skew300=0
out_skew300="$(env IPN_ENV=development IPN_ISO_MAX_SKEW_SECONDS=300 "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/pacs008_t0.xml" 2026-12-10T01:10:03Z 2>&1)" || rc_skew300=$?
rc_skew600=0
out_skew600="$(env IPN_ENV=development IPN_ISO_MAX_SKEW_SECONDS=600 "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/pacs008_t0.xml" 2026-12-10T01:10:03Z 2>&1)" || rc_skew600=$?
if [[ "$rc_gen" -eq 0 ]] && [[ "$rc_skew300" -ne 0 ]] && grep -q 'iso_timestamp' <<<"$out_skew300" && [[ "$rc_skew600" -eq 0 ]]; then
  e2e_pass "T2-ISO-06" "to-iso8583 rejects +480s skew at default 300s (iso_timestamp) and accepts under IPN_ISO_MAX_SKEW_SECONDS=600"
else
  e2e_fail "T2-ISO-06" "to-iso8583 rejects +480s skew at default 300s (iso_timestamp) and accepts under IPN_ISO_MAX_SKEW_SECONDS=600" "rc_gen=${rc_gen} rc_300=${rc_skew300} rc_600=${rc_skew600} out_300=${out_skew300:0:120} out_600=${out_skew600:0:120}"
fi

e2e_summary "t2_iso_boundaries"
