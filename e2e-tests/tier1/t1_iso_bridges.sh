#!/usr/bin/env bash
# Tier 1: ISO 8583 <-> ISO 20022 Translator & Bridges (Features #10, #11).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# T1-ISO-01: 0200 (DE 3=400000, DE 49=936 GHS) -> pacs.008 XML
msg0200="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000025050 7=1210010203 11=000101 32=BANK-A 33=BANK-B \
  37=100000000001 41=TERM0001 48="E2E=E2E-GHS-01;UETR=11111111-1111-4111-8111-111111111111;" \
  49=936 102=ACCT-A-01 103=ACCT-B-01)"
printf '%s\n' "$msg0200" > "$work/0200.txt"
rc=0
xml008="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/0200.txt" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
if [[ "$rc" -eq 0 ]] && grep -q 'pacs.008' <<<"$xml008" && grep -q 'Ccy="GHS"' <<<"$xml008" && grep -q '250.50' <<<"$xml008"; then
  printf '%s\n' "$xml008" > "$work/pacs008.xml"
  e2e_pass "T1-ISO-01" "0200 credit translates to XSD-valid pacs.008 XML with GHS amount"
else
  e2e_fail "T1-ISO-01" "0200 credit translates to XSD-valid pacs.008 XML with GHS amount" "rc=${rc} out=${xml008}"
fi

# T1-ISO-02: 0420 (DE 3=200000) -> pacs.004 return XML
msg0420="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0420 \
  3=200000 4=000000025050 7=1210010500 11=000102 32=BANK-B 33=BANK-A \
  37=100000000002 41=TERM0001 48="ORIG_MSG=MSG-ORIG-1;ORIG_E2E=E2E-GHS-01;ORIG_TX=TX-ORIG-1;UETR=11111111-1111-4111-8111-111111111111;RSN=MS03;" \
  49=936 102=ACCT-B-01 103=ACCT-A-01)"
printf '%s\n' "$msg0420" > "$work/0420.txt"
rc=0
xml004="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-B "$work/0420.txt" 2026-12-10T01:05:00Z 2>&1)" || rc=$?
if [[ "$rc" -eq 0 ]] && grep -q 'pacs.004' <<<"$xml004" && grep -q 'Ccy="GHS"' <<<"$xml004"; then
  e2e_pass "T1-ISO-02" "0420 reversal translates to XSD-valid pacs.004 return XML"
else
  e2e_fail "T1-ISO-02" "0420 reversal translates to XSD-valid pacs.004 return XML" "rc=${rc} out=${xml004}"
fi

# T1-ISO-03: 0100 (DE 3=310000) -> pacs.028 status inquiry XML
msg0100="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0100 \
  3=310000 7=1210010600 11=000103 32=BANK-A 33=BANK-B \
  37=100000000003 41=TERM0001 48="ORIG_MSG=MSG-ORIG-1;ORIG_E2E=E2E-GHS-01;ORIG_TX=TX-ORIG-1;UETR=11111111-1111-4111-8111-111111111111;")"
printf '%s\n' "$msg0100" > "$work/0100.txt"
rc=0
xml028="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/0100.txt" 2026-12-10T01:06:00Z 2>&1)" || rc=$?
if [[ "$rc" -eq 0 ]] && grep -q 'pacs.028' <<<"$xml028"; then
  e2e_pass "T1-ISO-03" "0100 inquiry translates to XSD-valid pacs.028 XML"
else
  e2e_fail "T1-ISO-03" "0100 inquiry translates to XSD-valid pacs.028 XML" "rc=${rc} out=${xml028}"
fi

# T1-ISO-04: Bidirectional round-trip pacs.008 -> to-iso8583 preserves MTI, DE 4, DE 49
if [[ -f "$work/pacs008.xml" ]]; then
  rc=0
  back="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-A "$work/pacs008.xml" 2026-12-10T01:02:03Z 2>&1)" || rc=$?
  parsed="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" parse "$back" 2>&1 || true)"
  if [[ "$rc" -eq 0 ]] && grep -q '"mti":"0200"' <<<"$parsed" && grep -q '"4":"000000025050"' <<<"$parsed" && grep -q '"49":"936"' <<<"$parsed"; then
    e2e_pass "T1-ISO-04" "Bidirectional pacs.008 -> ISO 8583 0200 round-trip preserves MTI, amount, currency"
  else
    e2e_fail "T1-ISO-04" "Bidirectional pacs.008 -> ISO 8583 0200 round-trip preserves MTI, amount, currency" "rc=${rc} back=${back} parsed=${parsed}"
  fi
else
  e2e_fail "T1-ISO-04" "Bidirectional pacs.008 -> ISO 8583 0200 round-trip preserves MTI, amount, currency" "prerequisite pacs008.xml missing"
fi

# T1-ISO-05: Multi-currency ISO 8583 support (USD 840, EUR 978, NGN 566)
mc_failures=()
for pair in "840:USD" "978:EUR" "566:NGN"; do
  num="${pair%%:*}"
  ccy="${pair##*:}"
  m="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
    3=400000 4=000000010000 7=1210010203 11=000201 32=BANK-A 33=BANK-B \
    37=200000000001 41=TERM0001 48="E2E=E2E-${ccy};UETR=22222222-2222-4222-8222-222222222222;" \
    49="$num" 102=ACCT-A 103=ACCT-B)"
  printf '%s\n' "$m" > "$work/${ccy}.txt"
  rc_c=0
  out_c="$(env IPN_ENV=development IPN_SETTLEMENT_CURRENCY="$ccy" IPN_CURRENCY_NUMERIC_CODE="$num" \
    "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/${ccy}.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_c=$?
  if [[ "$rc_c" -ne 0 ]] || ! grep -q "Ccy=\"${ccy}\"" <<<"$out_c"; then
    mc_failures+=("${ccy}(rc=${rc_c})")
  fi
done
if [[ "${#mc_failures[@]}" -eq 0 ]]; then
  e2e_pass "T1-ISO-05" "Multi-currency ISO 8583 0200 translation supports USD (840), EUR (978), NGN (566)"
else
  e2e_fail "T1-ISO-05" "Multi-currency ISO 8583 0200 translation supports USD (840), EUR (978), NGN (566)" "failed: ${mc_failures[*]}"
fi

# T1-ISO-06: IPN_ISO_BIZ_SVC Settings.validate() rejects .dev. in production, rejects invalid syntax, accepts custom prod BizSvc
rc_bs_ok=0
out_bs_ok="$(env IPN_ENV=development IPN_ISO_BIZ_SVC=elepay.ipn.prod.v2 \
  "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/0200.txt" 2026-12-10T01:02:03Z 2>&1)" || rc_bs_ok=$?
rc_bs_dev=0
out_bs_dev="$(env IPN_ENV=production IPN_NETWORK_ID=e2e-prod IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_bs_dev=$?
rc_bs_syn=0
out_bs_syn="$(env IPN_ENV=development IPN_ISO_BIZ_SVC='invalid biz svc!' \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_bs_syn=$?
if [[ "$rc_bs_ok" -eq 0 ]] && grep -q 'pacs.008' <<<"$out_bs_ok" \
  && [[ "$rc_bs_dev" -ne 0 ]] && grep -q 'must not contain .dev.' <<<"$out_bs_dev" \
  && [[ "$rc_bs_syn" -ne 0 ]] && grep -q 'IPN_ISO_BIZ_SVC' <<<"$out_bs_syn"; then
  e2e_pass "T1-ISO-06" "IPN_ISO_BIZ_SVC validates syntax, rejects .dev. in production, and accepts elepay.ipn.prod.v2"
else
  e2e_fail "T1-ISO-06" "IPN_ISO_BIZ_SVC validates syntax, rejects .dev. in production, and accepts elepay.ipn.prod.v2" "rc_ok=${rc_bs_ok} rc_dev=${rc_bs_dev} rc_syn=${rc_bs_syn}"
fi

# T1-ISO-07: Deterministic UETR on 0200 retry when DE 48 omits explicit UETR (M3 P0 fix)
msg_no_uetr="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000005000 7=1210010203 11=000333 32=BANK-A 33=BANK-B \
  37=300000000333 41=TERM0001 48="E2E=E2E-RETRY-333;" \
  49=936 102=ACCT-A 103=ACCT-B)"
printf '%s\n' "$msg_no_uetr" > "$work/0200_retry.txt"
rc1=0; xml_r1="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/0200_retry.txt" 2026-12-10T01:02:03Z 2>&1)" || rc1=$?
rc2=0; xml_r2="$(env IPN_ENV=development "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-A "$work/0200_retry.txt" 2026-12-10T01:02:03Z 2>&1)" || rc2=$?
uetr1="$(grep -oE '<UETR>[^<]+</UETR>' <<<"$xml_r1" | head -n1 || true)"
uetr2="$(grep -oE '<UETR>[^<]+</UETR>' <<<"$xml_r2" | head -n1 || true)"
if [[ "$rc1" -eq 0 && "$rc2" -eq 0 && -n "$uetr1" && "$uetr1" == "$uetr2" ]]; then
  e2e_pass "T1-ISO-07" "Repeated 0200 retry without DE 48 UETR yields deterministic UETR"
else
  e2e_fail "T1-ISO-07" "Repeated 0200 retry without DE 48 UETR yields deterministic UETR" "rc1=${rc1} rc2=${rc2} uetr1=${uetr1} uetr2=${uetr2}"
fi

e2e_summary "t1_iso_bridges"
