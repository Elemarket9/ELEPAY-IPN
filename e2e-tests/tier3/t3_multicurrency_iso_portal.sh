#!/usr/bin/env bash
# Tier 3 Pairwise: Multi-Currency Config + ISO 8583/20022 Round-Trip + Schema Settings + Portal Chromium.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# T3-MC-01: EUR (978) 0200 -> pacs.008 with IPN_CURRENCY_NUMERIC_CODE=978 and Settings.validate() IPN_ISO_BIZ_SVC check
eur_msg="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000089950 7=1210020304 11=000401 32=BANK-EU-A 33=BANK-EU-B \
  37=400000000401 41=TERM0001 48="E2E=E2E-EUR-1;UETR=44444444-4444-4444-8444-444444444444;" \
  49=978 102=IBAN-A-1 103=IBAN-B-1)"
printf '%s\n' "$eur_msg" > "$work/eur0200.txt"
rc1=0
eur_xml="$(env IPN_ENV=development IPN_SETTLEMENT_CURRENCY=EUR IPN_CURRENCY_NUMERIC_CODE=978 IPN_ISO_BIZ_SVC=elepay.ipn.eur.v1 IPN_SETTLEMENT_TIMEZONE=Europe/Dublin \
  "${IPN_RUN[@]}" iso8583-translate to-iso20022 BANK-EU-A "$work/eur0200.txt" 2026-12-10T02:03:04Z 2>&1)" || rc1=$?
rc_dev=0
out_dev="$(env IPN_ENV=production IPN_NETWORK_ID=eu-net-1 IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_dev=$?
if [[ "$rc1" -eq 0 ]] && grep -q 'Ccy="EUR"' <<<"$eur_xml" && ! grep -q 'GHS' <<<"$eur_xml" \
  && [[ "$rc_dev" -ne 0 ]] && grep -q 'must not contain .dev.' <<<"$out_dev"; then
  printf '%s\n' "$eur_xml" > "$work/eur008.xml"
  e2e_pass "T3-MC-01" "EUR 0200 translates to pacs.008 with Ccy=EUR and IPN_ISO_BIZ_SVC prod guard enforced"
else
  e2e_fail "T3-MC-01" "EUR 0200 translates to pacs.008 with Ccy=EUR and IPN_ISO_BIZ_SVC prod guard enforced" "rc1=${rc1} rc_dev=${rc_dev} out=${eur_xml:0:180}"
fi

# T3-MC-02: Round-trip EUR pacs.008 -> ISO 8583 0200 preserves DE 49=978 and DE 4=000000089950
if [[ -f "$work/eur008.xml" ]]; then
  rc2=0
  eur_back="$(env IPN_ENV=development IPN_SETTLEMENT_CURRENCY=EUR IPN_CURRENCY_NUMERIC_CODE=978 IPN_ISO_BIZ_SVC=elepay.ipn.eur.v1 \
    "${IPN_RUN[@]}" iso8583-translate to-iso8583 pacs.008 BANK-EU-A "$work/eur008.xml" 2026-12-10T02:03:04Z 2>&1)" || rc2=$?
  parsed="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" parse "$eur_back" 2>&1 || true)"
  if [[ "$rc2" -eq 0 ]] && grep -q '"49":"978"' <<<"$parsed" && grep -q '"4":"000000089950"' <<<"$parsed"; then
    e2e_pass "T3-MC-02" "EUR pacs.008 -> ISO 8583 round-trip preserves DE 49=978 and amount"
  else
    e2e_fail "T3-MC-02" "EUR pacs.008 -> ISO 8583 round-trip preserves DE 49=978 and amount" "rc=${rc2} parsed=${parsed}"
  fi
else
  e2e_fail "T3-MC-02" "EUR pacs.008 -> ISO 8583 round-trip preserves DE 49=978 and amount" "prerequisite eur008.xml missing"
fi

# T3-MC-03: Pairwise Chromium rendering of EUR /session manifest (omitting payload currency) and identitySchemeLabel
rc3=0
out3="$(node --input-type=module -e '
  import { createServer } from "node:http";
  import { readFile } from "node:fs/promises";
  import { once } from "node:events";
  import { randomUUID } from "node:crypto";
  import { resolve } from "node:path";
  import { launchBrowser } from "./e2e-tests/lib/browser-cdp.mjs";
  const portalsDir = resolve("portals");
  const scope = randomUUID(), receipt = randomUUID(), stamp = new Date().toISOString();
  const assets = new Map([["/","index.html"],["/portal.css","portal.css"],["/portal.js","portal.js"],["/portal-model.mjs","portal-model.mjs"]]);
  const mime = { html:"text/html", css:"text/css", js:"text/javascript", mjs:"text/javascript" };
  const server = createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    const hdr = { "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff", "Content-Security-Policy":"default-src '\''none'\''; script-src '\''self'\''; style-src '\''self'\''; connect-src '\''self'\''; object-src '\''none'\''; base-uri '\''none'\''; form-action '\''none'\''; frame-ancestors '\''none'\''" };
    if (assets.has(u.pathname)) { const f = assets.get(u.pathname); res.writeHead(200, { ...hdr, "Content-Type": mime[f.split(".").pop()] }); res.end(await readFile(resolve(portalsDir, f))); return; }
    if (u.pathname === "/session") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-session-v1", identity:{ displayName:"Euro Bank", scope }, environment:"test-only", settlementCurrency:"EUR", identitySchemeLabel:"EU National ID", views:["participant"], endpoints:{ participant:{ liquidity:"/read/liquidity", events:"/read/events" } }, actions:{ claimSubmit:"/action/claim-submit" }, inquiries:{ claimStatus:"/inquiry/claimStatus" } })); return; }
    if (u.pathname === "/read/liquidity") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-native-read-v1", scope, section:"liquidity", cursor:"0", asOf:stamp, nativeBodyBase64:Buffer.from(JSON.stringify({ available:"899.5000", reserved:"0.0000" })).toString("base64") })); return; }
    if (u.pathname === "/read/events") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-data-v1", scope, asOf:stamp, data:{ events:[{ sequence:"1", transferId:receipt, kind:"SETTLED", amount:"42.0000" }], nextCursor:"1" } })); return; }
    res.writeHead(404); res.end();
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const browser = await launchBrowser();
  try {
    await browser.navigate(`http://127.0.0.1:${server.address().port}/`);
    await browser.waitText("Euro Bank");
    await browser.waitText("899.5000");
    await browser.waitText("42.0000");
    const txt = await browser.evaluate("document.body.innerText");
    if (!txt.includes("EUR 899.5000") || !txt.includes("EUR 42.0000") || !txt.includes("EU National ID") || txt.includes("Ghana Card") || txt.includes("GHS")) {
      console.error("EUR/label mismatch:", { eurLiq: txt.includes("EUR 899.5000"), eurEvt: txt.includes("EUR 42.0000"), idLbl: txt.includes("EU National ID"), gha: txt.includes("Ghana Card"), ghs: txt.includes("GHS") });
      process.exit(1);
    }
  } finally { await browser.close(); server.close(); }
' 2>&1)" || rc3=$?
if [[ "$rc3" -eq 0 ]]; then
  e2e_pass "T3-MC-03" "Chromium renders EUR settlementCurrency and EU National ID with zero GHS/Ghana Card leakage"
else
  e2e_fail "T3-MC-03" "Chromium renders EUR settlementCurrency and EU National ID with zero GHS/Ghana Card leakage" "rc=${rc3} out=${out3}"
fi

# T3-MC-04: Pairwise live PG18 schema supports non-GHS currency config alongside cross-scheme claims
e2e_pg_start "t3mc"
e2e_pg_bootstrap_schema "eu-net-1"
has_ccy_setting="$(e2e_pg_psql -t -A -c "SELECT count(*) FROM public.ipn_text_settings WHERE key = 'settlement_currency';" 2>&1 || echo 0)"
if [[ "$has_ccy_setting" =~ ^[1-9][0-9]*$ ]]; then
  e2e_pass "T3-MC-04" "PG18 ipn_text_settings exposes configurable settlement_currency parameter for non-GHS networks"
else
  e2e_fail "T3-MC-04" "PG18 ipn_text_settings exposes configurable settlement_currency parameter for non-GHS networks" "matching rows=${has_ccy_setting}"
fi

e2e_summary "t3_multicurrency_iso_portal"
