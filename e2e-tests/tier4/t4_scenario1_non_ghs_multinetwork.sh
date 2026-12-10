#!/usr/bin/env bash
# Tier 4 Scenario 1: Non-GHS Multi-Network Deployment (USD / America/New_York / custom BizSvc).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar
work="$(e2e_mktemp_dir)"

# Step 1: Bootstrap fresh ephemeral PG18 TLS database for a USD network
e2e_pg_start "t4s1"
e2e_pg_bootstrap_schema "us-ipn-prod-1"

# Step 2: Verify ipn_text_settings exposes configurable settlement_currency (V099+)
ccy_rows="$(e2e_pg_psql -t -A -c "SELECT count(*) FROM public.ipn_text_settings WHERE key = 'settlement_currency';" 2>&1 || echo 0)"
if [[ "$ccy_rows" =~ ^[1-9][0-9]*$ ]]; then
  e2e_pass "T4-S1-01" "USD network PG18 schema exposes configurable settlement_currency in ipn_text_settings"
else
  e2e_fail "T4-S1-01" "USD network PG18 schema exposes configurable settlement_currency in ipn_text_settings" "matching rows=${ccy_rows}"
fi

# Step 3: Translate USD ISO 8583 0200 (DE 49=840) -> pacs.008 with IPN_CURRENCY_NUMERIC_CODE=840 & Settings.validate() BizSvc guard
usd_msg="$(node "${E2E_LIB_DIR}/iso8583-wire.mjs" build 0200 \
  3=400000 4=000000125075 7=1210143000 11=000901 32=USBANK-1 33=USBANK-2 \
  37=900000000901 41=TERMUSD1 48="E2E=E2E-US-901;UETR=55555555-5555-4555-8555-555555555555;" \
  49=840 102=US-ACCT-01 103=US-ACCT-02)"
printf '%s\n' "$usd_msg" > "$work/us0200.txt"
rc_iso=0
xml_usd="$(env IPN_ENV=development IPN_SETTLEMENT_CURRENCY=USD IPN_CURRENCY_NUMERIC_CODE=840 IPN_SETTLEMENT_TIMEZONE=America/New_York IPN_ISO_BIZ_SVC=elepay.ipn.usd.v1 \
  "${IPN_RUN[@]}" iso8583-translate to-iso20022 USBANK-1 "$work/us0200.txt" 2026-12-10T14:30:00Z 2>&1)" || rc_iso=$?
rc_dev=0
out_dev="$(env IPN_ENV=production IPN_NETWORK_ID=us-ipn-prod-1 IPN_ISO_BIZ_SVC=elepay.ipn.dev.v1 \
  "${IPN_RUN[@]}" iso8583-translate 2>&1)" || rc_dev=$?
if [[ "$rc_iso" -eq 0 ]] && grep -q 'Ccy="USD"' <<<"$xml_usd" && ! grep -q 'GHS' <<<"$xml_usd" \
  && [[ "$rc_dev" -ne 0 ]] && grep -q 'must not contain .dev.' <<<"$out_dev"; then
  e2e_pass "T4-S1-02" "USD 0200 translates to pacs.008 with Ccy=USD, zero GHS, and prod .dev. BizSvc guard enforced"
else
  e2e_fail "T4-S1-02" "USD 0200 translates to pacs.008 with Ccy=USD, zero GHS, and prod .dev. BizSvc guard enforced" "rc_iso=${rc_iso} rc_dev=${rc_dev} out=${xml_usd:0:180}"
fi

# Step 4: Render USD /session manifest (omitting payload currency) in headless Chromium and verify identitySchemeLabel & zero GHS/Ghana Card leakage
rc_ui=0
out_ui="$(node --input-type=module -e '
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
    if (u.pathname === "/session") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-session-v1", identity:{ displayName:"US Settlement Bank", scope }, environment:"test-only", settlementCurrency:"USD", identitySchemeLabel:"SSN / National ID", views:["participant"], endpoints:{ participant:{ liquidity:"/read/liquidity", events:"/read/events" } }, actions:{ claimSubmit:"/action/claim-submit" }, inquiries:{ claimStatus:"/inquiry/claimStatus" } })); return; }
    if (u.pathname === "/read/liquidity") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-native-read-v1", scope, section:"liquidity", cursor:"0", asOf:stamp, nativeBodyBase64:Buffer.from(JSON.stringify({ available:"1250.7500", reserved:"0.0000" })).toString("base64") })); return; }
    if (u.pathname === "/read/events") { res.writeHead(200, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify({ schema:"ipn-portal-data-v1", scope, asOf:stamp, data:{ events:[{ sequence:"1", transferId:receipt, kind:"SETTLED", amount:"42.0000" }], nextCursor:"1" } })); return; }
    res.writeHead(404); res.end();
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const browser = await launchBrowser();
  try {
    await browser.navigate(`http://127.0.0.1:${server.address().port}/`);
    await browser.waitText("US Settlement Bank");
    await browser.waitText("1,250.7500");
    await browser.waitText("42.0000");
    const txt = await browser.evaluate("document.body.innerText");
    if (!txt.includes("USD 1,250.7500") || !txt.includes("USD 42.0000") || !txt.includes("SSN / National ID") || txt.includes("GHS") || txt.includes("Ghana Card")) {
      console.error("Leakage or missing USD/label:", { usdLiq: txt.includes("USD 1,250.7500"), usdEvt: txt.includes("USD 42.0000"), idLbl: txt.includes("SSN / National ID"), ghs: txt.includes("GHS"), gha: txt.includes("Ghana Card") });
      process.exit(1);
    }
  } finally { await browser.close(); server.close(); }
' 2>&1)" || rc_ui=$?
if [[ "$rc_ui" -eq 0 ]]; then
  e2e_pass "T4-S1-03" "Chromium USD workspace renders USD 1,250.7500, USD 42.0000, and SSN / National ID with zero GHS/Ghana Card leakage"
else
  e2e_fail "T4-S1-03" "Chromium USD workspace renders USD 1,250.7500, USD 42.0000, and SSN / National ID with zero GHS/Ghana Card leakage" "rc=${rc_ui} out=${out_ui}"
fi

e2e_summary "t4_scenario1_non_ghs_multinetwork"
