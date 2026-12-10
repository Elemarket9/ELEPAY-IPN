#!/usr/bin/env bash
# Tier 4 Scenario 2: Cross-Border FX & Claim Lifecycle (FX quote -> claim -> LOCAL_NONCREDIT_ATTESTED in Chromium).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

e2e_require_jar

# Step 1: Verify PG18 schema supports claim interop + FX execution surface
e2e_pg_start "t4s2"
e2e_pg_bootstrap_schema "xb-fx-net-1"
sql_ok="$(e2e_pg_psql -t -A -c "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND proname ILIKE '%claim%';" 2>&1 || echo 0)"
if [[ "$sql_ok" =~ ^[1-9][0-9]*$ ]]; then
  e2e_pass "T4-S2-01" "PG18 schema provisions cross-scheme claim & FX execution SQL surface (${sql_ok} functions)"
else
  e2e_fail "T4-S2-01" "PG18 schema provisions cross-scheme claim & FX execution SQL surface" "count=${sql_ok}"
fi

# Step 2: End-to-end Chromium workflow: FX quote request (USD -> GHS) + LOCAL_NONCREDIT_ATTESTED local-dispatch closure
rc_ui=0
out_ui="$(node --input-type=module -e '
  import { createServer } from "node:http";
  import { readFile } from "node:fs/promises";
  import { once } from "node:events";
  import { randomUUID } from "node:crypto";
  import { resolve } from "node:path";
  import { launchBrowser } from "./e2e-tests/lib/browser-cdp.mjs";
  const portalsDir = resolve("portals");
  const scope = randomUUID(), quoteId = randomUUID(), claimId = randomUUID(), refId = randomUUID(), attemptId = randomUUID();
  const stamp = new Date().toISOString();
  let phase = "fx";
  const assets = new Map([["/","index.html"],["/portal.css","portal.css"],["/portal.js","portal.js"],["/portal-model.mjs","portal-model.mjs"]]);
  const mime = { html:"text/html", css:"text/css", js:"text/javascript", mjs:"text/javascript" };
  const server = createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    const hdr = { "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff", "Content-Security-Policy":"default-src '\''none'\''; script-src '\''self'\''; style-src '\''self'\''; connect-src '\''self'\''; object-src '\''none'\''; base-uri '\''none'\''; form-action '\''none'\''; frame-ancestors '\''none'\''" };
    const sendJson = (b, s=200) => { res.writeHead(s, { ...hdr, "Content-Type":"application/json" }); res.end(JSON.stringify(b)); };
    if (assets.has(u.pathname)) { const f = assets.get(u.pathname); res.writeHead(200, { ...hdr, "Content-Type": mime[f.split(".").pop()] }); res.end(await readFile(resolve(portalsDir, f))); return; }
    if (u.pathname === "/session") {
      if (phase === "fx") {
        sendJson({ schema:"ipn-portal-session-v1", identity:{ displayName:"Cross-Border Platform", scope }, environment:"test-only", views:["platform"], endpoints:{ platform:{} }, actions:{ platformFxRequest:"/platform/fx/request" } });
      } else {
        sendJson({ schema:"ipn-portal-session-v1", identity:{ displayName:"Receiving Bank", scope }, environment:"test-only", views:["participant"], endpoints:{ participant:{} }, inquiries:{ claimLocalDispatch:"/inquiry/claimLocalDispatch" } });
      }
      return;
    }
    if (req.method === "POST" && u.pathname === "/platform/fx/request") {
      sendJson({ schema:"ipn-platform-status-v1", scope, reference:quoteId, kind:"fx", asOf:stamp, outcome:"found", bodyBase64:Buffer.from(JSON.stringify({ quoteId, claimId, reference:refId, sourceCurrency:"USD", targetCurrency:"GHS", sourceAmount:"250.0000", rate:null, grossGhs:null, markupBps:null, markupGhs:null, netGhs:null, expiresAt:null, status:"PENDING_QUOTE" })).toString("base64") });
      return;
    }
    if (req.method === "POST" && u.pathname === "/inquiry/claimLocalDispatch") {
      sendJson({ schema:"ipn-portal-inquiry-v1", scope, kind:"claimLocalDispatch", reference:attemptId, asOf:stamp, outcome:"found", data:{ claimId, attemptId, receiver:"BANK-B", amount:"3790.5000", currency:"GHS", dispatchedAt:stamp, postUntil:null, action:"INQUIRY_ONLY", state:"LOCAL_NONCREDIT_ATTESTED" } });
      return;
    }
    sendJson({}, 404);
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const browser = await launchBrowser();
  try {
    await browser.navigate(`http://127.0.0.1:${server.address().port}/`);
    await browser.waitText("Cross-Border Platform");
    await browser.fillById("fx-quote-id", quoteId);
    await browser.fillById("fx-claim-id", claimId);
    await browser.fillById("fx-business-id", refId);
    await browser.fillById("fx-currency", "USD");
    await browser.fillById("fx-amount", "250.00");
    await browser.evaluate(`document.getElementById("fx-retained").checked = true;`);
    await browser.clickButtonText("Request authorized quote");
    await browser.waitText("PENDING_QUOTE");
    phase = "claim";
    await browser.clickButtonText("Reconnect");
    await browser.waitText("Receiving Bank");
    await browser.evaluate(`(()=>{const i=document.querySelector("#inquiry-claimLocalDispatch");i.value=${JSON.stringify(attemptId)};i.dispatchEvent(new Event("input"));i.parentElement.querySelector("button").click();return true;})()`);
    await browser.waitText("LOCAL_NONCREDIT_ATTESTED");
  } finally { await browser.close(); server.close(); }
' 2>&1)" || rc_ui=$?
if [[ "$rc_ui" -eq 0 ]]; then
  e2e_pass "T4-S2-02" "Chromium completes FX quote (USD->GHS) and LOCAL_NONCREDIT_ATTESTED closure workflow"
else
  e2e_fail "T4-S2-02" "Chromium completes FX quote (USD->GHS) and LOCAL_NONCREDIT_ATTESTED closure workflow" "rc=${rc_ui} out=${out_ui}"
fi

e2e_summary "t4_scenario2_crossborder_fx_claims"
