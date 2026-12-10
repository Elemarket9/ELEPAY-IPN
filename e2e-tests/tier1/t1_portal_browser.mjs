#!/usr/bin/env node
// Tier 1: Portal Backend & Zero-Dependency Institutional Frontend (Features #14, #15).
import { createServer } from "node:http";
import { readFile, access } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { launchBrowser, reportPass, reportFail, printSummaryAndExit } from "../lib/browser-cdp.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const portalsDir = resolve(repoRoot, "portals");

// T1-PRT-01: Zero npm deps, zero innerHTML/localStorage/sessionStorage, strict <meta> CSP
try {
  let hasPkg = true;
  try {
    await access(resolve(portalsDir, "package.json"));
  } catch {
    hasPkg = false;
  }
  const [indexHtml, portalJs, portalModel] = await Promise.all([
    readFile(resolve(portalsDir, "index.html"), "utf8"),
    readFile(resolve(portalsDir, "portal.js"), "utf8"),
    readFile(resolve(portalsDir, "portal-model.mjs"), "utf8"),
  ]);
  const combined = portalJs + "\n" + portalModel;
  const forbidden = [];
  if (hasPkg) forbidden.push("portals/package.json exists");
  if (/\binnerHTML\b/.test(combined)) forbidden.push("innerHTML");
  if (/\blocalStorage\b/.test(combined)) forbidden.push("localStorage");
  if (/\bsessionStorage\b/.test(combined)) forbidden.push("sessionStorage");
  if (!indexHtml.includes("default-src 'none'")) forbidden.push("missing default-src 'none' CSP");
  if (forbidden.length === 0) {
    reportPass("T1-PRT-01", "Frontend enforces zero npm deps, zero innerHTML/WebStorage, and strict meta CSP");
  } else {
    reportFail("T1-PRT-01", "Frontend enforces zero npm deps, zero innerHTML/WebStorage, and strict meta CSP", forbidden.join(", "));
  }
} catch (err) {
  reportFail("T1-PRT-01", "Frontend enforces zero npm deps, zero innerHTML/WebStorage, and strict meta CSP", err.message);
}

// T1-PRT-02: portals/portal-model.test.mjs unit test suite passes under Node 22
{
  const res = spawnSync(process.execPath, [resolve(portalsDir, "portal-model.test.mjs")], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 20000,
  });
  if (res.status === 0) {
    reportPass("T1-PRT-02", "portals/portal-model.test.mjs unit tests pass under Node 22");
  } else {
    reportFail("T1-PRT-02", "portals/portal-model.test.mjs unit tests pass under Node 22", `rc=${res.status} ${res.stderr || res.stdout}`);
  }
}

// Start a disposable loopback portal server serving real portals/* static assets with full strict HTTP CSP
const scope = randomUUID();
const receipt = randomUUID();
const attemptId = randomUUID();
const claimId = randomUUID();
const stamp = new Date().toISOString();
const STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

let mode = "default";
const assets = new Map([
  ["/", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/portal.css", { file: "portal.css", type: "text/css; charset=utf-8" }],
  ["/portal.js", { file: "portal.js", type: "text/javascript; charset=utf-8" }],
  ["/portal-model.mjs", { file: "portal-model.mjs", type: "text/javascript; charset=utf-8" }],
]);

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    const baseHeaders = {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": STRICT_CSP,
    };
    const sendJson = (body, status = 200) => {
      res.writeHead(status, { ...baseHeaders, "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    if (req.method === "GET" && assets.has(url.pathname)) {
      const a = assets.get(url.pathname);
      res.writeHead(200, { ...baseHeaders, "Content-Type": a.type });
      res.end(await readFile(resolve(portalsDir, a.file)));
      return;
    }

    if (req.method === "GET" && url.pathname === "/session") {
      if (mode === "claim-noncredit") {
        sendJson({
          schema: "ipn-portal-session-v1",
          identity: { displayName: "E2E Claim Institution", scope },
          environment: "test-only",
          views: ["participant"],
          endpoints: { participant: {} },
          inquiries: { claimLocalDispatch: "/inquiry/claimLocalDispatch" },
        });
        return;
      }
      if (mode === "usd-multinetwork") {
        sendJson({
          schema: "ipn-portal-session-v1",
          identity: { displayName: "USD Network Bank", scope },
          environment: "test-only",
          settlementCurrency: "USD",
          identitySchemeLabel: "National ID",
          requestTimeoutMs: 12000,
          views: ["participant"],
          endpoints: { participant: { liquidity: "/read/liquidity-usd", events: "/read/events-usd" } },
          actions: { claimSubmit: "/action/claim-submit" },
          inquiries: { claimStatus: "/inquiry/claimStatus", claimLocalDispatch: "/inquiry/claimLocalDispatch" },
        });
        return;
      }
      if (mode === "custom-telemetry") {
        sendJson({
          schema: "ipn-portal-session-v1",
          identity: { displayName: "Telemetry Operator", scope },
          environment: "test-only",
          telemetryMode: "signed",
          views: ["operator"],
          endpoints: { operator: { network: "/read/custom-telemetry" } },
        });
        return;
      }
      sendJson({
        schema: "ipn-portal-session-v1",
        identity: { displayName: "E2E Test Bank", scope },
        environment: "test-only",
        views: ["participant"],
        endpoints: { participant: { liquidity: "/read/liquidity", events: "/read/events", risk: "/read/risk" } },
      });
      return;
    }

    if (req.headers["x-ipn-portal-scope"] !== scope) {
      sendJson({}, 403);
      return;
    }

    if (req.method === "GET" && url.pathname === "/read/liquidity") {
      sendJson({
        schema: "ipn-portal-native-read-v1",
        scope,
        section: "liquidity",
        cursor: "0",
        asOf: stamp,
        nativeBodyBase64: Buffer.from(JSON.stringify({ available: "1234.5000", reserved: "0.0000", currency: "GHS" })).toString("base64"),
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/read/events") {
      sendJson({
        schema: "ipn-portal-data-v1",
        scope,
        asOf: stamp,
        data: { events: [{ sequence: "1", transferId: receipt, kind: "SETTLED", amount: "10.0000", currency: "GHS" }], nextCursor: "1" },
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/read/risk") {
      sendJson({
        schema: "ipn-portal-data-v1",
        scope,
        asOf: stamp,
        data: { alerts: [{ transferId: receipt, reason: "<img src=x onerror=alert(1)>", reviewState: "PENDING", amount: "10.0000", currency: "GHS" }] },
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/read/liquidity-usd") {
      sendJson({
        schema: "ipn-portal-native-read-v1",
        scope,
        section: "liquidity",
        cursor: "0",
        asOf: stamp,
        nativeBodyBase64: Buffer.from(JSON.stringify({ available: "5500.2500", reserved: "100.0000" })).toString("base64"),
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/read/events-usd") {
      sendJson({
        schema: "ipn-portal-data-v1",
        scope,
        asOf: stamp,
        data: { events: [{ sequence: "1", transferId: receipt, kind: "SETTLED", amount: "42.0000" }], nextCursor: "1" },
      });
      return;
    }
    if (req.method === "GET" && url.pathname === "/read/custom-telemetry") {
      const body = {
        schema: "ipn-network-telemetry-v1",
        startedAt: stamp,
        sources: [{ source: "e2e-clearing-node", role: "clearing", observedAt: stamp, health: "UP", pool: null, processHistogram: null, receiptWindowSeconds: null, receipts: [] }],
      };
      sendJson({
        schema: "ipn-portal-observation-v1",
        scope,
        section: "network-telemetry",
        asOf: stamp,
        dataBase64: Buffer.from(JSON.stringify(body)).toString("base64"),
      });
      return;
    }
    if (req.method === "POST" && url.pathname === "/inquiry/claimLocalDispatch") {
      sendJson({
        schema: "ipn-portal-inquiry-v1",
        scope,
        kind: "claimLocalDispatch",
        reference: attemptId,
        asOf: stamp,
        outcome: "found",
        data: {
          claimId,
          attemptId,
          receiver: "BANK-A",
          amount: "50.0000",
          currency: "GHS",
          dispatchedAt: stamp,
          postUntil: null,
          action: "INQUIRY_ONLY",
          state: "LOCAL_NONCREDIT_ATTESTED",
        },
      });
      return;
    }
    sendJson({}, 404);
  } catch (err) {
    res.writeHead(500);
    res.end(String(err));
  }
});

server.listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;

let browser = null;
try {
  browser = await launchBrowser();

  // T1-PRT-03: Strict CSP + liquidity/events rendering + zero WebStorage + zero console exceptions
  try {
    await browser.navigate(`${origin}/`);
    await browser.waitText("E2E Test Bank");
    await browser.waitText("GHS 1,234.5000");
    await browser.waitText(receipt);
    const storageLen = await browser.evaluate("localStorage.length + sessionStorage.length");
    if (storageLen === 0 && browser.consoleErrors.length === 0) {
      reportPass("T1-PRT-03", "Chromium renders portal under full strict CSP with zero WebStorage and zero JS errors");
    } else {
      reportFail("T1-PRT-03", "Chromium renders portal under full strict CSP with zero WebStorage and zero JS errors", `storage=${storageLen} errors=${browser.consoleErrors.join("; ")}`);
    }
  } catch (err) {
    reportFail("T1-PRT-03", "Chromium renders portal under full strict CSP with zero WebStorage and zero JS errors", err.message);
  }

  // T1-PRT-04: XSS payload in risk alert rendered as plain text (0 <img> elements)
  try {
    await browser.waitText("<img src=x onerror=alert(1)>");
    const imgCount = await browser.evaluate("document.querySelectorAll('img').length");
    if (imgCount === 0) {
      reportPass("T1-PRT-04", "Chromium escapes HTML/XSS payloads in risk alerts as inert text");
    } else {
      reportFail("T1-PRT-04", "Chromium escapes HTML/XSS payloads in risk alerts as inert text", `imgCount=${imgCount}`);
    }
  } catch (err) {
    reportFail("T1-PRT-04", "Chromium escapes HTML/XSS payloads in risk alerts as inert text", err.message);
  }

  // T1-PRT-05: LOCAL_NONCREDIT_ATTESTED claim local-dispatch state rendered in Chromium
  try {
    mode = "claim-noncredit";
    await browser.clickButtonText("Reconnect");
    await browser.waitText("E2E Claim Institution");
    await browser.evaluate(`(()=>{const i=document.querySelector('#inquiry-claimLocalDispatch');if(!i)throw Error('missing #inquiry-claimLocalDispatch');i.value=${JSON.stringify(attemptId)};i.dispatchEvent(new Event('input'));i.parentElement.querySelector('button').click();return true;})()`);
    await browser.waitText("LOCAL_NONCREDIT_ATTESTED");
    reportPass("T1-PRT-05", "Chromium renders LOCAL_NONCREDIT_ATTESTED claim local-dispatch state");
  } catch (err) {
    reportFail("T1-PRT-05", "Chromium renders LOCAL_NONCREDIT_ATTESTED claim local-dispatch state", err.message);
  }

  // T1-PRT-06: Multi-currency /session manifest (USD) renders USD amounts (even when payload omits currency) and identitySchemeLabel with zero GHS/Ghana Card leakage
  try {
    mode = "usd-multinetwork";
    await browser.clickButtonText("Reconnect");
    await browser.waitText("USD Network Bank");
    await browser.waitText("5,500.2500");
    await browser.waitText("42.0000");
    const bodyText = await browser.evaluate("document.body.innerText");
    const ok =
      bodyText.includes("USD 5,500.2500") &&
      bodyText.includes("USD 42.0000") &&
      bodyText.includes("National ID") &&
      !bodyText.includes("Ghana Card") &&
      !bodyText.includes("GHS");
    if (ok) {
      reportPass("T1-PRT-06", "Chromium renders USD settlementCurrency and identitySchemeLabel from /session with zero GHS/Ghana Card leakage");
    } else {
      reportFail(
        "T1-PRT-06",
        "Chromium renders USD settlementCurrency and identitySchemeLabel from /session with zero GHS/Ghana Card leakage",
        `usdLiq=${bodyText.includes("USD 5,500.2500")} usdEvt=${bodyText.includes("USD 42.0000")} idLbl=${bodyText.includes("National ID")} gha=${bodyText.includes("Ghana Card")} ghs=${bodyText.includes("GHS")}`
      );
    }
  } catch (err) {
    reportFail("T1-PRT-06", "Chromium renders USD settlementCurrency and identitySchemeLabel from /session with zero GHS/Ghana Card leakage", err.message);
  }

  // T1-PRT-07: Operator telemetry uses /session telemetryMode capability instead of hardcoded /read/network-telemetry path (M4 target)
  try {
    mode = "custom-telemetry";
    await browser.clickButtonText("Reconnect");
    await browser.waitText("Telemetry Operator");
    await browser.waitText("e2e-clearing-node", 4000);
    reportPass("T1-PRT-07", "Operator telemetry view honors /session telemetryMode on non-literal endpoint path");
  } catch (err) {
    reportFail("T1-PRT-07", "Operator telemetry view honors /session telemetryMode on non-literal endpoint path", err.message);
  }

  // T1-PRT-08: PortalService backend enforces prod mode and Settings.validate() enforces portal auth-cache & timeout bounds
  try {
    const jarPath = resolve(repoRoot, "ipn-app/target/ipn-app.jar");
    const javaBin = process.env.JAVA_HOME ? `${process.env.JAVA_HOME}/bin/java` : "java";
    const res = spawnSync(javaBin, ["-jar", jarPath, "portal-production"], {
      env: { ...process.env, IPN_ENV: "development" },
      encoding: "utf8",
      timeout: 15000,
    });
    const resCache = spawnSync(javaBin, ["-jar", jarPath, "iso8583-translate"], {
      env: { ...process.env, IPN_ENV: "development", IPN_PORTAL_AUTH_CACHE_TTL_SECONDS: "99999" },
      encoding: "utf8",
      timeout: 15000,
    });
    const resTimeout = spawnSync(javaBin, ["-jar", jarPath, "iso8583-translate"], {
      env: { ...process.env, IPN_ENV: "development", IPN_PORTAL_REQUEST_TIMEOUT_SECONDS: "999" },
      encoding: "utf8",
      timeout: 15000,
    });
    const okProd = res.status !== 0 && (res.stderr + res.stdout).includes("IPN_ENV");
    const okCache = resCache.status !== 0 && (resCache.stderr + resCache.stdout).includes("IPN_PORTAL_AUTH_CACHE_TTL_SECONDS");
    const okTimeout = resTimeout.status !== 0 && (resTimeout.stderr + resTimeout.stdout).includes("IPN_PORTAL_REQUEST_TIMEOUT_SECONDS");
    if (okProd && okCache && okTimeout) {
      reportPass("T1-PRT-08", "portal-production enforces fail-closed startup and Settings.validate() enforces portal cache/timeout bounds");
    } else {
      reportFail(
        "T1-PRT-08",
        "portal-production enforces fail-closed startup and Settings.validate() enforces portal cache/timeout bounds",
        `okProd=${okProd} okCache=${okCache} okTimeout=${okTimeout}`
      );
    }
  } catch (err) {
    reportFail("T1-PRT-08", "portal-production enforces fail-closed startup and Settings.validate() enforces portal cache/timeout bounds", err.message);
  }
} finally {
  if (browser) await browser.close();
  server.close();
}

printSummaryAndExit("t1_portal_browser");
