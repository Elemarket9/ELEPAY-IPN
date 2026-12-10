#!/usr/bin/env node
// Tier 2: Network Bind & Portal Browser Boundary Cases (T2-NET-01..06).
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { launchBrowser, reportPass, reportFail, printSummaryAndExit } from "../lib/browser-cdp.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const portalsDir = resolve(repoRoot, "portals");
const jarPath = resolve(repoRoot, "ipn-app/target/ipn-app.jar");
const javaBin = process.env.JAVA_HOME ? `${process.env.JAVA_HOME}/bin/java` : "java";

// T2-NET-01: gateway-production rejects loopback/wildcard binds and accepts RFC1918 / IPv6 ULA private binds
{
  const baseEnv = {
    PATH: process.env.PATH || "",
    JAVA_HOME: process.env.JAVA_HOME || "/usr/lib/jvm/java-25-openjdk-amd64",
    IPN_ENV: "production",
    IPN_NETWORK_ID: "e2e-net",
  };
  const failures = [];
  for (const [bind, expected] of [
    ["127.0.0.1:8443", "must not be loopback"],
    ["0.0.0.0:8443", "wildcard"],
  ]) {
    const res = spawnSync(javaBin, ["-jar", jarPath, "gateway-production", "BANK-A"], {
      env: { ...baseEnv, IPN_GATEWAY_BIND: bind },
      encoding: "utf8",
      timeout: 15000,
    });
    const out = (res.stderr || "") + (res.stdout || "");
    if (res.status === 0 || !out.toLowerCase().includes(expected)) {
      failures.push(`bad=${bind}(rc=${res.status})`);
    }
  }
  for (const bind of ["10.0.0.5:8443", "[fd00::1]:8443"]) {
    const res = spawnSync(javaBin, ["-jar", jarPath, "gateway-production", "BANK-A"], {
      env: { ...baseEnv, IPN_GATEWAY_BIND: bind },
      encoding: "utf8",
      timeout: 15000,
    });
    const out = (res.stderr || "") + (res.stdout || "");
    if (res.status === 0 || out.includes("IPN_GATEWAY_BIND") || !out.includes("IPN_RESPONSE_BACKEND")) {
      failures.push(`good=${bind}(rc=${res.status},out=${out.slice(0, 120)})`);
    }
  }
  if (failures.length === 0) {
    reportPass("T2-NET-01", "gateway-production rejects loopback/wildcard and accepts RFC1918 & IPv6 ULA binds");
  } else {
    reportFail("T2-NET-01", "gateway-production rejects loopback/wildcard and accepts RFC1918 & IPv6 ULA binds", failures.join("; "));
  }
}

const scope = randomUUID();
const foreignScope = randomUUID();
const stamp = new Date().toISOString();
let mode = "ok";
let inquiryHits = 0;

const assets = new Map([
  ["/", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/portal.css", { file: "portal.css", type: "text/css; charset=utf-8" }],
  ["/portal.js", { file: "portal.js", type: "text/javascript; charset=utf-8" }],
  ["/portal-model.mjs", { file: "portal-model.mjs", type: "text/javascript; charset=utf-8" }],
]);
const STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const headers = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": STRICT_CSP,
  };
  const sendJson = (body, status = 200) => {
    res.writeHead(status, { ...headers, "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.method === "GET" && assets.has(url.pathname)) {
    const a = assets.get(url.pathname);
    res.writeHead(200, { ...headers, "Content-Type": a.type });
    res.end(await readFile(resolve(portalsDir, a.file)));
    return;
  }
  if (req.method === "GET" && url.pathname === "/session") {
    sendJson({
      schema: "ipn-portal-session-v1",
      identity: { displayName: "Boundary Test Bank", scope },
      environment: "test-only",
      requestTimeoutMs: mode === "short-timeout" ? 1000 : 8000,
      views: ["participant"],
      endpoints: { participant: { liquidity: "/read/liquidity" } },
      inquiries: { request: "/inquiry/request" },
    });
    return;
  }
  if (req.method === "GET" && url.pathname === "/read/liquidity") {
    if (mode === "http429") {
      sendJson({ error: "rate_limited" }, 429);
      return;
    }
    if (mode === "http504") {
      sendJson({ error: "gateway_timeout" }, 504);
      return;
    }
    if (mode === "foreign") {
      sendJson({
        schema: "ipn-portal-native-read-v1",
        scope: foreignScope,
        section: "liquidity",
        cursor: "0",
        asOf: stamp,
        nativeBodyBase64: Buffer.from(JSON.stringify({ available: "1.0000", reserved: "0.0000", currency: "GHS" })).toString("base64"),
      });
      return;
    }
    if (mode === "short-timeout") {
      await sleep(3000);
    }
    sendJson({
      schema: "ipn-portal-native-read-v1",
      scope,
      section: "liquidity",
      cursor: "0",
      asOf: stamp,
      nativeBodyBase64: Buffer.from(JSON.stringify({ available: "100.0000", reserved: "0.0000", currency: "GHS" })).toString("base64"),
    });
    return;
  }
  if (req.method === "POST" && url.pathname === "/inquiry/request") {
    inquiryHits++;
    sendJson({ schema: "ipn-portal-inquiry-v1", scope, kind: "request", reference: "x", asOf: stamp, outcome: "absent", data: {} });
    return;
  }
  sendJson({}, 404);
});

server.listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;

let browser = null;
try {
  browser = await launchBrowser();
  await browser.navigate(`${origin}/`);
  await browser.waitText("Boundary Test Bank");

  // T2-NET-02: HTTP 429 handled cleanly without JS crash
  try {
    mode = "http429";
    await browser.clickButtonText("Refresh data");
    await sleep(400);
    const body = await browser.evaluate("document.body.innerText");
    if (browser.consoleErrors.length === 0 && /429|rate|busy|unable|error|retry/i.test(body)) {
      reportPass("T2-NET-02", "Portal handles HTTP 429 cleanly and surfaces error state");
    } else {
      reportFail("T2-NET-02", "Portal handles HTTP 429 cleanly and surfaces error state", `errors=${browser.consoleErrors.length}`);
    }
  } catch (err) {
    reportFail("T2-NET-02", "Portal handles HTTP 429 cleanly and surfaces error state", err.message);
  }

  // T2-NET-03: HTTP 504 handled cleanly without JS crash
  try {
    mode = "http504";
    await browser.clickButtonText("Refresh data");
    await sleep(400);
    const body = await browser.evaluate("document.body.innerText");
    if (browser.consoleErrors.length === 0 && /504|timeout|unable|error|unavailable/i.test(body)) {
      reportPass("T2-NET-03", "Portal handles HTTP 504 cleanly and surfaces error state");
    } else {
      reportFail("T2-NET-03", "Portal handles HTTP 504 cleanly and surfaces error state", `errors=${browser.consoleErrors.length}`);
    }
  } catch (err) {
    reportFail("T2-NET-03", "Portal handles HTTP 504 cleanly and surfaces error state", err.message);
  }

  // T2-NET-04: Scope mismatch clears content & navigation fail-closed
  try {
    mode = "foreign";
    await browser.clickButtonText("Refresh data");
    await browser.waitText("scope mismatch", 5000);
    const navCount = await browser.evaluate("document.querySelectorAll('#navigation button').length");
    const contentCount = await browser.evaluate("document.querySelector('#content').childElementCount");
    if (navCount === 0 && contentCount === 0) {
      reportPass("T2-NET-04", "Scope mismatch clears workspace and navigation fail-closed");
    } else {
      reportFail("T2-NET-04", "Scope mismatch clears workspace and navigation fail-closed", `nav=${navCount} content=${contentCount}`);
    }
  } catch (err) {
    reportFail("T2-NET-04", "Scope mismatch clears workspace and navigation fail-closed", err.message);
  }

  // T2-NET-05: Malformed UUID in inquiry input rejected client-side without issuing network POST
  try {
    mode = "ok";
    await browser.clickButtonText("Reconnect");
    await browser.waitText("Boundary Test Bank");
    await browser.evaluate(`(()=>{const i=document.querySelector('#inquiry-request');i.value="not-a-valid-uuid";i.dispatchEvent(new Event('input'));i.parentElement.querySelector('button').click();return true;})()`);
    await browser.waitText("UUID", 4000);
    if (inquiryHits === 0) {
      reportPass("T2-NET-05", "Malformed UUID rejected client-side with zero network POSTs");
    } else {
      reportFail("T2-NET-05", "Malformed UUID rejected client-side with zero network POSTs", `inquiryHits=${inquiryHits}`);
    }
  } catch (err) {
    reportFail("T2-NET-05", "Malformed UUID rejected client-side with zero network POSTs", err.message);
  }

  // T2-NET-06: Portal honors /session requestTimeoutMs (1000ms aborts 3000ms stall in <2500ms) (M4 target)
  try {
    mode = "short-timeout";
    const t0 = Date.now();
    await browser.clickButtonText("Reconnect");
    await browser.until(
      () => browser.evaluate("Boolean(document.body && /timed out|timeout|unable/i.test(document.body.innerText))"),
      "timeout error text",
      2500
    );
    const elapsed = Date.now() - t0;
    reportPass("T2-NET-06", `Portal honored /session requestTimeoutMs=1000ms (aborted stall in ${elapsed}ms)`);
  } catch (err) {
    reportFail("T2-NET-06", "Portal honors /session requestTimeoutMs (1000ms aborts 3000ms stall in <2500ms)", err.message);
  }
} finally {
  if (browser) await browser.close();
  server.close();
}

printSummaryAndExit("t2_network_portal_boundaries");
