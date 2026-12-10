#!/usr/bin/env node
// Tier 3 Pairwise: Real PortalService (portal-production) over TLS 1.3 mTLS — Strict HTTP CSP, PBKDF2 Cache Burst, Chromium CSP Enforcement & Graceful SIGTERM Drain (T3-PRT-01..04).
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { createServer as createNetServer } from "node:net";
import { execFileSync, spawn } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { once } from "node:events";
import { createHash, pbkdf2Sync, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { launchBrowser, closeAllBrowsers, reportPass, reportFail, printSummaryAndExit } from "../lib/browser-cdp.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const portalsDir = resolve(repoRoot, "portals");
const jarPath = resolve(repoRoot, "ipn-app/target/ipn-app.jar");
const javaHome = process.env.JAVA_HOME || "/usr/lib/jvm/java-25-openjdk-amd64";
const javaBin = join(javaHome, "bin/java");
const keytoolBin = join(javaHome, "bin/keytool");

const REQUIRED_CSP_DIRECTIVES = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
];

function getFreePort() {
  return new Promise((res, rej) => {
    const s = createNetServer();
    s.on("error", rej);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => res(port));
    });
  });
}

function mtlsGet({ port, path, hostHeader, ca, key, cert, headers = {}, timeoutMs = 25000 }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpsRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "GET",
        ca,
        key,
        cert,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        rejectUnauthorized: true,
        headers: {
          Host: hostHeader,
          ...headers,
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolveReq({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error(`HTTPS request timed out: ${path}`)));
    req.on("error", rejectReq);
    req.end();
  });
}

const tmpDir = await mkdtemp(join(tmpdir(), `ipn-e2e-portal-${process.pid}-`));
await chmod(tmpDir, 0o700);

let mockUpstream = null;
let activeCspServer = null;
let portalProc = null;
let activeBrowser = null;

async function stopPortal() {
  if (!portalProc || portalProc.exitCode !== null || portalProc.signalCode !== null) return;
  portalProc.kill("SIGTERM");
  const exited = await Promise.race([
    new Promise((r) => portalProc.once("exit", () => r(true))),
    sleep(2000).then(() => false),
  ]);
  if (!exited && portalProc.exitCode === null && portalProc.signalCode === null) {
    portalProc.kill("SIGKILL");
    await Promise.race([
      new Promise((r) => portalProc.once("exit", () => r(true))),
      sleep(500).then(() => false),
    ]);
  }
}

let cleanupPromise = null;
async function cleanup() {
  if (cleanupPromise) return cleanupPromise;
  cleanupPromise = (async () => {
    if (activeBrowser) {
      await activeBrowser.close().catch(() => {});
      activeBrowser = null;
    }
    await closeAllBrowsers().catch(() => {});
    if (activeCspServer) {
      try {
        activeCspServer.closeAllConnections?.();
        activeCspServer.close();
      } catch {
        // ignore close errors
      }
      activeCspServer = null;
    }
    await stopPortal().catch(() => {});
    if (mockUpstream) {
      try {
        mockUpstream.closeAllConnections?.();
        mockUpstream.close();
      } catch {
        // ignore close errors
      }
      mockUpstream = null;
    }
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
  })();
  return cleanupPromise;
}

process.once("SIGINT", () => cleanup().finally(() => process.exit(130)));
process.once("SIGTERM", () => cleanup().finally(() => process.exit(143)));

try {
  // 1. Provision ephemeral EC P-256 CA + server + client certificates and PKCS12 stores
  const p12Pass = "disposable-e2e-p12-pass";
  const p12PwFile = join(tmpDir, "p12.pw");
  // SecretFiles rejects trailing \n or \r
  await writeFile(p12PwFile, p12Pass, { mode: 0o600 });

  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", join(tmpDir, "ca.key"), "-out", join(tmpDir, "ca.crt"),
    "-days", "2", "-subj", "/CN=IPN-E2E-Portal-CA",
  ], { stdio: "ignore" });
  await chmod(join(tmpDir, "ca.key"), 0o600);

  await writeFile(
    join(tmpDir, "server.ext"),
    "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n"
  );
  execFileSync("openssl", [
    "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", join(tmpDir, "server.key"), "-out", join(tmpDir, "server.csr"),
    "-subj", "/CN=127.0.0.1",
  ], { stdio: "ignore" });
  execFileSync("openssl", [
    "x509", "-req", "-in", join(tmpDir, "server.csr"),
    "-CA", join(tmpDir, "ca.crt"), "-CAkey", join(tmpDir, "ca.key"), "-CAcreateserial",
    "-out", join(tmpDir, "server.crt"), "-days", "2", "-extfile", join(tmpDir, "server.ext"),
  ], { stdio: "ignore" });
  await chmod(join(tmpDir, "server.key"), 0o600);

  await writeFile(
    join(tmpDir, "client.ext"),
    "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=clientAuth\n"
  );
  execFileSync("openssl", [
    "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", join(tmpDir, "client.key"), "-out", join(tmpDir, "client.csr"),
    "-subj", "/CN=e2e.staff",
  ], { stdio: "ignore" });
  execFileSync("openssl", [
    "x509", "-req", "-in", join(tmpDir, "client.csr"),
    "-CA", join(tmpDir, "ca.crt"), "-CAkey", join(tmpDir, "ca.key"), "-CAcreateserial",
    "-out", join(tmpDir, "client.crt"), "-days", "2", "-extfile", join(tmpDir, "client.ext"),
  ], { stdio: "ignore" });
  await chmod(join(tmpDir, "client.key"), 0o600);

  const serverP12 = join(tmpDir, "server.p12");
  const clientP12 = join(tmpDir, "client.p12");
  const trustP12 = join(tmpDir, "trust.p12");

  execFileSync("openssl", [
    "pkcs12", "-export",
    "-in", join(tmpDir, "server.crt"),
    "-inkey", join(tmpDir, "server.key"),
    "-certfile", join(tmpDir, "ca.crt"),
    "-out", serverP12,
    "-passout", `pass:${p12Pass}`,
  ], { stdio: "ignore" });
  await chmod(serverP12, 0o600);

  execFileSync("openssl", [
    "pkcs12", "-export",
    "-in", join(tmpDir, "client.crt"),
    "-inkey", join(tmpDir, "client.key"),
    "-certfile", join(tmpDir, "ca.crt"),
    "-out", clientP12,
    "-passout", `pass:${p12Pass}`,
  ], { stdio: "ignore" });
  await chmod(clientP12, 0o600);

  execFileSync(keytoolBin, [
    "-importcert", "-noprompt", "-alias", "e2e-ca",
    "-file", join(tmpDir, "ca.crt"),
    "-keystore", trustP12, "-storetype", "PKCS12",
    "-storepass", p12Pass,
  ], { stdio: "ignore" });
  await chmod(trustP12, 0o600);

  const [caPem, serverKeyPem, serverCertPem, clientKeyPem, clientCertPem] = await Promise.all([
    readFile(join(tmpDir, "ca.crt")),
    readFile(join(tmpDir, "server.key")),
    readFile(join(tmpDir, "server.crt")),
    readFile(join(tmpDir, "client.key")),
    readFile(join(tmpDir, "client.crt")),
  ]);

  const clientFingerprint = createHash("sha256")
    .update(new X509Certificate(clientCertPem).raw)
    .digest("hex");

  // 2. Write 0600 staff.properties with 600,000-iteration PBKDF2-HMAC-SHA256 verifier
  const staffUser = "e2e.staff";
  const staffPass = "E2E-Portal-Secret-2026!";
  const salt = randomBytes(32);
  const derived = pbkdf2Sync(staffPass, salt, 600000, 32, "sha256");
  const validUntil = new Date(Date.now() + 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const staffFile = join(tmpDir, "staff.properties");
  await writeFile(
    staffFile,
    `${clientFingerprint}=${staffUser}|600000|${salt.toString("base64")}|${derived.toString("base64")}|liquidity|${validUntil}\n`,
    { mode: 0o600 }
  );

  // 3. Start TLS 1.3 mock upstream connector on an ephemeral loopback port
  let upstreamDelayMs = 0;
  let onUpstreamHit = null;
  mockUpstream = createHttpsServer(
    {
      key: serverKeyPem,
      cert: serverCertPem,
      ca: caPem,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
    },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", async () => {
        if (req.method === "POST" && req.url === "/read/liquidity") {
          const bodyStr = Buffer.concat(chunks).toString("utf8");
          const [reqScope] = bodyStr.split("|");
          if (onUpstreamHit) {
            const cb = onUpstreamHit;
            onUpstreamHit = null;
            cb();
          }
          if (upstreamDelayMs > 0) {
            await sleep(upstreamDelayMs);
          }
          const payload = {
            schema: "ipn-portal-native-read-v1",
            scope: reqScope || randomUUID(),
            section: "liquidity",
            cursor: "0",
            asOf: new Date().toISOString(),
            nativeBodyBase64: Buffer.from(
              JSON.stringify({ available: "75000.0000", reserved: "250.0000", currency: "GHS" })
            ).toString("base64"),
          };
          res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify(payload));
          return;
        }
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end("{}");
      });
    }
  );
  mockUpstream.listen(0, "127.0.0.1");
  await once(mockUpstream, "listening");
  const mockPort = mockUpstream.address().port;

  // 4. Write 0600 portal-production config and launch REAL portal-production process
  const portalPort = await getFreePort();
  const hostHeader = `127.0.0.1:${portalPort}`;
  const portalCfg = join(tmpDir, "portal.properties");
  await writeFile(
    portalCfg,
    [
      `public.origin=https://${hostHeader}`,
      "environment.label=e2e-portal",
      "bind.address=127.0.0.1",
      `bind.port=${portalPort}`,
      "workers=8",
      "queue=64",
      "request.deadline.seconds=30",
      "response.deadline.seconds=30",
      "request.max.headers=64",
      "max.connections=128",
      `assets.directory=${portalsDir}`,
      `staff.file=${staffFile}`,
      "staff.failed.attempts=10",
      "staff.lockout.seconds=30",
      `staff.server.keystore=${serverP12}`,
      `staff.server.key.password.file=${p12PwFile}`,
      `staff.server.truststore=${trustP12}`,
      `staff.server.trust.password.file=${p12PwFile}`,
      `connector.origin=https://127.0.0.1:${mockPort}`,
      "connector.timeout.seconds=10",
      `connector.client.keystore=${clientP12}`,
      `connector.client.key.password.file=${p12PwFile}`,
      `connector.client.truststore=${trustP12}`,
      `connector.client.trust.password.file=${p12PwFile}`,
      "",
    ].join("\n"),
    { mode: 0o600 }
  );

  portalProc = spawn(javaBin, ["-jar", jarPath, "portal-production", "portal", portalCfg], {
    env: {
      PATH: process.env.PATH || "",
      JAVA_HOME: javaHome,
      IPN_ENV: "production",
      IPN_NETWORK_ID: "ipn-e2e-portal",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let portalLogs = "";
  await new Promise((resolveReady, rejectReady) => {
    const timer = setTimeout(() => {
      rejectReady(new Error(`portal-production did not start within 20s: ${portalLogs.slice(-500)}`));
    }, 20000);
    const onData = (chunk) => {
      portalLogs += chunk.toString("utf8");
      if (portalLogs.includes("ELEPAY IPN presentation role listening on configured interface")) {
        clearTimeout(timer);
        resolveReady();
      }
    };
    portalProc.stdout.on("data", onData);
    portalProc.stderr.on("data", onData);
    portalProc.once("exit", (code, sig) => {
      clearTimeout(timer);
      rejectReady(new Error(`portal-production exited early (code=${code}, sig=${sig}): ${portalLogs.slice(-500)}`));
    });
  });

  const authHeader = "Basic " + Buffer.from(`${staffUser}:${staffPass}`, "utf8").toString("base64");
  let sessionScope = null;
  let observedCsp = "";

  // T3-PRT-01: Real TLS 1.3 mTLS + Basic auth GET / and GET /session enforce nosniff, no-store, and full strict HTTP CSP
  try {
    const resRoot = await mtlsGet({
      port: portalPort,
      path: "/",
      hostHeader,
      ca: caPem,
      key: clientKeyPem,
      cert: clientCertPem,
      headers: { Authorization: authHeader },
    });
    const resSession = await mtlsGet({
      port: portalPort,
      path: "/session",
      hostHeader,
      ca: caPem,
      key: clientKeyPem,
      cert: clientCertPem,
      headers: { Authorization: authHeader },
    });
    observedCsp = String(resRoot.headers["content-security-policy"] || "");
    const sessionCsp = String(resSession.headers["content-security-policy"] || "");
    const missingDirectives = REQUIRED_CSP_DIRECTIVES.filter(
      (d) => !observedCsp.includes(d) || !sessionCsp.includes(d)
    );
    const nosniffOk =
      resRoot.headers["x-content-type-options"] === "nosniff" &&
      resSession.headers["x-content-type-options"] === "nosniff";
    const noStoreOk =
      resRoot.headers["cache-control"] === "no-store" &&
      resSession.headers["cache-control"] === "no-store";
    const sessionJson = resSession.status === 200 ? JSON.parse(resSession.body) : null;
    sessionScope = sessionJson?.identity?.scope || null;

    if (
      resRoot.status === 200 &&
      resSession.status === 200 &&
      sessionScope &&
      nosniffOk &&
      noStoreOk &&
      missingDirectives.length === 0
    ) {
      reportPass("T3-PRT-01", "Real portal-production TLS 1.3 mTLS enforces strict HTTP CSP, nosniff, and no-store");
    } else {
      reportFail(
        "T3-PRT-01",
        "Real portal-production TLS 1.3 mTLS enforces strict HTTP CSP, nosniff, and no-store",
        `status=${resRoot.status}/${resSession.status} nosniff=${nosniffOk} noStore=${noStoreOk} missingCsp=[${missingDirectives.join(", ")}] csp="${observedCsp}"`
      );
    }
  } catch (err) {
    reportFail("T3-PRT-01", "Real portal-production TLS 1.3 mTLS enforces strict HTTP CSP, nosniff, and no-store", err.message);
  }

  // T3-PRT-02: 20 concurrent mTLS+Basic /read/liquidity burst (PBKDF2 cache) + 5 missing-auth (401) + 5 missing-scope (403)
  try {
    if (!sessionScope) {
      throw new Error("Missing sessionScope from T3-PRT-01 /session response");
    }
    const t0 = Date.now();
    const authReqs = Array.from({ length: 20 }, () =>
      mtlsGet({
        port: portalPort,
        path: "/read/liquidity",
        hostHeader,
        ca: caPem,
        key: clientKeyPem,
        cert: clientCertPem,
        headers: {
          Authorization: authHeader,
          "X-IPN-Portal-Scope": sessionScope,
        },
      }).then((r) => r.status)
    );
    const noAuthReqs = Array.from({ length: 5 }, () =>
      mtlsGet({
        port: portalPort,
        path: "/read/liquidity",
        hostHeader,
        ca: caPem,
        key: clientKeyPem,
        cert: clientCertPem,
        headers: { "X-IPN-Portal-Scope": sessionScope },
      }).then((r) => r.status)
    );
    const noScopeReqs = Array.from({ length: 5 }, () =>
      mtlsGet({
        port: portalPort,
        path: "/read/liquidity",
        hostHeader,
        ca: caPem,
        key: clientKeyPem,
        cert: clientCertPem,
        headers: { Authorization: authHeader },
      }).then((r) => r.status)
    );
    const [authStatuses, noAuthStatuses, noScopeStatuses] = await Promise.all([
      Promise.all(authReqs),
      Promise.all(noAuthReqs),
      Promise.all(noScopeReqs),
    ]);
    const elapsedMs = Date.now() - t0;
    const all200 = authStatuses.every((s) => s === 200);
    const all401 = noAuthStatuses.every((s) => s === 401);
    const all403 = noScopeStatuses.every((s) => s === 403);
    if (all200 && all401 && all403 && elapsedMs < 6000) {
      reportPass(
        "T3-PRT-02",
        `Real portal-production served 20 concurrent mTLS reads in ${elapsedMs}ms (PBKDF2 cache), 5x401, 5x403`
      );
    } else {
      reportFail(
        "T3-PRT-02",
        "Real portal-production concurrent mTLS burst, 401 unauth, and 403 missing-scope enforcement",
        `elapsedMs=${elapsedMs} all200=${all200} all401=${all401} all403=${all403}`
      );
    }
  } catch (err) {
    reportFail(
      "T3-PRT-02",
      "Real portal-production concurrent mTLS burst, 401 unauth, and 403 missing-scope enforcement",
      err.message
    );
  }

  // T3-PRT-03: Chromium against portals/ frontend with strict CSP blocks inline script injection and leaves WebStorage empty
  try {
    if (!observedCsp) {
      throw new Error("Missing observed Content-Security-Policy header from T3-PRT-01");
    }
    if (!REQUIRED_CSP_DIRECTIVES.every((d) => observedCsp.includes(d))) {
      const missingObserved = REQUIRED_CSP_DIRECTIVES.filter((d) => !observedCsp.includes(d));
      throw new Error(
        `Observed Content-Security-Policy header missing required directives [${missingObserved.join(", ")}]: "${observedCsp}"`
      );
    }
    const assets = new Map([
      ["/", { file: "index.html", type: "text/html; charset=utf-8" }],
      ["/portal.css", { file: "portal.css", type: "text/css; charset=utf-8" }],
      ["/portal.js", { file: "portal.js", type: "text/javascript; charset=utf-8" }],
      ["/portal-model.mjs", { file: "portal-model.mjs", type: "text/javascript; charset=utf-8" }],
    ]);
    const fixtureScope = randomUUID();
    activeCspServer = createHttpServer(async (req, res) => {
      const u = new URL(req.url, "http://127.0.0.1");
      const hdrs = {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": observedCsp,
      };
      if (assets.has(u.pathname)) {
        const a = assets.get(u.pathname);
        res.writeHead(200, { ...hdrs, "Content-Type": a.type });
        if (u.pathname === "/") {
          const html = await readFile(resolve(portalsDir, a.file), "utf8");
          res.end(html.replace(/<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>/gi, ""));
        } else {
          res.end(await readFile(resolve(portalsDir, a.file)));
        }
        return;
      }
      if (u.pathname === "/session") {
        res.writeHead(200, { ...hdrs, "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            schema: "ipn-portal-session-v1",
            identity: { displayName: "CSP Check Bank", scope: fixtureScope },
            environment: "test-only",
            views: ["participant"],
            endpoints: { participant: {} },
          })
        );
        return;
      }
      res.writeHead(404, hdrs);
      res.end();
    });
    activeCspServer.listen(0, "127.0.0.1");
    await once(activeCspServer, "listening");
    const fixtureOrigin = `http://127.0.0.1:${activeCspServer.address().port}`;

    activeBrowser = await launchBrowser({ handleSignals: false });
    await activeBrowser.navigate(`${fixtureOrigin}/`);
    await activeBrowser.waitText("CSP Check Bank");
    const blocked = await activeBrowser.evaluate(`(() => {
      window.__e2eCspViolated = false;
      const s = document.createElement('script');
      s.textContent = 'window.__e2eCspViolated = true;';
      document.head.appendChild(s);
      s.remove();
      return window.__e2eCspViolated === false;
    })()`);
    const storageLen = await activeBrowser.evaluate("localStorage.length + sessionStorage.length");
    if (blocked && storageLen === 0) {
      reportPass("T3-PRT-03", "Chromium under strict CSP blocks inline script injection with zero WebStorage");
    } else {
      reportFail(
        "T3-PRT-03",
        "Chromium under strict CSP blocks inline script injection with zero WebStorage",
        `blocked=${blocked} storageLen=${storageLen}`
      );
    }
  } catch (err) {
    reportFail("T3-PRT-03", "Chromium under strict CSP blocks inline script injection with zero WebStorage", err.message);
  }

  // T3-PRT-04: Real portal-production graceful SIGTERM drain completes in-flight 400ms /read/liquidity with HTTP 200 and exits cleanly within 5s
  try {
    if (!sessionScope) {
      throw new Error("Missing sessionScope from T3-PRT-01 /session response");
    }
    upstreamDelayMs = 400;
    let sigtermSentAt = 0;
    const exitPromise = new Promise((res) => {
      portalProc.once("exit", (code, signal) => res({ code, signal, exitedAt: Date.now() }));
    });
    onUpstreamHit = () => {
      sigtermSentAt = Date.now();
      portalProc.kill("SIGTERM");
    };
    const inFlight = await mtlsGet({
      port: portalPort,
      path: "/read/liquidity",
      hostHeader,
      ca: caPem,
      key: clientKeyPem,
      cert: clientCertPem,
      headers: {
        Authorization: authHeader,
        "X-IPN-Portal-Scope": sessionScope,
      },
      timeoutMs: 8000,
    });
    const exitResult = await Promise.race([
      exitPromise,
      sleep(5000).then(() => null),
    ]);
    const exitMs = exitResult && sigtermSentAt ? exitResult.exitedAt - sigtermSentAt : -1;
    if (inFlight.status === 200 && sigtermSentAt > 0 && exitResult !== null && exitMs <= 5000) {
      reportPass(
        "T3-PRT-04",
        `Real portal-production drained in-flight 400ms request (HTTP 200) and exited cleanly in ${exitMs}ms`
      );
    } else {
      reportFail(
        "T3-PRT-04",
        "Real portal-production graceful SIGTERM drain completes in-flight request with HTTP 200",
        `status=${inFlight.status} sigtermSent=${sigtermSentAt > 0} exited=${exitResult !== null} exitMs=${exitMs}`
      );
    }
  } catch (err) {
    reportFail("T3-PRT-04", "Real portal-production graceful SIGTERM drain completes in-flight request with HTTP 200", err.message);
  }
} finally {
  await cleanup();
}

printSummaryAndExit("t3_portal_auth_csp_drain");
