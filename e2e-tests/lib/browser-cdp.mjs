// Zero-dependency Node 22 + Chromium CDP helper for opaque-box E2E tests.
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

let passCount = 0;
let failCount = 0;

export function reportPass(id, desc) {
  passCount++;
  console.log(`[PASS] ${id} ${desc}`);
}

export function reportFail(id, desc, reason) {
  failCount++;
  const clean = String(reason ?? "assertion failed").replace(/[\r\n]+/g, " ").slice(0, 320);
  console.log(`[FAIL] ${id} ${desc} — ${clean}`);
}

export function getCounts() {
  return { passCount, failCount };
}

export function printSummaryAndExit(suiteName) {
  console.log(`=== ${suiteName} SUMMARY: PASS=${passCount} FAIL=${failCount} ===`);
  process.exit(failCount > 0 ? 1 : 0);
}

const activeBrowserCleanups = new Set();

export async function closeAllBrowsers() {
  await Promise.allSettled([...activeBrowserCleanups].map((fn) => fn()));
}

export async function launchBrowser(options = {}) {
  const { handleSignals = true } = options;
  const executable = options.executable || process.env.IPN_TEST_CHROME || "/usr/bin/google-chrome";
  const profile = await mkdtemp(join(tmpdir(), `ipn-e2e-chrome-${process.pid}-`));
  const extraArgs = options.extraArgs || [];
  const chrome = spawn(
    executable,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-address=127.0.0.1",
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      ...extraArgs,
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] }
  );

  let ws = null;
  let rejectAllPending = () => {};
  let teardownPromise = null;

  const onSignal = (sig) => {
    teardown().finally(() => process.exit(sig === "SIGINT" ? 130 : 143));
  };

  function teardown() {
    if (teardownPromise) return teardownPromise;
    teardownPromise = (async () => {
      if (handleSignals) {
        process.off("SIGINT", onSignal);
        process.off("SIGTERM", onSignal);
      }
      rejectAllPending(new Error("Browser closing"));
      try {
        if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
          ws.close();
        }
      } catch {
        // ignore close errors
      }
      if (chrome.exitCode === null && chrome.signalCode === null) {
        chrome.kill("SIGTERM");
        const exited = await Promise.race([
          new Promise((r) => chrome.once("exit", () => r(true))),
          sleep(2000).then(() => false),
        ]);
        if (!exited && chrome.exitCode === null && chrome.signalCode === null) {
          chrome.kill("SIGKILL");
          await Promise.race([
            new Promise((r) => chrome.once("exit", () => r(true))),
            sleep(500).then(() => false),
          ]);
        }
      }
      await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
      activeBrowserCleanups.delete(teardown);
    })();
    return teardownPromise;
  }

  activeBrowserCleanups.add(teardown);
  if (handleSignals) {
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);
  }

  let launchError = null;
  let starting = true;
  let launchDiag = "";
  chrome.on("error", (err) => {
    launchError = err;
  });
  chrome.stderr.on("data", (chunk) => {
    if (starting) {
      launchDiag = (launchDiag + chunk.toString()).slice(-4096);
    }
  });

  async function until(fn, label, ms = 12000) {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (launchError) throw launchError;
      if (chrome.exitCode !== null || chrome.signalCode !== null) {
        throw new Error(`Chrome exited before ${label}${starting ? `\n${launchDiag}` : ""}`);
      }
      const val = await fn();
      if (val) return val;
      await sleep(80);
    }
    throw new Error(`Timed out waiting for ${label}${starting ? `\n${launchDiag}` : ""}`);
  }

  try {
    const port = await until(async () => {
      try {
        const txt = await readFile(join(profile, "DevToolsActivePort"), "utf8");
        const n = Number(txt.split("\n")[0]);
        return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 0;
      } catch {
        return 0;
      }
    }, "Chrome DevToolsActivePort", 25000);

    const tabs = await until(async () => {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/list`, {
          signal: AbortSignal.timeout(1500),
        });
        if (!res.ok) return null;
        const list = await res.json();
        return Array.isArray(list) && list.some((x) => x.type === "page") ? list : null;
      } catch {
        return null;
      }
    }, "Chrome page list", 15000);

    starting = false;
    launchDiag = "";
    const pageTab = tabs.find((x) => x.type === "page");
    if (!pageTab) throw new Error("No Chrome page target found");

    ws = new WebSocket(pageTab.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", (e) => reject(new Error(e.message || "WebSocket error")), { once: true });
    });

    let seq = 0;
    const pending = new Map();
    const consoleErrors = [];

    rejectAllPending = (err) => {
      for (const [id, p] of pending.entries()) {
        clearTimeout(p.timer);
        pending.delete(id);
        p.reject(err);
      }
    };

    ws.addEventListener("close", () => {
      rejectAllPending(new Error("CDP WebSocket closed unexpectedly"));
    });
    ws.addEventListener("error", (e) => {
      rejectAllPending(new Error(e?.message || "CDP WebSocket error"));
    });
    chrome.once("exit", (code, signal) => {
      rejectAllPending(new Error(`Chrome exited unexpectedly (code=${code}, signal=${signal})`));
    });

    ws.addEventListener("message", (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && pending.has(msg.id)) {
        const p = pending.get(msg.id);
        clearTimeout(p.timer);
        pending.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message));
        else p.resolve(msg.result);
      } else if (msg.method === "Runtime.exceptionThrown") {
        consoleErrors.push(msg.params?.exceptionDetails?.text || "Runtime.exceptionThrown");
      }
    });

    function cmd(method, params = {}, timeoutMs = 15000) {
      const id = ++seq;
      return new Promise((resolve, reject) => {
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          reject(new Error(`CDP WebSocket not open for ${method}`));
          return;
        }
        const timer = setTimeout(() => {
          if (pending.has(id)) {
            pending.delete(id);
            reject(new Error(`CDP command timed out after ${timeoutMs}ms: ${method}`));
          }
        }, timeoutMs);
        pending.set(id, { resolve, reject, timer });
        try {
          ws.send(JSON.stringify({ id, method, params }));
        } catch (err) {
          clearTimeout(timer);
          pending.delete(id);
          reject(err);
        }
      });
    }

    async function evaluate(expression) {
      const res = await cmd("Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (res.exceptionDetails) {
        throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
      }
      return res.result?.value;
    }

    async function navigate(url) {
      await cmd("Page.navigate", { url });
    }

    async function waitText(text, ms = 10000) {
      await until(
        () => evaluate(`Boolean(document.body && document.body.innerText.includes(${JSON.stringify(text)}))`),
        `text "${text}"`,
        ms
      );
    }

    async function clickButtonText(text) {
      const ok = await evaluate(
        `(()=>{const b=[...document.querySelectorAll('button')].find(e=>e.textContent.trim()===${JSON.stringify(text)});if(!b)return false;b.click();return true;})()`
      );
      if (!ok) throw new Error(`Button not found: "${text}"`);
    }

    async function fillById(id, value) {
      const ok = await evaluate(
        `(()=>{const el=document.getElementById(${JSON.stringify(id)});if(!el)return false;el.value=${JSON.stringify(value)};el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));return true;})()`
      );
      if (!ok) throw new Error(`Element not found: #${id}`);
    }

    await cmd("Page.enable");
    await cmd("Runtime.enable");

    return {
      cmd,
      evaluate,
      navigate,
      waitText,
      clickButtonText,
      fillById,
      until,
      consoleErrors,
      close: teardown,
    };
  } catch (err) {
    await teardown();
    throw err;
  }
}
