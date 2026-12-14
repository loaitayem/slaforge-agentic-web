// Minimal Chrome DevTools Protocol driver over Node's built-in WebSocket. No npm packages.
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const CHROME = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

export async function launchChrome() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "slaforge-chrome-"));
  const proc = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--window-size=1280,800", "about:blank"], { stdio: "ignore" });
  let wsUrl;
  for (let i = 0; i < 100 && !wsUrl; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try { const [port, p] = (await fs.readFile(path.join(dir, "DevToolsActivePort"), "utf8")).split("\n"); wsUrl = `ws://127.0.0.1:${port}${p}`; } catch { /* not yet */ }
  }
  if (!wsUrl) { proc.kill(); throw new Error("Chrome did not start"); }
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let id = 0;
  const pending = new Map(), listeners = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) { const p = pending.get(msg.id); pending.delete(msg.id); msg.error ? p.rej(new Error(`${msg.error.message}`)) : p.res(msg.result); }
    else if (msg.method) for (const l of listeners) l(msg);
  };
  const send = (method, params = {}, sessionId) => new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params, sessionId })); });
  const exited = new Promise((r) => proc.once("exit", r));
  const close = async () => {
    try { await send("Browser.close"); } catch { /* ignore */ }
    ws.close(); proc.kill();
    await Promise.race([exited, new Promise((r) => setTimeout(r, 4000))]);
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => {});
  };
  return { send, on: (l) => listeners.push(l), close };
}

/** Open a page, collecting console/page errors, failed loads, and every requested URL. */
export async function openPage(chrome, url, { width = 1280, height = 800, mobile = false } = {}) {
  const { targetId } = await chrome.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await chrome.send("Target.attachToTarget", { targetId, flatten: true });
  const s = (m, p) => chrome.send(m, p, sessionId);
  const events = { console: [], pageErrors: [], logErrors: [], requests: [], badResponses: [], failed: [] };
  chrome.on((msg) => {
    if (msg.sessionId !== sessionId) return;
    const p = msg.params;
    if (msg.method === "Runtime.consoleAPICalled" && ["error", "warning", "assert"].includes(p.type)) events.console.push(`${p.type}: ${p.args.map((a) => a.value ?? a.description).join(" ")}`);
    if (msg.method === "Runtime.exceptionThrown") events.pageErrors.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
    if (msg.method === "Log.entryAdded" && ["error", "warning"].includes(p.entry.level)) events.logErrors.push(`${p.entry.level}: ${p.entry.text} ${p.entry.url || ""}`);
    if (msg.method === "Network.requestWillBeSent") events.requests.push(p.request.url);
    if (msg.method === "Network.responseReceived" && p.response.status >= 400) events.badResponses.push(`${p.response.status} ${p.response.url}`);
    if (msg.method === "Network.loadingFailed") events.failed.push(`${p.errorText} ${p.requestId} ${p.blockedReason || ""}`);
  });
  await Promise.all([s("Runtime.enable"), s("Log.enable"), s("Network.enable"), s("Page.enable")]);
  await s("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile });
  await s("Page.navigate", { url });
  const evaluate = async (expression) => {
    const r = await s("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`evaluate failed: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    return r.result.value;
  };
  const waitFor = async (expression, timeout = 15000, label = expression) => {
    const t0 = Date.now();
    for (;;) {
      let v; try { v = await evaluate(expression); } catch { v = false; }
      if (v) return v;
      if (Date.now() - t0 > timeout) throw new Error(`timeout waiting for: ${label}`);
      await new Promise((r) => setTimeout(r, 60));
    }
  };
  const screenshot = async (file) => { const r = await s("Page.captureScreenshot", { format: "png" }); await fs.writeFile(file, Buffer.from(r.data, "base64")); };
  return { evaluate, waitFor, events, screenshot, close: () => chrome.send("Target.closeTarget", { targetId }) };
}
