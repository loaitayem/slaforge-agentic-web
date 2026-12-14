// Action bridge: serve read-only actions to other agent sites, and call other sites' bridges.
// Wire contract (nsdeploy-actions-v1): the bridge page posts {type:"ready"} to its opener/parent,
// the caller answers {type:"connect"} with a MessageChannel port, then "catalog" and "execute"
// requests travel over that port. Bridge execution never receives sly_data.
import { ActionRegistry, validateData } from "./oaw-runtime.mjs";

export const PROTOCOL = "nsdeploy-actions-v1";
const MAX_RESULT_BYTES = 100000;

function cloneData(v) { return JSON.parse(JSON.stringify(v ?? null)); }

/** Serve the bridge from inside action-bridge.html (runs in a hidden frame on the publisher's origin). */
export async function serveActionBridge() {
  const base = new URL("./", location.href);
  const res = await fetch(new URL("./agent-manifest.json", base));
  if (!res.ok) throw new Error("cannot load bridge manifest");
  const manifest = await res.json();
  if (manifest.actions?.version !== 1 || typeof manifest.actions.module !== "string") throw new Error("bridge manifest has no action module");
  const modUrl = new URL(manifest.actions.module, base);
  if (modUrl.origin !== location.origin) throw new Error("action modules must be same-origin");
  const registry = new ActionRegistry({});
  const mod = await import(modUrl.href);
  if (typeof mod.registerActions !== "function") throw new Error("action module must export registerActions");
  await mod.registerActions({ register: (def) => registry.register(def) });

  const peer = window.opener || (window.parent !== window ? window.parent : null);
  if (!peer) { document.body.textContent = "Open this page through an agent action."; return; }
  let connected = false;
  const ready = () => { if (!connected) peer.postMessage({ protocol: PROTOCOL, type: "ready" }, "*"); };
  const timer = setInterval(ready, 250);
  ready();
  window.addEventListener("pagehide", () => clearInterval(timer), { once: true });
  const seen = new Set();
  window.addEventListener("message", (event) => {
    if (connected || event.source !== peer || event.origin === "null" || event.data?.protocol !== PROTOCOL || event.data?.type !== "connect" || event.ports.length !== 1) return;
    connected = true; clearInterval(timer);
    const caller = event.origin;
    // only read-only actions are ever exposed, and only to the origins they list
    const allowed = [...registry.entries.values()].filter((e) => e.effect === "read" && (e.callerOrigins.includes("*") || e.callerOrigins.includes(caller)));
    const port = event.ports[0];
    port.onmessage = async ({ data }) => {
      const id = data?.id;
      if (!Number.isSafeInteger(id)) return;
      try {
        if (data.type === "catalog") {
          port.postMessage({ id, ok: true, value: allowed.map(({ name, description, inputSchema, effect }) => ({ name, description, inputSchema, effect })) });
          return;
        }
        if (data.type !== "execute") throw new Error("unknown request type");
        const entry = allowed.find((e) => e.name === data.name);
        if (!entry) throw new Error("Action is not exposed to this caller.");
        if (typeof data.requestId !== "string" || data.requestId.length > 200 || seen.has(data.requestId)) throw new Error("Invalid or repeated request ID.");
        seen.add(data.requestId);
        const errs = validateData(entry.inputSchema, data.args ?? {});
        if (errs.length) throw new Error(`invalid arguments: ${errs.slice(0, 3).join("; ")}`);
        // slyData from the caller is ignored on purpose: bridge actions run with an empty sly_data.
        const raw = await entry.execute(cloneData(data.args ?? {}), { slyData: {}, confirmed: false, callerOrigin: caller });
        const value = cloneData(raw);
        if (value && typeof value === "object") delete value.sly_data;
        if (JSON.stringify(value).length > MAX_RESULT_BYTES) throw new Error("result too large");
        port.postMessage({ id, ok: true, value });
      } catch (error) { port.postMessage({ id, ok: false, error: String(error.message || error) }); }
    };
    port.start();
  });
}

/** Caller side: talk to another site's bridge page through a hidden, sandboxed frame. */
export class ActionBridgeClient {
  constructor(url) { this.url = new URL(url, location.href).href; this.pending = new Map(); this.seq = 0; }

  async connect(timeoutMs = 10000, signal) {
    signal?.throwIfAborted();
    const origin = new URL(this.url).origin;
    this.frame = document.createElement("iframe");
    this.frame.hidden = true;
    this.frame.title = "Site action bridge";
    // a foreign peer gets a sandboxed, referrer-less frame; our own bridge is first-party code
    if (origin !== location.origin) { this.frame.setAttribute("sandbox", "allow-scripts allow-same-origin"); this.frame.setAttribute("referrerpolicy", "no-referrer"); }
    let cleanup = () => {};
    const ready = new Promise((resolve, reject) => {
      const timer = setTimeout(() => { cleanup(); reject(new Error("Action bridge unavailable (framing, CORS or network); nothing was sent.")); }, timeoutMs);
      const abort = () => { cleanup(); reject(signal.reason); };
      const receive = (event) => {
        if (event.source !== this.frame.contentWindow || event.origin !== origin || event.data?.protocol !== PROTOCOL || event.data?.type !== "ready") return;
        const channel = new MessageChannel();
        this.port = channel.port1;
        this.port.onmessage = ({ data }) => {
          const p = this.pending.get(data?.id);
          if (!p) return;
          this.pending.delete(data.id); clearTimeout(p.timer);
          data.ok ? p.resolve(data.value) : p.reject(new Error(data.error));
        };
        event.source.postMessage({ protocol: PROTOCOL, type: "connect" }, origin, [channel.port2]);
        cleanup(); resolve();
      };
      cleanup = () => { clearTimeout(timer); window.removeEventListener("message", receive); signal?.removeEventListener("abort", abort); };
      window.addEventListener("message", receive);
      signal?.addEventListener("abort", abort, { once: true });
    });
    ready.catch(() => {});
    this.frame.src = this.url;
    document.body.append(this.frame);
    try { await ready; } catch (e) { this.dispose(); throw e; }
  }

  request(type, payload = {}, timeoutMs = 15000) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error("Peer response timed out; outcome unknown.")); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.port.postMessage({ ...payload, id, type });
    });
  }

  dispose() {
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error("Action bridge closed.")); }
    this.pending.clear();
    this.port?.close(); this.port = null;
    this.frame?.remove(); this.frame = null;
  }
}

/** Peer transport used by NetworkRuntime: one fresh frame per call, always disposed. */
export function createBridgeTransport({ selfBase }) {
  async function withCatalog(url, signal, use) {
    const client = new ActionBridgeClient(url);
    const close = () => client.dispose();
    try {
      await client.connect(10000, signal);
      signal?.throwIfAborted();
      signal?.addEventListener("abort", close, { once: true });
      const catalog = await client.request("catalog");
      if (!Array.isArray(catalog) || catalog.length > 80 || catalog.some((item) => !item || typeof item !== "object")) {
        throw new Error("invalid peer action catalog");
      }
      return await use(catalog, (name, args, requestId) => {
        signal?.throwIfAborted();
        return client.request("execute", { name, args, requestId, slyData: {} });
      });
    } finally {
      signal?.removeEventListener("abort", close);
      close();
    }
  }
  return {
    withCatalog,
    async call({ peer, action, args, requestId, signal }) {
      const base = peer === "self" ? selfBase : peer;
      const url = new URL("bridge/action-bridge.html", `${String(base).replace(/\/$/, "")}/`).href;
      return withCatalog(url, signal, (catalog, execute) => {
        if (!catalog.some((c) => c.name === action && c.effect === "read")) throw new Error(`peer does not expose a read action "${action}"`);
        return execute(action, args, requestId);
      });
    },
  };
}
