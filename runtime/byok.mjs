// Optional visitor BYOK mode: OpenAI-compatible chat completions with tool calling over the same
// validated network graph. The key lives only in this closure (never in storage, never sent to peers).
import { expandInstructions } from "./oaw-runtime.mjs";

export const DEFAULT_ROUTER = "https://api.otari.ai/api/v1";

function isLoopback(u) { return ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname); }

export function normalizeEndpoint(raw) {
  let u;
  try { u = new URL(String(raw).trim()); } catch { throw new Error("endpoint must be a valid URL"); }
  if (u.username || u.password) throw new Error("endpoint must not contain credentials");
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopback(u))) throw new Error("endpoint must be https (http only for loopback testing)");
  return u.href.replace(/\/$/, "");
}

export function createLlmDriver({ endpoint, apiKey, model, fetchImpl = globalThis.fetch.bind(globalThis), maxStepsCap = 12 }) {
  const base = normalizeEndpoint(endpoint);
  const key = String(apiKey || "");
  if (!key) throw new Error("API key required for BYOK mode");
  if (!model) throw new Error("model name required");

  async function chat(rt, messages, tools) {
    const prompt = { model, messages, tools: tools.length ? tools : undefined, tool_choice: tools.length ? "auto" : undefined };
    const leaks = rt.scan(JSON.stringify(prompt));
    if (leaks.length) {
      rt.firewall.note("llm-egress", { from: "runtime", to: base, key: leaks.join(","), reason: "LLM request would contain private or contact data" });
      throw new Error(`blocked: LLM request would contain ${leaks.join(", ")}`);
    }
    const body = JSON.stringify({ ...prompt, temperature: 0 });
    rt.ledger.record("llm", base, body);
    const res = await fetchImpl(`${base}/chat/completions`, {
      method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${key}` }, body, signal: rt.workSignal(), credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
    });
    if (!res.ok) throw new Error(`LLM endpoint answered ${res.status}`);
    const json = await res.json();
    const msg = json?.choices?.[0]?.message;
    if (!msg) throw new Error("LLM endpoint returned no message");
    return msg;
  }

  function toolsFor(rt, agentName) {
    const def = rt.defs.get(agentName);
    const out = [], route = new Map();
    for (const ref of def.tools || []) {
      const t = rt.defs.get(ref);
      if (t?.function) { out.push({ type: "function", function: { name: ref, description: t.function.description, parameters: t.function.parameters } }); route.set(ref, { kind: "agent", ref }); }
      else if (t?.toolbox) {
        const action = t.toolbox.replace(/^website_/, ""), a = rt.registry.get(action);
        if (!a) continue;
        out.push({ type: "function", function: { name: t.name, description: a.description, parameters: a.inputSchema } }); route.set(t.name, { kind: "action", action });
      } else if (rt.peerRef(ref)) {
        const peer = rt.peerRef(ref);
        const baseName = `ask_${peer.name.slice(0, 54)}`;
        let fname = baseName, suffix = 1;
        while (route.has(fname) || def.tools.includes(fname)) fname = `${baseName}_${suffix++}`;
        const required = peer.origin === "self" ? ["request", "action"] : ["request"];
        out.push({ type: "function", function: { name: fname, description: "Ask an allow-listed peer a read-only question after visitor consent. Use only public facts.", parameters: { type: "object", additionalProperties: false, required, properties: { request: { type: "string", maxLength: 140 }, action: { type: "string" }, arguments: { type: "object" } } } } });
        route.set(fname, { kind: "peer", ref });
      }
    }
    return { out, route };
  }

  return {
    mode: "byok", endpoint: base, model,
    async runAgent(rt, name, request, depth) {
      const def = rt.defs.get(name);
      const { out, route } = toolsFor(rt, name);
      const messages = [{ role: "system", content: expandInstructions(rt.network, def.instructions) }, { role: "user", content: String(request) }];
      const steps = Math.min(rt.network.max_steps || 12, maxStepsCap);
      for (let step = 0; step < steps; step++) {
        rt.checkBudget();
        const msg = await chat(rt, messages, out);
        messages.push(msg);
        const calls = msg.tool_calls || [];
        if (!calls.length) return { text: String(msg.content ?? "") };
        for (const call of calls) {
          let args = {};
          try { args = JSON.parse(call.function?.arguments || "{}"); } catch { args = null; }
          const r = route.get(call.function?.name);
          let result;
          if (!r || args === null) result = { status: "error", error: "unknown tool or malformed arguments" };
          else if (r.kind === "agent") { const sub = await rt.callAgent(r.ref, args.request ?? JSON.stringify(args), { caller: name, depth: depth + 1 }); result = { status: "succeeded", result: sub.text }; }
          else if (r.kind === "action") result = await rt.callTool(name, r.action, args);
          else result = await rt.callPeer(name, r.ref, args, depth);
          // a blocked call must not be echoed back to the model: scrub its arguments from the history
          if (result.status === "error" && /^blocked/.test(result.error || "")) call.function.arguments = JSON.stringify({ redacted: "blocked by the sly_data firewall" });
          messages.push({ role: "tool", tool_call_id: call.id, content: JSON.stringify(result).slice(0, 12000) });
        }
      }
      return { text: "Stopped: max_steps reached." };
    },
  };
}
