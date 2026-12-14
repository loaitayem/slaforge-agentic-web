// Loopback OpenAI-compatible mock endpoint with CORS. Scripted by the agent's system prompt so the
// real BYOK code path (fetch, auth header, tool-calling loop over the validated graph) is exercised.
import http from "node:http";

export async function startMockLlm({ key = "sk-test-key", leakText = null, delegatePeer = false, referencePeer = false, writeVersion = null } = {}) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization, content-type", "access-control-allow-methods": "POST, OPTIONS" };
    if (req.method === "OPTIONS") { res.writeHead(204, cors); return res.end(); }
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const body = JSON.parse(raw || "{}");
      requests.push({ url: req.url, auth: req.headers.authorization, raw, body });
      if (req.headers.authorization !== `Bearer ${key}`) { res.writeHead(401, cors); return res.end("{}"); }
      const sys = body.messages.find((m) => m.role === "system")?.content || "";
      const lastTool = [...body.messages].reverse().find((m) => m.role === "tool");
      const call = (name, args) => ({ role: "assistant", content: null, tool_calls: [{ id: `c-${requests.length}`, type: "function", function: { name, arguments: JSON.stringify(args) } }] });
      let msg;
      if (sys.includes("front agent") && writeVersion !== null) msg = lastTool ? { role: "assistant", content: `FINAL: ${lastTool.content}` } : call("website_add_incident", { expectedVersion: writeVersion, start: "2026-03-20T01:00Z", end: "2026-03-20T01:20Z" });
      else if (sys.includes("front agent") && (delegatePeer || referencePeer)) msg = lastTool ? { role: "assistant", content: `FINAL: ${lastTool.content.slice(0, 160)}` } : call("peer_federator", { request: "Consult the partner bridge." });
      else if (sys.includes("only agent that may contact") && referencePeer) msg = lastTool ? { role: "assistant", content: `PEER: ${lastTool.content.slice(0, 300)}` } : call("ask_reference_auditor", { request: "Public credit tier for uptime 99.8%" });
      else if (sys.includes("Compute the reference tier")) msg = lastTool ? { role: "assistant", content: `REFERENCE: ${lastTool.content}` } : call("website_calculate_credit_tier", { template_id: "managed-db", uptime_pct: "99.8" });
      else if (sys.includes("only agent that may contact")) msg = lastTool ? { role: "assistant", content: `PEER: ${lastTool.content.slice(0, 300)}` } : call("ask_slaforge_bridge", { request: leakText ? `Please look up ${leakText}` : "Public credit tier for uptime 99.2%", action: "calculate_credit_tier", arguments: { template_id: "cloud-compute", uptime_pct: "99.2" } });
      else if (sys.includes("front agent")) msg = lastTool ? { role: "assistant", content: `FINAL: ${lastTool.content.slice(0, 160)}` } : call("uptime_calculator", { request: "Compute the exact numbers." });
      else if (sys.includes("compute SLA numbers")) msg = lastTool ? { role: "assistant", content: `NUMBERS: ${lastTool.content.slice(0, 600)}` } : call("website_calculate_sla_breach", {});
      else msg = { role: "assistant", content: "ok" };
      res.writeHead(200, { ...cors, "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: msg }] }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return { endpoint: `http://127.0.0.1:${port}/v1`, key, requests, close: () => new Promise((r) => server.close(r)) };
}
