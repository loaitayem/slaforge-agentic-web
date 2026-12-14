// Builds a runtime rig from any copy of the project (the real folder, or a mutated temp copy).
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT } from "./paths.mjs";

export const readJson = (root, rel) => JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));

export async function loadModules(root = ROOT) {
  const u = (p) => pathToFileURL(path.join(root, p)).href;
  return {
    R: await import(u("runtime/oaw-runtime.mjs")),
    B: await import(u("runtime/byok.mjs")),
    A: await import(u("src/audit-agents.mjs")),
    S: await import(u("site-actions.js")),
    E: await import(u("src/sla-engine.mjs")),
    C: await import(u("src/receipt.mjs")),
    Core: await import(u("src/app-core.mjs")),
    Store: await import(u("src/audit-store.mjs")),
    Bridge: await import(u("bridge/bridge-actions.js")),
  };
}

export async function buildRig({ root = ROOT, scenario = "multi-region-db", hooks = {}, peerTransport, limits, manifestPatch, networkPatch, now } = {}) {
  const M = await loadModules(root);
  const manifest = readJson(root, "agent-manifest.json");
  const network = readJson(root, "slaforge_auditor.network.json");
  if (manifestPatch) manifestPatch(manifest);
  if (networkPatch) networkPatch(network);
  const rt = new M.R.NetworkRuntime({
    manifest, network, limits, now,
    hooks: { confirmAction: async () => true, consentPeer: async () => true, ...hooks },
    peerTransport: peerTransport || { call: async ({ action, args }) => ({ ok: true, action, echo: args, credit_pct: "10.00" }) },
  });
  M.S.registerActions({ register: (d) => rt.registry.register(d) });
  M.A.installDeterministicAgents(rt);
  M.Core.App.store.loadScenario(scenario);
  const priv = M.Store.SCENARIOS[scenario].private;
  for (const [k, v] of Object.entries(priv)) rt.sly.set(k, v);
  return { rt, manifest, network, ...M, priv, store: M.Core.App.store };
}

export function privateNeedles(priv) {
  return [priv.monthly_spend_usd, "48,000", "$12,000", priv.account_id, priv.billing_email, priv.contract_notes].filter(Boolean);
}
