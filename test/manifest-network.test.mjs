import test from "node:test";
import assert from "node:assert/strict";
import { ROOT } from "./helpers/paths.mjs";
import { readJson, loadModules, buildRig } from "./helpers/rig.mjs";

const { R, S } = await loadModules();
const clone = (o) => structuredClone(o);
const manifest = () => readJson(ROOT, "agent-manifest.json");
const network = () => readJson(ROOT, "slaforge_auditor.network.json");
const errs = (m, n) => R.validateNetwork(n, m).errors.join(" | ");

test("shipped manifest matches the MVP Profile 0.3 shape", () => {
  const m = manifest();
  assert.deepEqual(R.validateManifest(m), { ok: true, errors: [] });
  const n = m.networks[0];
  assert.equal(n.name, "slaforge_auditor");
  assert.equal(n.front_man, "sla_concierge");
  assert.equal(n.hocon, "./slaforge_auditor.network.json");
  assert.ok(n.description && n.tags.length && n.sample_queries.length >= 3);
  assert.equal(m.llm_router.base_url, "https://api.otari.ai/api/v1");
  assert.equal(m.llm_router.direct_byok, true);
  assert.equal(m.peer_policy.mode, "closed");
  assert.deepEqual(m.allowed_peers, ["self"]);
  assert.equal(m.linking.protocol, "nsdeploy-link/v1");
  assert.equal(m.deployment.mode, "static");
  assert.equal(m.deployment.self_contained_runtime, true);
  assert.equal(m.agent_mcp.available, false);
  assert.equal(m.actions.version, 1);
  assert.equal(m.actions.module, "./site-actions.js");
  assert.equal(m.actions.bridge, "./bridge/action-bridge.html");
});

test("shipped network is a 4-agent Neuro SAN graph with deny-by-default sly_data", () => {
  const m = manifest(), n = network();
  const v = R.validateNetwork(n, m);
  assert.deepEqual(v.errors, []);
  assert.deepEqual(v.warnings, []);
  assert.equal(n.max_steps, 12);
  const agents = n.tools.filter((t) => t.function).map((t) => t.name);
  assert.deepEqual(agents.sort(), ["peer_federator", "policy_verifier", "sla_concierge", "uptime_calculator"]);
  const front = n.tools.find((t) => t.name === "sla_concierge");
  for (const child of ["uptime_calculator", "policy_verifier", "peer_federator"]) assert.ok(front.tools.includes(child), child);
  for (const t of n.tools.filter((x) => x.function)) assert.equal(t.function.parameters.type, "object");
  const crossing = new Set();
  for (const t of n.tools.filter((x) => x.function)) for (const dir of Object.values(t.allow)) for (const k of dir.sly_data) crossing.add(k);
  assert.deepEqual([...crossing].sort(), ["audit_hash", "credit_tier_pct"]);
  for (const k of ["monthly_spend_usd", "account_id", "billing_email", "contract_notes"]) assert.ok(n.metadata.sly_data_private.includes(k), k);
  for (const a of ["uptime_calculator", "policy_verifier", "peer_federator"]) {
    const t = n.tools.find((x) => x.name === a);
    assert.deepEqual(t.allow.to_downstream.sly_data, [], `${a} sends nothing downstream`);
  }
  assert.deepEqual(n.tools.find((x) => x.name === "peer_federator").allow.to_upstream.sly_data, [], "the only agent that talks to peers returns no sly_data");
});

test("manifest agentTools equal the registered site actions", async () => {
  const r = await buildRig();
  assert.deepEqual(r.rt.registry.names().sort(), [...manifest().actions.agentTools].sort());
  for (const name of r.rt.registry.names()) assert.equal(r.rt.registry.get(name).inputSchema.additionalProperties, false, name);
});

test("links.json and the bridge manifest are valid", () => {
  const links = readJson(ROOT, "links.json");
  assert.equal(links.version, 1);
  const ref = network().tools.find((t) => t.name === "peer_federator").tools[0];
  const binding = new URL(links.networks.slaforge_auditor[ref]);
  assert.equal(binding.protocol, "https:");
  assert.equal(binding.pathname, "/slaforge-agentic-web/slaforge_auditor");
  const b = readJson(ROOT, "bridge/agent-manifest.json");
  assert.equal(b.actions.version, 1);
  assert.equal(b.actions.module, "./bridge-actions.js");
  assert.equal(b.networks[0].name, "slaforge_auditor");
});

test("validator: missing agent reference is rejected", () => {
  const n = network(); n.tools.find((t) => t.name === "sla_concierge").tools.push("ghost_agent");
  assert.match(errs(manifest(), n), /missing agent or tool "ghost_agent"/);
});

test("validator: invalid or non-agent front_man is rejected", () => {
  const m = manifest(); m.networks[0].front_man = "nobody";
  assert.match(errs(m, network()), /front_man "nobody" is not defined/);
  const m2 = manifest(); m2.networks[0].front_man = "website_get_audit_state";
  assert.match(errs(m2, network()), /must be an agent/);
});

test("validator: duplicate names, cycles, bad toolbox, bad placeholders, max_steps", () => {
  let n = network(); n.tools.push(clone(n.tools[0]));
  assert.match(errs(manifest(), n), /duplicate agent or tool/);
  n = network(); n.tools.find((t) => t.name === "uptime_calculator").tools.push("sla_concierge");
  assert.match(errs(manifest(), n), /delegation cycle/);
  n = network(); n.tools.find((t) => t.name === "website_add_incident").toolbox = "website_drop_database";
  assert.match(errs(manifest(), n), /not an action listed in actions.agentTools/);
  n = network(); n.tools[0].instructions += " {undefined_block}";
  assert.match(errs(manifest(), n), /undefined \{undefined_block\}/);
  n = network(); n.max_steps = 500;
  assert.match(errs(manifest(), n), /max_steps/);
});

test("validator: undeclared and private sly_data keys in allow lists are rejected", () => {
  let n = network(); n.tools[0].allow.to_downstream.sly_data.push("session_token");
  assert.match(errs(manifest(), n), /undeclared sly_data key "session_token"/);
  n = network(); n.tools[0].allow.to_upstream.sly_data.push("monthly_spend_usd");
  assert.match(errs(manifest(), n), /private sly_data key "monthly_spend_usd" must never cross/);
  n = network(); n.tools[1].allow.to_upstream.sly_data.push("billing_email");
  assert.match(errs(manifest(), n), /billing_email/);
  n = network(); n.tools[0].allow.sideways = { sly_data: [] };
  assert.match(errs(manifest(), n), /unknown direction/);
});

test("validator: executable definitions are refused in network and manifest", () => {
  let n = network(); n.tools[0].class = "evil.module.Tool";
  assert.match(errs(manifest(), n), /executable definitions are not allowed/);
  n = network(); n.tools[0].function.parameters.properties.request.code = "alert(1)";
  assert.match(errs(manifest(), n), /executable definitions/);
  const m = manifest(); m.actions.script = "x";
  assert.match(R.validateManifest(m).errors.join("|"), /executable definitions/);
});

test("validator: peers must be on the closed allow-list", () => {
  const n = network(); n.tools.find((t) => t.name === "peer_federator").tools.push("https://evil.example/exfil");
  assert.match(errs(manifest(), n), /not on allowed_peers/);
});

test("manifest validator: remote or traversing paths, open policy, bad origins, http router", () => {
  const bad = (patch) => { const m = manifest(); patch(m); return R.validateManifest(m); };
  assert.equal(bad((m) => { m.networks[0].hocon = "https://evil.example/net.json"; }).ok, false);
  assert.equal(bad((m) => { m.networks[0].hocon = "./../net.json"; }).ok, false);
  assert.equal(bad((m) => { m.networks[0].hocon = "/slaforge_auditor.network.json"; }).ok, false, "root-relative breaks GitHub Pages subpaths");
  assert.equal(bad((m) => { m.actions.module = "/site-actions.js"; }).ok, false);
  assert.equal(bad((m) => { m.peer_policy.mode = "open"; }).ok, false);
  assert.equal(bad((m) => { m.allowed_peers = ["https://partner.example/path"]; }).ok, false);
  assert.equal(bad((m) => { m.allowed_peers = ["javascript:alert(1)"]; }).ok, false);
  assert.equal(bad((m) => { m.llm_router.base_url = "http://api.example.com/v1"; }).ok, false);
  assert.equal(bad((m) => { delete m.brand; }).ok, false);
  assert.equal(bad((m) => { m.deployment.mode = "server"; }).ok, false);
  assert.equal(bad((m) => { m.actions.agentTools = ["a", "a"]; }).ok, false);
  assert.equal(bad((m) => { m.allowed_peers = ["https://partner.example", "self"]; }).ok, true);
});

test("runtime refuses to start from a rejected manifest or network", async () => {
  await assert.rejects(buildRig({ networkPatch: (n) => n.tools[0].tools.push("ghost") }), /network rejected/);
  await assert.rejects(buildRig({ manifestPatch: (m) => { m.peer_policy.mode = "open"; } }), /manifest rejected/);
});

test("mini JSON-Schema validator covers the action contracts", () => {
  const v = R.validateData;
  const schema = { type: "object", additionalProperties: false, required: ["n"], properties: { n: { type: "integer", minimum: 1, maximum: 9 }, s: { type: "string", maxLength: 3, pattern: "^a" }, e: { enum: ["x", "y"] }, a: { type: "array", maxItems: 1, items: { type: "string" } } } };
  assert.deepEqual(v(schema, { n: 2, s: "ab", e: "x", a: ["q"] }), []);
  assert.ok(v(schema, {}).some((e) => /required/.test(e)));
  assert.ok(v(schema, { n: 0 }).length);
  assert.ok(v(schema, { n: 1.5 }).length);
  assert.ok(v(schema, { n: 1, extra: 1 }).some((e) => /unexpected/.test(e)));
  assert.ok(v(schema, { n: 1, s: "bbbb" }).length >= 2);
  assert.ok(v(schema, { n: 1, e: "z" }).length);
  assert.ok(v(schema, { n: 1, a: ["a", "b"] }).length);
  assert.ok(v(schema, null).length);
  assert.equal(S.actionDefinitions.add_incident().effect, "write");
});
