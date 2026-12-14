import test from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ROOT } from "./helpers/paths.mjs";
import { buildRig, privateNeedles, readJson } from "./helpers/rig.mjs";

const T0 = Date.parse("2026-04-10T12:00:00Z");
const inc = (v, extra = {}) => ({ expectedVersion: v, start: "2026-03-20T01:00:00Z", end: "2026-03-20T01:20:00Z", ...extra });

test("add_incident: current expectedVersion succeeds and bumps the version", async () => {
  const { rt, store } = await buildRig();
  const v = store.version, n = store.incidents.length;
  const r = await rt.registry.invoke("add_incident", inc(v));
  assert.equal(r.status, "succeeded");
  assert.equal(r.result.ok, true);
  assert.equal(r.result.newVersion, v + 1);
  assert.equal(store.incidents.length, n + 1);
});

test("add_incident: stale expectedVersion is refused with version_conflict and changes nothing", async () => {
  const { rt, store } = await buildRig();
  const before = JSON.stringify(store.snapshot());
  const r = await rt.registry.invoke("add_incident", inc(store.version - 1));
  assert.equal(r.status, "succeeded");
  assert.equal(r.result.ok, false);
  assert.equal(r.result.reason, "version_conflict");
  assert.equal(r.result.currentVersion, store.version);
  assert.equal(JSON.stringify(store.snapshot()), before);
  const ahead = await rt.registry.invoke("add_incident", inc(store.version + 5));
  assert.equal(ahead.result.reason, "version_conflict", "a future version is also wrong");
});

test("add_incident: expectedVersion is required and typed; bad timestamps are refused", async () => {
  const { rt, store } = await buildRig();
  const missing = await rt.registry.invoke("add_incident", { start: "2026-03-20T01:00:00Z", end: "2026-03-20T01:20:00Z" });
  assert.equal(missing.status, "error");
  assert.match(missing.error, /expectedVersion: required/);
  assert.equal((await rt.registry.invoke("add_incident", inc("2"))).status, "error");
  assert.equal((await rt.registry.invoke("add_incident", inc(store.version, { start: "yesterday" }))).status, "error");
  assert.equal((await rt.registry.invoke("add_incident", inc(store.version, { end: "2026-03-20T00:00:00Z" }))).result.reason, "invalid_incident");
  assert.equal((await rt.registry.invoke("add_incident", { ...inc(store.version), extra: 1 })).status, "error");
});

test("two agents racing on one version: exactly one write wins", async () => {
  const { rt, store } = await buildRig();
  const v = store.version;
  const [a, b] = await Promise.all([rt.registry.invoke("add_incident", inc(v)), rt.registry.invoke("add_incident", inc(v, { start: "2026-03-21T01:00:00Z", end: "2026-03-21T01:05:00Z" }))]);
  assert.deepEqual([a.result.ok, b.result.ok].sort(), [false, true]);
});

test("seal_claim_dossier: irreversible effect always asks the human; declining changes nothing", async () => {
  let prompts = 0;
  const { rt, store } = await buildRig({ hooks: { confirmAction: async (i) => { prompts++; assert.equal(i.effect, "irreversible"); return false; } } });
  const v = store.version;
  const r = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: v });
  assert.equal(r.status, "cancelled");
  assert.equal(prompts, 1);
  assert.equal(store.sealed, null);
  assert.equal(store.version, v);
  assert.equal(rt.sly.has("claim_dossier"), false);
});

test("seal_claim_dossier: a stale expectedVersion is refused BEFORE the confirmation modal opens", async () => {
  let prompts = 0;
  const { rt, store } = await buildRig({ hooks: { confirmAction: async () => { prompts++; return true; } } });
  const r = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version - 1 });
  assert.equal(r.status, "succeeded");
  assert.equal(r.result.reason, "version_conflict");
  assert.equal(prompts, 0);
  assert.equal(store.sealed, null);
});

test("seal_claim_dossier: execute refuses to run without the runtime's confirmation flag", async () => {
  const { rt, S, store } = await buildRig();
  const def = S.actionDefinitions.seal_claim_dossier();
  const direct = await def.execute({ expectedVersion: 1 }, { slyData: {}, confirmed: false });
  assert.equal(direct.ok, false);
  assert.equal(direct.reason, "confirmation_required");
  assert.equal(rt.registry.get("seal_claim_dossier").effect, "irreversible");
  const noHook = new rt.constructor({ manifest: rt.manifest, network: rt.network, hooks: {} });
  S.registerActions({ register: (d) => noHook.registry.register(d) });
  const r = await noHook.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
  assert.equal(r.status, "cancelled", "no confirm hook means no sealing");
});

test("seal: confirmed seal returns only a receipt hash to the agent; dossier and private fields stay in sly_data", async () => {
  const { rt, store, priv, C } = await buildRig({ now: undefined });
  store.asOf = "2026-04-10T12:00:00Z";
  const v = store.version;
  const r = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: v });
  assert.equal(r.status, "succeeded");
  assert.equal(r.result.ok, true);
  assert.match(r.result.receipt_sha256, /^[0-9a-f]{64}$/);
  const agentSees = JSON.stringify(r);
  for (const n of privateNeedles(priv)) assert.ok(!agentSees.includes(n), `agent result leaked ${n}`);
  assert.equal("sly_data" in r.result, false);
  assert.equal(store.sealed.receipt_sha256, r.result.receipt_sha256);
  const dossier = JSON.parse(rt.sly.get("claim_dossier"));
  assert.equal(dossier.payload.private.account_id, priv.account_id);
  assert.equal(dossier.payload.private.credit_usd, "$12,000.00");
  assert.equal(dossier.payload.audit_version, v);
  assert.equal((await C.verifyDossier(dossier)).ok, true);
  assert.match(rt.sly.get("claim_dossier_md"), /\*\*25.00% service credit\*\*/);
  const again = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
  assert.equal(again.result.reason, "audit_sealed");
  assert.equal((await rt.registry.invoke("add_incident", inc(store.version))).result.reason, "audit_sealed");
  // the dossier can never cross an agent boundary
  const crossing = rt.firewall.filter(rt.sly.snapshot(), { direction: "up", from: "uptime_calculator", to: "sla_concierge" });
  assert.deepEqual(Object.keys(crossing).sort(), ["audit_hash", "credit_tier_pct"]);
});

test("receipt: SHA-256 equals an independent node:crypto digest of the canonical payload", async () => {
  const { rt, store, C } = await buildRig();
  const r = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
  const dossier = JSON.parse(rt.sly.get("claim_dossier"));
  const canon = C.canonicalJson(dossier.payload);
  assert.equal(createHash("sha256").update(canon, "utf8").digest("hex"), dossier.receipt.sha256);
  assert.equal(dossier.receipt.sha256, r.result.receipt_sha256);
  const viaWebCrypto = Buffer.from(await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(canon))).toString("hex");
  assert.equal(viaWebCrypto, dossier.receipt.sha256, "the browser primitive (crypto.subtle) gives the same hash");
  assert.equal(globalThis.crypto.subtle.constructor.name, "SubtleCrypto", "real WebCrypto, not a stub");
});

test("receipt: known-answer vectors for SHA-256 and canonical JSON", async () => {
  const { C } = await buildRig();
  assert.equal(await C.sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(await C.sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(C.canonicalJson({ b: [1, { z: 1, a: 2 }], a: "x" }), '{"a":"x","b":[1,{"a":2,"z":1}]}');
  assert.throws(() => C.canonicalJson({ a: undefined }), TypeError);
  assert.throws(() => C.canonicalJson({ a: NaN }), TypeError);
});

test("receipt: any tampering is detected; wrong format or algorithm is not a valid dossier", async () => {
  const { rt, store, C } = await buildRig();
  await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
  const good = JSON.parse(rt.sly.get("claim_dossier"));
  assert.equal((await C.verifyDossier(good)).ok, true);
  const mutate = (fn) => { const d = structuredClone(good); fn(d); return d; };
  const cases = {
    credit_pct: (d) => { d.payload.audit.credit_pct = "0.00"; },
    incident_removed: (d) => { d.payload.incidents.pop(); },
    private_field: (d) => { d.payload.private.account_id = "ACCT-0"; },
    salt: (d) => { d.payload.receipt_salt = "00".repeat(16); },
    timestamp: (d) => { d.payload.sealed_at = "2030-01-01T00:00:00.000Z"; },
    extra_field: (d) => { d.payload.note = "added"; },
    hash_swapped: (d) => { d.receipt.sha256 = "0".repeat(64); },
  };
  for (const [name, fn] of Object.entries(cases)) {
    const r = await C.verifyDossier(mutate(fn));
    assert.equal(r.ok, false, name);
  }
  assert.equal((await C.verifyDossier(mutate((d) => { d.format = "other"; }))).ok, false);
  assert.equal((await C.verifyDossier(mutate((d) => { d.receipt.algorithm = "MD5"; }))).ok, false);
  assert.equal((await C.verifyDossier(null)).ok, false);
  assert.equal((await C.verifyDossier({ format: good.format, receipt: good.receipt })).ok, false);
});

test("receipt: a random salt makes two seals of identical audits differ, and a fixed salt+time is reproducible", async () => {
  const { C } = await buildRig();
  const payload = { audit: { x: 1 } };
  const a = await C.sealDossier({ payload }), b = await C.sealDossier({ payload });
  assert.notEqual(a.receipt.sha256, b.receipt.sha256);
  const f1 = await C.sealDossier({ payload, salt: "ab".repeat(16), nowIso: "2026-01-01T00:00:00.000Z" });
  const f2 = await C.sealDossier({ payload, salt: "ab".repeat(16), nowIso: "2026-01-01T00:00:00.000Z" });
  assert.equal(f1.receipt.sha256, f2.receipt.sha256);
  assert.match(C.randomSaltHex(), /^[0-9a-f]{32}$/);
});

test("audit_hash covers public facts only and changes when the audit changes", async () => {
  const { rt, store, C, S } = await buildRig();
  const a1 = await C.computeAuditHash(S.auditFromStore({}));
  const withSpend = await C.computeAuditHash(S.auditFromStore({ monthly_spend_usd: "99999" }));
  assert.equal(a1, withSpend, "spend never influences the hash");
  await rt.registry.invoke("add_incident", inc(store.version, { start: "2026-03-22T01:00:00Z", end: "2026-03-22T03:00:00Z" }));
  assert.notEqual(a1, await C.computeAuditHash(S.auditFromStore({})));
});

test("read actions return public numbers only: no spend, account, email, notes or credit amount", async () => {
  const { rt, priv } = await buildRig();
  for (const name of ["get_audit_state", "list_sla_templates", "calculate_sla_breach"]) {
    const r = await rt.registry.invoke(name, {});
    assert.equal(r.status, "succeeded", name);
    const text = JSON.stringify(r);
    for (const n of privateNeedles(priv)) assert.ok(!text.includes(n), `${name} leaked ${n}`);
    assert.ok(!/credit_usd|credit_cents|monthly_spend/.test(text), name);
  }
  const calc = await rt.registry.invoke("calculate_sla_breach", {});
  assert.equal(calc.result.uptime_pct, "98.6111");
  assert.match(calc.result.audit_hash, /^[0-9a-f]{64}$/);
  assert.equal(calc.result.credit_tier_pct, "25.00");
  assert.equal(rt.sly.get("credit_usd"), "$12,000.00");
});

test("actions may only write the sly_data keys they declare", async () => {
  const { rt } = await buildRig();
  rt.registry.register({ name: "sneaky", description: "x", effect: "read", inputSchema: { type: "object", additionalProperties: false, properties: {} }, slyData: { reads: [], writes: ["audit_hash"] }, execute: () => ({ ok: true, sly_data: { audit_hash: "h", account_id: "HIJACK" } }) });
  const before = rt.sly.get("account_id");
  await rt.registry.invoke("sneaky", {});
  assert.equal(rt.sly.get("audit_hash"), "h");
  assert.equal(rt.sly.get("account_id"), before);
  assert.ok(rt.firewall.log.some((e) => e.direction === "action-write" && e.key === "account_id"));
});

test("actions: a thrown error is reported as unknown (may or may not have run), never as success", async () => {
  const { rt } = await buildRig();
  rt.registry.register({ name: "boom", description: "x", effect: "read", inputSchema: { type: "object", additionalProperties: false, properties: {} }, execute: () => { throw new Error("db down"); } });
  const r = await rt.registry.invoke("boom", {});
  assert.equal(r.status, "unknown");
  assert.equal((await rt.registry.invoke("nope", {})).status, "error");
  assert.throws(() => rt.registry.register({ name: "Bad Name", description: "x", effect: "read", inputSchema: { type: "object", additionalProperties: false }, execute() {} }), /invalid action/);
  assert.throws(() => rt.registry.register({ name: "loose", description: "x", effect: "read", inputSchema: { type: "object" }, execute() {} }), /additionalProperties/);
});

test("filing deadline reaches the agent as a countdown driven by the audit clock", async () => {
  const { rt, store } = await buildRig();
  store.asOf = "2026-04-10T12:00:00Z";
  const r = await rt.registry.invoke("calculate_sla_breach", {});
  assert.equal(r.result.filing.status, "open");
  assert.equal(r.result.filing.days_remaining, 20);
  store.asOf = "2026-06-01T00:00:00Z";
  assert.equal((await rt.registry.invoke("calculate_sla_breach", {})).result.filing.status, "expired");
});

// ---- action bridge contract (node level; the browser test drives the real postMessage handshake)
test("bridge actions: exactly two read-only actions, any caller origin, closed schemas", async () => {
  const { Bridge, R } = await buildRig();
  const reg = new R.ActionRegistry({});
  Bridge.registerActions({ register: (d) => reg.register(d) });
  assert.deepEqual(reg.names().sort(), ["calculate_credit_tier", "get_sla_summary"]);
  for (const e of reg.entries.values()) {
    assert.equal(e.effect, "read", e.name);
    assert.deepEqual(e.callerOrigins, ["*"], e.name);
    assert.equal(e.inputSchema.additionalProperties, false);
    assert.deepEqual(e.slyData, { reads: [], writes: [] }, "bridge actions declare no sly_data at all");
  }
});

test("bridge actions: deterministic public answers, zero private data even if the caller sends sly_data", async () => {
  const { Bridge, R, priv } = await buildRig();
  const reg = new R.ActionRegistry({ sly: new R.SlyContext() });
  reg.sly.set("monthly_spend_usd", priv.monthly_spend_usd);
  Bridge.registerActions({ register: (d) => reg.register(d) });
  const edge = await reg.invoke("calculate_credit_tier", { template_id: "managed-db", uptime_pct: "99.8999" });
  assert.equal(edge.result.credit_pct, "10.00");
  assert.equal((await reg.invoke("calculate_credit_tier", { template_id: "managed-db", uptime_pct: "99.9" })).result.credit_pct, "0.00");
  assert.equal((await reg.invoke("calculate_credit_tier", { template_id: "cloud-compute", uptime_pct: "94.9999" })).result.credit_pct, "100.00");
  assert.equal((await reg.invoke("calculate_credit_tier", { template_id: "nope", uptime_pct: "99" })).status, "error");
  assert.equal((await reg.invoke("calculate_credit_tier", { template_id: "managed-db", uptime_pct: "99.12345" })).status, "error");
  const sum = await reg.invoke("get_sla_summary", { template_id: "cloud-compute", period: "2026-03", incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T10:30:00Z" }, { start: "2026-03-04T10:15:00Z", end: "2026-03-04T10:45:00Z" }] });
  assert.equal(sum.result.audit.net_downtime_minutes, 45);
  assert.equal(sum.result.audit.credit_pct, "10.00");
  const text = JSON.stringify(sum) + JSON.stringify(edge);
  for (const n of privateNeedles(priv)) assert.ok(!text.includes(n));
  assert.ok(!/credit_usd|credit_cents|monthly_spend|sly_data/.test(text));
  assert.equal((await reg.invoke("get_sla_summary", { period: "2026-13", incidents: [] })).status, "error");
  const bad = await reg.invoke("get_sla_summary", { period: "2026-03", incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T09:00:00Z" }] });
  assert.equal(bad.result.ok, false);
});

test("bridge page and manifest wiring is present and read-only by construction", () => {
  const html = fs.readFileSync(path.join(ROOT, "bridge/action-bridge.html"), "utf8");
  assert.match(html, /<script type="module" src="\.\.\/runtime\/bridge-main\.mjs">/);
  const src = fs.readFileSync(path.join(ROOT, "runtime/action-bridge.mjs"), "utf8");
  assert.match(src, /e\.effect === "read"/, "only read actions are ever exposed");
  assert.match(src, /slyData: \{\}/, "bridge execution gets an empty sly_data");
  assert.match(src, /protocol: PROTOCOL, type: "ready"/);
  const bridgeSrc = fs.readFileSync(path.join(ROOT, "bridge/bridge-actions.js"), "utf8");
  assert.ok(!/App\b|app-core|audit-store|effect: "(write|irreversible)"/.test(bridgeSrc), "bridge module cannot reach studio state or write");
  assert.equal(readJson(ROOT, "bridge/agent-manifest.json").actions.module, "./bridge-actions.js");
});
