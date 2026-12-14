// Mutation killers. Each mutant is a one-line defect injected into a copy of the real source.
// A probe asserts the behaviour the defect would break: it must PASS on the pristine copy and FAIL on the mutant.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ROOT } from "./helpers/paths.mjs";
import { buildRig, loadModules } from "./helpers/rig.mjs";

const EXCLUDE = new Set(["test", "node_modules", ".git", "checks.txt"]);
function copyProject() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slaforge-mut-"));
  fs.cpSync(ROOT, dir, { recursive: true, filter: (src) => !EXCLUDE.has(path.basename(src)) || src === ROOT });
  return dir;
}
function mutate(dir, file, from, to) {
  const p = path.join(dir, file);
  const src = fs.readFileSync(p, "utf8");
  assert.ok(src.includes(from), `mutation anchor missing in ${file}: ${from}`);
  fs.writeFileSync(p, src.replace(from, to));
}
const inc = (v) => ({ expectedVersion: v, start: "2026-03-20T01:00:00Z", end: "2026-03-20T01:20:00Z" });

const PROBES = {
  async overlapDoubleCount(root) {
    const { E } = await loadModules(root);
    const a = E.computeAudit({ template: E.getTemplate("cloud-compute"), period: "2026-03", incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T10:30:00Z" }, { start: "2026-03-04T10:15:00Z", end: "2026-03-04T10:45:00Z" }] });
    assert.equal(a.net_downtime_minutes, 45);
  },
  async maintenanceIgnored(root) {
    const { E, Store } = await loadModules(root);
    const s = Store.SCENARIOS["maintenance-trap"];
    const a = E.computeAudit({ template: E.getTemplate(s.templateId), period: s.period, incidents: s.incidents, maintenance: s.maintenance });
    assert.equal(a.net_downtime_minutes, 90);
  },
  async tierBoundaryOffByOne(root) {
    const { E } = await loadModules(root);
    const a = E.computeAudit({ template: E.getTemplate("managed-db"), period: "2026-04", incidents: [{ start: "2026-04-01T00:00:00Z", end: "2026-04-01T00:43:12Z" }] });
    assert.equal(a.uptime_pct, "99.9000");
    assert.equal(a.credit_pct, "0.00");
  },
  async leapYearWrong(root) {
    const { E } = await loadModules(root);
    assert.equal(E.periodBounds("2028-02").totalMinutes, 29 * 1440);
    assert.equal(E.periodBounds("2026-02").totalMinutes, 28 * 1440);
    assert.equal(E.periodBounds("2026-01").totalMinutes, 31 * 1440);
  },
  async slyLeakAcrossBoundary(root) {
    const { rt } = await buildRig({ root });
    const sly = { ...rt.sly.snapshot(), audit_hash: "h", credit_tier_pct: "25.00", session_token: "t" };
    const passed = rt.firewall.filter(sly, { direction: "down", from: "sla_concierge", to: "uptime_calculator" });
    assert.deepEqual(Object.keys(passed).sort(), ["audit_hash", "credit_tier_pct"], "unlisted keys are denied by default");
    assert.deepEqual(rt.firewall.filter(sly, { direction: "down", from: "uptime_calculator", to: "policy_verifier" }), {});
    assert.deepEqual(rt.firewall.filter(sly, { direction: "up", from: "peer_federator", to: "sla_concierge" }), {});
  },
  async privateHardDenyRemoved(root) {
    const { rt, R, network } = await buildRig({ root });
    const bad = structuredClone(network);
    for (const t of bad.tools.filter((x) => x.function)) t.allow = { to_downstream: { sly_data: ["monthly_spend_usd"] }, from_downstream: { sly_data: ["monthly_spend_usd"] }, to_upstream: { sly_data: ["monthly_spend_usd"] } };
    const fw = new R.SlyFirewall(bad, network.metadata.sly_data_private);
    assert.deepEqual(fw.filter(rt.sly.snapshot(), { direction: "down", from: "sla_concierge", to: "uptime_calculator" }), {});
    assert.deepEqual(fw.filter(rt.sly.snapshot(), { direction: "up", from: "uptime_calculator", to: "sla_concierge" }), {});
  },
  async staleVersionAccepted(root) {
    const { rt, store } = await buildRig({ root });
    const r = await rt.registry.invoke("add_incident", inc(store.version - 1));
    assert.equal(r.result.reason, "version_conflict");
  },
  async brokenReceiptAccepted(root) {
    const { rt, store, C } = await buildRig({ root });
    await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
    const d = JSON.parse(rt.sly.get("claim_dossier"));
    assert.equal((await C.verifyDossier(d)).ok, true);
    d.payload.audit.credit_pct = "0.00";
    assert.equal((await C.verifyDossier(d)).ok, false);
  },
  async roguePeerInjectionAllowed(root) {
    const { rt, A } = await buildRig({ root });
    const result = await A.runRedTeam(rt);
    assert.equal(result.ok, true);
    assert.equal(result.attempts.find((a) => a.layer === "outbound-scan").outcome, "blocked");
  },
  async missingAgentRefAccepted(root) {
    const { R, manifest, network } = await buildRig({ root });
    const n = structuredClone(network);
    n.tools.find((t) => t.name === "sla_concierge").tools.push("ghost_agent");
    assert.equal(R.validateNetwork(n, manifest).ok, false);
  },
  async sealWithoutConfirmation(root) {
    const { rt, store } = await buildRig({ root, hooks: { confirmAction: async () => false } });
    const r = await rt.registry.invoke("seal_claim_dossier", { expectedVersion: store.version });
    assert.equal(r.status, "cancelled");
    assert.equal(store.sealed, null);
  },
  async slyDataReturnedToAgent(root) {
    const { rt } = await buildRig({ root });
    const r = await rt.registry.invoke("calculate_sla_breach", {});
    assert.equal("sly_data" in r.result, false);
    assert.equal(JSON.stringify(r).includes("12,000"), false);
  },
  async zeroSpendFallback(root) {
    const { E } = await loadModules(root);
    const a = E.computeAudit({ template: E.getTemplate("cloud-compute"), period: "2026-03", incidents: [], monthlySpendUsd: 0 });
    assert.equal(a.credit_cents, 0);
  },
  async peerSlyDataKept(root) {
    const { R } = await loadModules(root);
    assert.equal("sly_data" in R.sanitizePeerOutput({ ok: 1, sly_data: { monthly_spend_usd: "x" } }), false);
  },
};

const MUTANTS = [
  ["overlapDoubleCount", "src/sla-engine.mjs", "if (last && iv.start <= last.end)", "if (false && last && iv.start <= last.end)"],
  ["maintenanceIgnored", "src/sla-engine.mjs", "const net = subtractIntervals(mergedInc, mergedMnt);", "const net = mergedInc;"],
  ["tierBoundaryOffByOne", "src/sla-engine.mjs", "if (uptime4 < t.below4 &&", "if (uptime4 <= t.below4 &&"],
  ["leapYearWrong", "src/sla-engine.mjs", "const endMs = Date.UTC(y, mo, 1);", "const endMs = startMs + 30 * 86400000;"],
  ["slyLeakAcrossBoundary", "runtime/oaw-runtime.mjs", "if (!(this.agents.get(from)?.allow?.to_downstream?.sly_data || []).includes(key)) {", "if (false) {"],
  ["privateHardDenyRemoved", "runtime/oaw-runtime.mjs", "if (this.privateKeys.has(key)) { decision", "if (false) { decision"],
  ["staleVersionAccepted", "src/audit-store.mjs", "if (expectedVersion !== this.version) return", "if (false) return"],
  ["brokenReceiptAccepted", "src/receipt.mjs", "return sha === dossier.receipt.sha256 ?", "return true ?"],
  ["roguePeerInjectionAllowed", "runtime/oaw-runtime.mjs", "if (leaks.length) {\n      this.firewall.note(\"peer-egress\"", "if (false) {\n      this.firewall.note(\"peer-egress\""],
  ["missingAgentRefAccepted", "runtime/oaw-runtime.mjs", "if (!defs.has(ref)) { errors.push(`${name}: references missing agent or tool \"${ref}\"`); continue; }", "if (!defs.has(ref)) { continue; }"],
  ["sealWithoutConfirmation", "runtime/oaw-runtime.mjs", "if (!confirmed) return { status: \"cancelled\"", "if (false) return { status: \"cancelled\""],
  ["slyDataReturnedToAgent", "runtime/oaw-runtime.mjs", "delete result.sly_data;", ""],
  ["zeroSpendFallback", "src/sla-engine.mjs", "if (input.monthlySpendUsd !== undefined && input.monthlySpendUsd !== null && input.monthlySpendUsd !== \"\") {", "if (input.monthlySpendUsd) {"],
  ["peerSlyDataKept", "runtime/oaw-runtime.mjs", "if (k === \"sly_data\") continue;", ""],
];

test("every probe passes on the pristine source (so a failure on a mutant means the mutant was caught)", async () => {
  assert.equal(MUTANTS.length, Object.keys(PROBES).length);
  for (const [name, probe] of Object.entries(PROBES)) await probe(ROOT).catch((e) => { throw new Error(`pristine probe ${name} failed: ${e.message}`); });
});

for (const [name, file, from, to] of MUTANTS) {
  test(`mutant killed: ${name}`, async () => {
    const dir = copyProject();
    try {
      mutate(dir, file, from, to);
      let caught = false;
      try { await PROBES[name](dir); } catch { caught = true; }
      assert.ok(caught, `mutant ${name} SURVIVED: the suite would not notice this defect`);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
