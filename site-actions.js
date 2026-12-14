// Site actions registered with the agent runtime. agent-manifest.json loads this module through
// "actions.module"; only the names in "actions.agentTools" become model tools (website_<name>).
// Business rules live in src/sla-engine.mjs and src/audit-store.mjs, so the studio UI and the
// agents share one implementation. Private contract values arrive only through slyData.
import { App } from "./src/app-core.mjs";
import { TEMPLATES, computeAudit, normalizeTemplate, formatCents, SlaInputError } from "./src/sla-engine.mjs";
import { computeAuditHash, sealDossier, dossierToMarkdown } from "./src/receipt.mjs";
import { registerActions as registerPublicReads } from "./bridge/bridge-actions.js";

const TS_PATTERN = "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(:\\d{2})?(Z|[+-]\\d{2}:\\d{2})$";
const PRIVATE_NOTE = "Private contract values stay in the browser and are never returned.";

/** Compute the public audit for the store (plus the private credit in cents when spend is known). */
export function auditFromStore(slyData = {}) {
  const s = App.store;
  return computeAudit({
    template: s.template, period: s.period, incidents: s.incidents, maintenance: s.maintenance,
    monthlySpendUsd: slyData.monthly_spend_usd, nowMs: App.now(),
  });
}

/** Strip every money field from an audit before it can leave the action boundary. */
export function publicAudit(audit) {
  const { credit_cents, ...rest } = audit;
  return rest;
}

function refuse(reason, message, extra = {}) { return { ok: false, reason, message, ...extra }; }

export const actionDefinitions = {
  get_audit_state: () => ({
    name: "get_audit_state",
    description: `Read the current audit inputs: template, billing period, incidents, maintenance windows, seal status and the current version (needed as expectedVersion for writes). ${PRIVATE_NOTE}`,
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true, ...App.store.snapshot(), template: App.store.template.public }),
  }),

  list_sla_templates: () => ({
    name: "list_sla_templates",
    description: "List the built-in illustrative SLA templates with their credit brackets and filing windows, plus the active template.",
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true, templates: TEMPLATES.map((t) => normalizeTemplate(t).public), active: App.store.template.public }),
  }),

  calculate_sla_breach: () => ({
    name: "calculate_sla_breach",
    description: `Deterministically compute uptime, deduplicated downtime, maintenance exclusion, credit tier, credit percentage and filing deadline for the current audit. All arithmetic is exact and done by this tool, never by you. ${PRIVATE_NOTE}`,
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    slyData: { reads: ["monthly_spend_usd"], writes: ["credit_usd", "audit_hash", "credit_tier_pct"] },
    execute: async (_args, ctx) => {
      const version = App.store.version;
      let audit;
      try { audit = auditFromStore(ctx.slyData); } catch (e) { if (e instanceof SlaInputError) return refuse("invalid_input", e.message, { errors: e.errors }); throw e; }
      const audit_hash = await computeAuditHash(audit);
      const conflict = App.store.checkVersion(version);
      if (conflict) return conflict;
      const sly = { audit_hash, credit_tier_pct: audit.credit_pct };
      if (audit.credit_cents !== null) sly.credit_usd = formatCents(audit.credit_cents);
      return { ok: true, version, ...publicAudit(audit), audit_hash, credit_tier_pct: audit.credit_pct, sly_data: sly };
    },
  }),

  add_incident: () => ({
    name: "add_incident",
    description: "Record one more incident in the audit. Requires expectedVersion from get_audit_state: a stale version is refused with reason version_conflict and nothing changes.",
    effect: "write",
    inputSchema: {
      type: "object", additionalProperties: false, required: ["expectedVersion", "start", "end"],
      properties: {
        expectedVersion: { type: "integer", minimum: 1, description: "The version you last read from get_audit_state." },
        start: { type: "string", pattern: TS_PATTERN, maxLength: 25, description: "Incident start, ISO-8601 with Z or an offset." },
        end: { type: "string", pattern: TS_PATTERN, maxLength: 25, description: "Incident end, after start." },
        region: { type: "string", maxLength: 60 },
        label: { type: "string", maxLength: 120 },
      },
    },
    precheck: (args) => App.store.checkVersion(args.expectedVersion),
    execute: (args) => App.store.addIncident(args.expectedVersion, args),
  }),

  seal_claim_dossier: () => ({
    name: "seal_claim_dossier",
    description: "Seal the audit into a tamper-evident claim dossier with a SHA-256 receipt. Irreversible: needs the current expectedVersion and the visitor's confirmation in the browser. The dossier itself stays in the browser; only the receipt hash is returned.",
    effect: "irreversible",
    inputSchema: {
      type: "object", additionalProperties: false, required: ["expectedVersion"],
      properties: { expectedVersion: { type: "integer", minimum: 1, description: "The version you last read from get_audit_state." } },
    },
    slyData: { reads: ["monthly_spend_usd", "account_id", "billing_email", "contract_notes"], writes: ["claim_dossier", "claim_dossier_md", "audit_hash", "credit_tier_pct"] },
    precheck: (args) => App.store.checkVersion(args.expectedVersion),
    execute: async (args, ctx) => {
      if (!ctx.confirmed) return refuse("confirmation_required", "The visitor has not confirmed sealing.");
      const conflict = App.store.checkVersion(args.expectedVersion);
      if (conflict) return conflict;
      const sealedVersion = App.store.version;
      const snap = App.store.snapshot();
      let audit;
      try { audit = auditFromStore(ctx.slyData); } catch (e) { if (e instanceof SlaInputError) return refuse("invalid_input", e.message, { errors: e.errors }); throw e; }
      const audit_hash = await computeAuditHash(audit);
      const pub = publicAudit(audit);
      const priv = {};
      if (audit.credit_cents !== null) priv.monthly_spend_usd = String(ctx.slyData.monthly_spend_usd);
      for (const k of ["account_id", "billing_email", "contract_notes"]) if (ctx.slyData[k]) priv[k] = String(ctx.slyData[k]);
      if (audit.credit_cents !== null) priv.credit_usd = formatCents(audit.credit_cents);
      const dossier = await sealDossier({
        payload: { audit: pub, audit_hash, audit_version: sealedVersion, incidents: snap.incidents, maintenance: snap.maintenance, ...(Object.keys(priv).length ? { private: priv } : {}) },
        nowIso: new Date(App.now()).toISOString(),
      });
      const sealed = App.store.seal(args.expectedVersion, dossier.receipt.sha256);
      if (!sealed.ok) return sealed;
      return {
        ok: true, receipt_sha256: dossier.receipt.sha256, sealed_version: sealed.newVersion, audit_hash, credit_tier_pct: audit.credit_pct,
        sly_data: { claim_dossier: JSON.stringify(dossier, null, 2), claim_dossier_md: dossierToMarkdown(dossier), audit_hash, credit_tier_pct: audit.credit_pct },
      };
    },
  }),
};

export function registerActions(actions) {
  for (const make of Object.values(actionDefinitions)) actions.register(make());
  registerPublicReads(actions);
}
