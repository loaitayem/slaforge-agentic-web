// Read-only actions SLAForge shares with other agent sites through bridge/action-bridge.html.
// They run in a hidden frame with no studio state and no sly_data: inputs are public facts the
// caller supplies, outputs are pure functions of them. callerOrigins "*" is safe for that reason.
import { TEMPLATES, computeAudit, getTemplate, matchTier, normalizeTemplate, parseScaled, formatScaled, SlaInputError } from "../src/sla-engine.mjs";

const TS_PATTERN = "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(:\\d{2})?(Z|[+-]\\d{2}:\\d{2})$";
const intervalSchema = { type: "object", additionalProperties: false, required: ["start", "end"], properties: { start: { type: "string", pattern: TS_PATTERN, maxLength: 25 }, end: { type: "string", pattern: TS_PATTERN, maxLength: 25 } } };
const templateIds = TEMPLATES.map((t) => t.id);

function summary(args) {
  const tpl = normalizeTemplate(getTemplate(args.template_id || "cloud-compute"));
  const out = { ok: true, template: tpl.public, note: "Illustrative public template shape; confirm against the signed contract." };
  if (args.period && args.incidents) {
    const a = computeAudit({ template: tpl, period: args.period, incidents: args.incidents, maintenance: args.maintenance || [] });
    const { credit_cents, filing, cross_check, ...rest } = a;
    out.audit = { ...rest, filing_deadline: filing.deadline, cross_check_agrees: cross_check.agrees };
  }
  return out;
}

export function registerActions(actions) {
  actions.register({
    name: "get_sla_summary",
    description: "Read an SLA template (target, credit brackets, filing window) and, if a billing period and incident list are supplied, the exact deduplicated uptime and credit percentage. Pure computation on the caller's public inputs; no dollar amounts, no stored data.",
    effect: "read",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object", additionalProperties: false,
      properties: {
        template_id: { type: "string", enum: templateIds },
        period: { type: "string", pattern: "^\\d{4}-(0[1-9]|1[0-2])$" },
        incidents: { type: "array", maxItems: 200, items: intervalSchema },
        maintenance: { type: "array", maxItems: 200, items: intervalSchema },
      },
    },
    execute: (args) => { try { return summary(args); } catch (e) { if (e instanceof SlaInputError) return { ok: false, reason: "invalid_input", message: e.message, errors: e.errors }; throw e; } },
  });
  actions.register({
    name: "calculate_credit_tier",
    description: "Map a measured uptime percentage to the credit percentage for an SLA template. Read-only, no stored data.",
    effect: "read",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object", additionalProperties: false, required: ["template_id", "uptime_pct"],
      properties: { template_id: { type: "string", enum: templateIds }, uptime_pct: { type: "string", pattern: "^\\d{1,3}(\\.\\d{1,4})?$", maxLength: 8 } },
    },
    execute: (args) => {
      try {
        const tpl = normalizeTemplate(getTemplate(args.template_id));
        const up = parseScaled(args.uptime_pct, 4, "uptime_pct", 100);
        const tier = matchTier(tpl.tiers, up);
        return { ok: true, template_id: tpl.id, uptime_pct: formatScaled(up, 4), credit_pct: tier ? formatScaled(tier.credit2, 2) : "0.00", tier: tier ? `below ${formatScaled(tier.below4, 4)}%` : "no credit tier reached" };
      } catch (e) { if (e instanceof SlaInputError) return { ok: false, reason: "invalid_input", message: e.message }; throw e; }
    },
  });
}
