// Versioned audit state with optimistic concurrency (expectedVersion).
import { getTemplate, normalizeTemplate, parseTimestamp, SlaInputError } from "./sla-engine.mjs";

export const SCENARIOS = Object.freeze({
  "multi-region-db": {
    id: "multi-region-db", title: "Multi-Region DB Outage", blurb: "Three overlapping regional incidents. Summing durations overstates the outage.",
    templateId: "managed-db", period: "2026-03", asOf: "2026-04-10T12:00:00Z",
    incidents: [
      { id: "inc-1", region: "us-east", label: "Primary replica unreachable", start: "2026-03-09T14:00:00Z", end: "2026-03-09T18:30:00Z" },
      { id: "inc-2", region: "eu-west", label: "Failover lag, writes rejected", start: "2026-03-09T16:00:00Z", end: "2026-03-09T21:10:00Z" },
      { id: "inc-3", region: "ap-south", label: "Replication stalled", start: "2026-03-09T20:00:00Z", end: "2026-03-10T00:20:00Z" },
    ],
    maintenance: [],
    private: { monthly_spend_usd: "48000", account_id: "ACCT-77421-PRD", billing_email: "finops@contoso-demo.example", contract_notes: "Enterprise MSA 2025, uplift clause 4.2" },
  },
  "maintenance-trap": {
    id: "maintenance-trap", title: "Maintenance Overlap Trap", blurb: "Part of the outage sits inside a declared maintenance window and is not billable.",
    templateId: "cloud-compute", period: "2026-02", asOf: "2026-03-20T09:00:00Z",
    incidents: [
      { id: "inc-1", region: "global", label: "Network edge degradation", start: "2026-02-12T02:00:00Z", end: "2026-02-12T09:00:00Z" },
      { id: "inc-2", region: "us-west", label: "Instance launch failures", start: "2026-02-12T03:00:00Z", end: "2026-02-12T08:30:00Z" },
    ],
    maintenance: [{ id: "mw-1", label: "Announced network upgrade", start: "2026-02-12T02:00:00Z", end: "2026-02-12T07:30:00Z" }],
    private: { monthly_spend_usd: "125000", account_id: "ACCT-30918-PRD", billing_email: "cloud-ops@fabrikam-demo.example", contract_notes: "Maintenance windows announced 72h ahead" },
  },
  "control-plane": {
    id: "control-plane", title: "Major Control-Plane Collapse", blurb: "A multi-day control-plane failure drops uptime below the deepest bracket.",
    templateId: "cloud-compute", period: "2026-04", asOf: "2026-05-27T08:00:00Z",
    incidents: [
      { id: "inc-1", region: "global", label: "Control plane unavailable", start: "2026-04-18T01:00:00Z", end: "2026-04-19T21:30:00Z" },
      { id: "inc-2", region: "us-east", label: "API throttling storm", start: "2026-04-19T06:00:00Z", end: "2026-04-20T10:00:00Z" },
    ],
    maintenance: [],
    private: { monthly_spend_usd: "310500.50", account_id: "ACCT-11204-PRD", billing_email: "sre-lead@northwind-demo.example", contract_notes: "Premier support tier, 100% credit tier negotiated" },
  },
});

export class AuditStore {
  constructor() { this.reset(); }

  reset() {
    this.version = 1;
    this.templateId = "managed-db";
    this.customTemplate = null;
    this.period = "2026-03";
    this.incidents = [];
    this.maintenance = [];
    this.asOf = null; // ISO demo clock; null = real clock
    this.sealed = null; // { receipt_sha256, version }
    this._seq = 0;
  }

  get template() { return normalizeTemplate(this.customTemplate || getTemplate(this.templateId)); }

  /** Public (non-sly) snapshot of the audit inputs. */
  snapshot() {
    return {
      version: this.version, template_id: this.customTemplate ? "custom" : this.templateId, period: this.period, as_of: this.asOf,
      incidents: this.incidents.map((i) => ({ ...i })), maintenance: this.maintenance.map((i) => ({ ...i })),
      sealed: this.sealed ? { ...this.sealed } : null,
    };
  }

  bump() { this.version += 1; return this.version; }

  invalidateInputs() {
    this.sealed = null;
    return this.bump();
  }

  /** UI-driven replacement (not an agent write): loads a full scenario and bumps the version. */
  loadScenario(id) {
    const s = SCENARIOS[id];
    if (!s) throw new SlaInputError(`unknown scenario "${String(id).slice(0, 30)}"`);
    this.templateId = s.templateId; this.customTemplate = null; this.period = s.period; this.asOf = s.asOf || null;
    this.incidents = s.incidents.map((i) => ({ ...i }));
    this.maintenance = s.maintenance.map((i) => ({ ...i }));
    this.sealed = null; this._seq = this.incidents.length;
    return this.bump();
  }

  replaceLog({ incidents, maintenance }) {
    const ids = new Set();
    for (const { id } of [...incidents, ...maintenance]) {
      if (!id) continue;
      if (ids.has(id)) throw new SlaInputError(`duplicate ID "${id}"`);
      ids.add(id);
    }
    const assign = (rows, prefix) => {
      let next = 0;
      return rows.map((row) => {
        if (row.id) return { ...row };
        let id;
        do { id = `${prefix}-${++next}`; } while (ids.has(id));
        ids.add(id);
        return { ...row, id };
      });
    };
    this.incidents = assign(incidents, "inc");
    this.maintenance = assign(maintenance, "mw");
    this._seq = this.incidents.length;
    return this.invalidateInputs();
  }

  setConfig({ templateId, customTemplate, period }) {
    if (templateId !== undefined) { getTemplate(templateId); this.templateId = templateId; this.customTemplate = null; }
    if (customTemplate !== undefined) { if (customTemplate) normalizeTemplate(customTemplate); this.customTemplate = customTemplate; }
    if (period !== undefined) this.period = period;
    return this.invalidateInputs();
  }

  nowMs() { return this.asOf ? Date.parse(this.asOf) : Date.now(); }

  checkVersion(expectedVersion) {
    if (!Number.isInteger(expectedVersion)) return { ok: false, reason: "expectedVersion is required and must be an integer", currentVersion: this.version };
    if (expectedVersion !== this.version) return { ok: false, reason: "version_conflict", message: `expectedVersion ${expectedVersion} is stale; the audit is at version ${this.version}. Read get_audit_state and retry.`, currentVersion: this.version };
    return null;
  }

  /** Agent-facing write: requires the current version. */
  addIncident(expectedVersion, incident) {
    const conflict = this.checkVersion(expectedVersion);
    if (conflict) return conflict;
    if (this.sealed) return { ok: false, reason: "audit_sealed", message: "This audit is sealed; start a new audit to change it.", currentVersion: this.version };
    try {
      const s = parseTimestamp(incident.start), e = parseTimestamp(incident.end);
      if (e <= s) return { ok: false, reason: "invalid_incident", message: "end must be after start", currentVersion: this.version };
    } catch (err) { return { ok: false, reason: "invalid_incident", message: err.message, currentVersion: this.version }; }
    const ids = new Set([...this.incidents, ...this.maintenance].map(({ id }) => id));
    let id;
    do { id = `inc-${++this._seq}`; } while (ids.has(id));
    const rec = { id, start: incident.start, end: incident.end };
    if (incident.region) rec.region = String(incident.region).slice(0, 60);
    if (incident.label) rec.label = String(incident.label).slice(0, 120);
    this.incidents.push(rec);
    return { ok: true, incident_id: rec.id, newVersion: this.bump() };
  }

  seal(expectedVersion, receiptSha) {
    const conflict = this.checkVersion(expectedVersion);
    if (conflict) return conflict;
    if (this.sealed) return { ok: false, reason: "audit_sealed", message: "Already sealed.", currentVersion: this.version };
    const version = this.bump();
    this.sealed = { receipt_sha256: receiptSha, version };
    return { ok: true, newVersion: version };
  }
}
