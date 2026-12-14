// Tamper-evident claim receipts: canonical JSON + WebCrypto SHA-256 (crypto.subtle.digest).

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError("non-finite number");
    if (value === undefined) throw new TypeError("undefined is not canonicalizable");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomSaltHex(bytes = 16) {
  const a = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Hash of the public audit facts only (safe to cross agent boundaries: no spend, account, email or notes). */
export async function computeAuditHash(audit) {
  return sha256Hex(canonicalJson({
    template: audit.template.id, period: audit.period, merged_incidents: audit.merged_incidents,
    maintenance_windows: audit.maintenance_windows, net_downtime_minutes: audit.net_downtime_minutes,
    uptime_pct: audit.uptime_pct, credit_pct: audit.credit_pct,
  }));
}

export const DOSSIER_FORMAT = "slaforge-claim-dossier/1";
const CANONICALIZATION = "sorted-keys JSON, UTF-8"; // identifier defined by dossier format v1
const hasFields = (value, fields) => value && typeof value === "object"
  && Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key));

/**
 * Seal a dossier. payload holds the audit result, the audited log and (for the user's own filing)
 * private contract fields. The receipt covers the canonical payload including a random salt, so the
 * hash of low-entropy private fields cannot be brute forced from the public receipt.
 */
export async function sealDossier({ payload, salt, nowIso }) {
  const full = { ...payload, receipt_salt: salt ?? randomSaltHex(), sealed_at: nowIso ?? new Date().toISOString() };
  const sha256 = await sha256Hex(canonicalJson(full));
  return { format: DOSSIER_FORMAT, payload: full, receipt: { algorithm: "SHA-256", canonicalization: CANONICALIZATION, sha256 } };
}

export async function verifyDossier(dossier) {
  try {
    if (!hasFields(dossier, ["format", "payload", "receipt"]) || dossier.format !== DOSSIER_FORMAT
      || !hasFields(dossier.receipt, ["algorithm", "canonicalization", "sha256"]) || dossier.receipt.algorithm !== "SHA-256"
      || dossier.receipt.canonicalization !== CANONICALIZATION || typeof dossier.receipt.sha256 !== "string"
      || !/^[a-f0-9]{64}$/.test(dossier.receipt.sha256)) return { ok: false, reason: "invalid SLAForge dossier envelope" };
    const sha = await sha256Hex(canonicalJson(dossier.payload));
    return sha === dossier.receipt.sha256 ? { ok: true, sha256: sha } : { ok: false, reason: "hash mismatch: dossier was altered", expected: dossier.receipt.sha256, actual: sha };
  } catch (e) { return { ok: false, reason: `unverifiable: ${e.message}` }; }
}

export function dossierToMarkdown(d) {
  const p = d.payload, a = p.audit;
  const lines = [
    `# SLA credit claim dossier`, ``,
    `Receipt (SHA-256): \`${d.receipt.sha256}\``, `Sealed at: ${p.sealed_at}`, ``,
    `## Claim`, `- Service template: ${a.template.name}`, `- Billing period: ${a.period} (${a.total_minutes} minutes)`,
    `- Deduplicated incident downtime: ${a.deduplicated_downtime_minutes} min`, `- Scheduled maintenance excluded: ${a.maintenance_excluded_minutes} min`,
    `- Net billable downtime: ${a.net_downtime_minutes} min`, `- Measured uptime: ${a.uptime_pct}% (SLA target ${a.sla_target_pct}%)`,
    `- Credit tier: ${a.credit_tier} -> **${a.credit_pct}% service credit**`,
  ];
  if (p.private) {
    lines.push(`- Account: ${p.private.account_id || "(not provided)"}`, `- Billing contact: ${p.private.billing_email || "(not provided)"}`);
    if (p.private.credit_usd) lines.push(`- Monthly spend: ${p.private.monthly_spend_usd}`, `- Credit amount claimed: **${p.private.credit_usd}**`);
  }
  lines.push(`- Filing deadline: ${a.filing.deadline}`, ``, `## Merged incident windows (UTC)`);
  for (const i of a.merged_incidents) lines.push(`- ${i.start} to ${i.end} (${i.minutes} min)`);
  if (a.maintenance_windows.length) { lines.push(``, `## Maintenance windows excluded (UTC)`); for (const i of a.maintenance_windows) lines.push(`- ${i.start} to ${i.end} (${i.minutes} min)`); }
  lines.push(``, `## Verify`, `Canonicalize the \`payload\` object of the JSON dossier (keys sorted, UTF-8), take SHA-256, and compare it to a trusted copy of the original receipt. The digest is unsigned. Anyone who can replace both the payload and digest can make them match.`);
  return lines.join("\n") + "\n";
}
