// SLAForge deterministic SLA engine. Pure functions, no I/O, no LLM arithmetic.
// All time math is integer milliseconds; percentages are scaled integers (BigInt where products appear).

export class SlaInputError extends Error {
  constructor(message, errors = []) {
    super(message);
    this.name = "SlaInputError";
    this.errors = errors;
  }
}

const TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:\d{2})$/;
const MAX_ROWS = 2000;

/** Parse a strict ISO-8601 timestamp (timezone designator required, whole seconds only) to epoch ms. */
export function parseTimestamp(value) {
  if (typeof value !== "string") throw new SlaInputError("timestamp must be a string");
  const m = TS_RE.exec(value.trim());
  if (!m) throw new SlaInputError(`invalid timestamp "${clip(value)}": use YYYY-MM-DDTHH:MM[:SS]Z or an explicit +HH:MM offset`);
  const [, ys, mos, ds, hs, mis, ss, tz] = m;
  const y = +ys, mo = +mos, d = +ds, h = +hs, mi = +mis, s = ss === undefined ? 0 : +ss;
  if (y < 2000 || y > 2100) throw new SlaInputError(`year out of range in "${clip(value)}"`);
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59) throw new SlaInputError(`out-of-range field in "${clip(value)}"`);
  const probe = new Date(Date.UTC(y, mo - 1, d));
  if (probe.getUTCFullYear() !== y || probe.getUTCMonth() !== mo - 1 || probe.getUTCDate() !== d) {
    throw new SlaInputError(`calendar date does not exist: "${clip(value)}"`);
  }
  let offsetMin = 0;
  if (tz !== "Z") {
    const oh = +tz.slice(1, 3), om = +tz.slice(4, 6);
    if (oh > 23 || om > 59) throw new SlaInputError(`bad UTC offset in "${clip(value)}"`);
    offsetMin = (tz[0] === "-" ? -1 : 1) * (oh * 60 + om);
  }
  return Date.UTC(y, mo - 1, d, h, mi, s) - offsetMin * 60000;
}

function clip(s) { return String(s).slice(0, 40); }

export function isoFromMs(ms) { return new Date(ms).toISOString().replace(".000Z", "Z"); }

/** Exact bounds of a billing month "YYYY-MM" in UTC (28/29/30/31 days, leap years included). */
export function periodBounds(period) {
  const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(period));
  if (!m) throw new SlaInputError(`invalid billing period "${clip(period)}": use YYYY-MM`);
  const y = +m[1], mo = +m[2];
  if (y < 2000 || y > 2100) throw new SlaInputError("billing period year must be 2000-2100");
  const startMs = Date.UTC(y, mo - 1, 1);
  const endMs = Date.UTC(y, mo, 1);
  return { startMs, endMs, totalMs: endMs - startMs, days: (endMs - startMs) / 86400000, totalMinutes: (endMs - startMs) / 60000 };
}

/** Union of intervals: sorted, overlapping or touching intervals merged. Never mutates input. */
export function mergeIntervals(list) {
  const sorted = list.map(({ start, end }) => ({ start, end })).filter((i) => i.end > i.start).sort((a, b) => a.start - b.start || a.end - b.end);
  const out = [];
  for (const iv of sorted) {
    const last = out[out.length - 1];
    if (last && iv.start <= last.end) last.end = Math.max(last.end, iv.end);
    else out.push({ ...iv });
  }
  return out;
}

/** a minus b, both already merged and sorted. */
export function subtractIntervals(a, b) {
  const out = [];
  for (const iv of a) {
    let cur = iv.start;
    for (const cut of b) {
      if (cut.end <= cur) continue;
      if (cut.start >= iv.end) break;
      if (cut.start > cur) out.push({ start: cur, end: Math.min(cut.start, iv.end) });
      cur = Math.max(cur, cut.end);
      if (cur >= iv.end) break;
    }
    if (cur < iv.end) out.push({ start: cur, end: iv.end });
  }
  return out;
}

export function clipIntervals(list, lo, hi) {
  return list.map((i) => ({ ...i, start: Math.max(i.start, lo), end: Math.min(i.end, hi) })).filter((i) => i.end > i.start);
}

export function sumMs(list) { return list.reduce((t, i) => t + (i.end - i.start), 0); }
export function msToMinutes(ms) { return Math.round(ms / 60) / 1000; }

// ---------- decimals, money ----------

/** Parse a non-negative decimal string/number into an integer scaled by 10^decimals. Rejects extra precision. */
export function parseScaled(value, decimals, label = "value", max = Infinity) {
  const s = typeof value === "number" ? (Number.isFinite(value) ? String(value) : "") : String(value ?? "").trim();
  const m = /^(\d{1,12})(?:\.(\d+))?$/.exec(s);
  if (!m) throw new SlaInputError(`${label} must be a plain non-negative decimal, got "${clip(s)}"`);
  const frac = m[2] || "";
  if (frac.length > decimals) throw new SlaInputError(`${label} allows at most ${decimals} decimal places, got "${clip(s)}"`);
  const n = Number(m[1]) * 10 ** decimals + Number(frac.padEnd(decimals, "0") || 0);
  if (n > max * 10 ** decimals) throw new SlaInputError(`${label} must be <= ${max}`);
  return n;
}

export function parseMoneyToCents(value) {
  if (typeof value !== "string") return parseScaled(value, 2, "monthly spend");
  const match = /^(?:(USD|\$)\s*)?(\d+|\d{1,3}(?:,\d{3})+)(\.\d+)?(?:\s*(USD))?$/i.exec(value.trim());
  if (!match || (match[1] && match[4])) throw new SlaInputError("monthly spend must be a plain non-negative decimal USD amount with valid thousands grouping");
  return parseScaled(match[2].replaceAll(",", "") + (match[3] || ""), 2, "monthly spend");
}

export function formatCents(cents) {
  const n = BigInt(cents);
  const dollars = (n / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `$${dollars}.${(n % 100n).toString().padStart(2, "0")}`;
}

export function formatScaled(n, decimals) {
  const s = String(n).padStart(decimals + 1, "0");
  return `${s.slice(0, s.length - decimals)}.${s.slice(s.length - decimals)}`;
}

/** credit = spend * pct / 100, rounded half up to whole cents (integer arithmetic only). */
export function creditCents(spendCents, creditHundredths) {
  return Number((BigInt(spendCents) * BigInt(creditHundredths) * 2n + 10000n) / 20000n);
}

/** Uptime in units of 1e-4 percent (100% = 1_000_000), rounded half up from the exact ratio. */
export function uptimeScaled(totalMs, downMs) {
  const avail = BigInt(totalMs - downMs), total = BigInt(totalMs);
  return Number((avail * 2_000_000n + total) / (2n * total));
}

// ---------- templates ----------

export const TEMPLATES = Object.freeze([
  {
    id: "cloud-compute", name: "Cloud Compute (99.95%)", sla_pct: "99.95", filing_days: 30,
    tiers: [{ below_pct: "99.95", credit_pct: "10" }, { below_pct: "99.0", credit_pct: "25" }, { below_pct: "95.0", credit_pct: "100" }],
    note: "Illustrative tier shape modelled on common public compute SLAs. Always confirm against your signed contract.",
  },
  {
    id: "managed-db", name: "Managed Database (99.9%)", sla_pct: "99.9", filing_days: 30,
    tiers: [{ below_pct: "99.9", credit_pct: "10" }, { below_pct: "99.0", credit_pct: "25" }, { below_pct: "95.0", credit_pct: "100" }],
    note: "Illustrative tier shape modelled on common public managed-database SLAs. Always confirm against your signed contract.",
  },
  {
    id: "enterprise-saas", name: "Enterprise SaaS (99.9%)", sla_pct: "99.9", filing_days: 30,
    tiers: [{ below_pct: "99.9", credit_pct: "10" }, { below_pct: "99.0", credit_pct: "25" }, { below_pct: "95.0", credit_pct: "50" }],
    note: "Illustrative tier shape modelled on common enterprise SaaS SLAs. Always confirm against your signed contract.",
  },
]);

export function getTemplate(id) {
  const t = TEMPLATES.find((x) => x.id === id);
  if (!t) throw new SlaInputError(`unknown SLA template "${clip(id)}"`);
  return t;
}

/** Validate and normalize a template (built-in or user edited) into scaled integers. */
export function normalizeTemplate(t) {
  const errors = [];
  if (!t || typeof t !== "object") throw new SlaInputError("template must be an object");
  const out = { id: String(t.id ?? "custom").slice(0, 40), name: String(t.name ?? "Custom").slice(0, 80), tiers: [] };
  try { out.sla4 = parseScaled(t.sla_pct, 4, "sla_pct", 100); } catch (e) { errors.push(e.message); }
  const fd = t.filing_days === undefined ? 30 : t.filing_days;
  if (!Number.isInteger(fd) || fd < 0 || fd > 365) errors.push("filing_days must be an integer 0-365");
  out.filing_days = fd;
  if (!Array.isArray(t.tiers) || t.tiers.length < 1 || t.tiers.length > 10) errors.push("tiers must be a list of 1-10 brackets");
  else {
    for (const [i, tier] of t.tiers.entries()) {
      try {
        const below4 = parseScaled(tier.below_pct, 4, `tiers[${i}].below_pct`, 100);
        const credit2 = parseScaled(tier.credit_pct, 2, `tiers[${i}].credit_pct`, 100);
        out.tiers.push({ below4, credit2 });
      } catch (e) { errors.push(e.message); }
    }
  }
  if (!errors.length) {
    out.tiers.sort((a, b) => b.below4 - a.below4);
    for (let i = 1; i < out.tiers.length; i++) {
      if (out.tiers[i].below4 === out.tiers[i - 1].below4) errors.push("tier thresholds must be unique");
      else if (out.tiers[i].credit2 < out.tiers[i - 1].credit2) errors.push("credit must not decrease as uptime falls");
    }
  }
  if (errors.length) throw new SlaInputError("invalid SLA template", errors);
  out.public = {
    id: out.id, name: out.name, sla_pct: formatScaled(out.sla4, 4), filing_days: out.filing_days,
    tiers: out.tiers.map((x) => ({ below_pct: formatScaled(x.below4, 4), credit_pct: formatScaled(x.credit2, 2) })),
  };
  return out;
}

/** Tier whose bracket applies: uptime strictly below the threshold; the deepest applicable bracket wins. */
export function matchTier(tiers, uptime4) {
  let hit = null;
  for (const t of tiers) if (uptime4 < t.below4 && (!hit || t.credit2 >= hit.credit2)) hit = t;
  return hit;
}

// ---------- filing window ----------

export function filingStatus(periodEndMs, filingDays, nowMs) {
  const deadlineMs = periodEndMs + filingDays * 86400000;
  if (nowMs === undefined || nowMs === null) return { status: "unknown", deadline: isoFromMs(deadlineMs), filing_days: filingDays };
  if (nowMs < periodEndMs) {
    const left = periodEndMs - nowMs;
    return { status: "period_open", deadline: isoFromMs(deadlineMs), filing_days: filingDays, ms_remaining: deadlineMs - nowMs, ...split(left), countdown: `billing period still open: ${text(left)} until it ends, then ${filingDays} days to file` };
  }
  const left = deadlineMs - nowMs;
  if (left > 0) return { status: "open", deadline: isoFromMs(deadlineMs), filing_days: filingDays, ms_remaining: left, ...split(left), countdown: `${text(left)} left to file` };
  return { status: "expired", deadline: isoFromMs(deadlineMs), filing_days: filingDays, ms_remaining: 0, ...split(-left), countdown: `filing window closed ${text(-left)} ago` };
}
function split(ms) { const days = Math.floor(ms / 86400000); const hours = Math.floor((ms % 86400000) / 3600000); return { days_remaining: days, hours_remaining: hours }; }
function text(ms) { const s = split(ms); return `${s.days_remaining}d ${s.hours_remaining}h`; }

// ---------- audit ----------

function toIntervals(list, kind) {
  const errors = [];
  const out = [];
  list.forEach((item, i) => {
    try {
      const start = parseTimestamp(item.start), end = parseTimestamp(item.end);
      if (end <= start) throw new SlaInputError("end must be after start");
      out.push({ start, end, id: item.id, region: item.region, label: item.label });
    } catch (e) { errors.push(`${kind}[${i}]: ${e.message}`); }
  });
  if (errors.length) throw new SlaInputError(`invalid ${kind} list`, errors);
  return out;
}

/**
 * Independent second implementation: per-second coverage bitmap. Used as a cross-check of the
 * interval algebra (the policy_verifier agent compares the two).
 */
export function verifyByBitmap(startMs, endMs, incidents, maintenance) {
  const secs = (endMs - startMs) / 1000;
  const down = new Uint8Array(secs);
  const mark = (list, val) => {
    for (const { start, end } of list) {
      const a = Math.max(0, Math.floor((start - startMs) / 1000)), b = Math.min(secs, Math.floor((end - startMs) / 1000));
      for (let s = a; s < b; s++) down[s] = val;
    }
  };
  mark(incidents, 1);
  mark(maintenance, 0);
  let n = 0;
  for (let s = 0; s < secs; s++) n += down[s];
  return n * 1000;
}

/**
 * Compute a full audit. Deterministic: same inputs always give the same output.
 * input: { template, period, incidents:[{start,end}], maintenance:[{start,end}], monthlySpendUsd?, nowMs? }
 */
export function computeAudit(input) {
  const tpl = input.template.tiers && input.template.tiers[0] && "below4" in input.template.tiers[0] ? input.template : normalizeTemplate(input.template);
  const { startMs, endMs, totalMs, totalMinutes, days } = periodBounds(input.period);
  const inc = toIntervals(input.incidents || [], "incidents");
  const mnt = toIntervals(input.maintenance || [], "maintenance");
  const warnings = [];
  const incClipped = clipIntervals(inc, startMs, endMs);
  const outside = inc.length - incClipped.length;
  if (outside) warnings.push(`${outside} incident(s) fall outside ${input.period} and were ignored`);
  const naiveMs = sumMs(incClipped);
  const mergedInc = mergeIntervals(incClipped);
  const mergedMnt = mergeIntervals(clipIntervals(mnt, startMs, endMs));
  const mergedIncMs = sumMs(mergedInc);
  const net = subtractIntervals(mergedInc, mergedMnt);
  const netMs = sumMs(net);
  const uptime4 = uptimeScaled(totalMs, netMs);
  const naiveUptime4 = uptimeScaled(totalMs, Math.min(naiveMs, totalMs));
  const tier = matchTier(tpl.tiers, uptime4);
  const naiveTier = matchTier(tpl.tiers, naiveUptime4);
  const bitmapMs = verifyByBitmap(startMs, endMs, incClipped, clipIntervals(mnt, startMs, endMs));
  let creditUsd = null, spendCents = null;
  if (input.monthlySpendUsd !== undefined && input.monthlySpendUsd !== null && input.monthlySpendUsd !== "") {
    spendCents = parseMoneyToCents(input.monthlySpendUsd);
    creditUsd = creditCents(spendCents, tier ? tier.credit2 : 0);
  }
  return {
    period: input.period,
    period_start: isoFromMs(startMs), period_end: isoFromMs(endMs),
    period_days: days, total_minutes: totalMinutes,
    incident_count: incClipped.length,
    naive_downtime_minutes: msToMinutes(naiveMs),
    deduplicated_downtime_minutes: msToMinutes(mergedIncMs),
    maintenance_excluded_minutes: msToMinutes(mergedIncMs - netMs),
    net_downtime_minutes: msToMinutes(netMs),
    uptime_pct: formatScaled(uptime4, 4),
    uptime_scaled: uptime4,
    naive_uptime_pct: formatScaled(naiveUptime4, 4),
    sla_target_pct: formatScaled(tpl.sla4, 4),
    meets_sla: uptime4 >= tpl.sla4,
    credit_pct: tier ? formatScaled(tier.credit2, 2) : "0.00",
    credit_tier: tier ? `below ${formatScaled(tier.below4, 4)}%` : "no credit tier reached",
    naive_credit_pct: naiveTier ? formatScaled(naiveTier.credit2, 2) : "0.00",
    merged_incidents: mergedInc.map((i) => ({ start: isoFromMs(i.start), end: isoFromMs(i.end), minutes: msToMinutes(i.end - i.start) })),
    net_intervals: net.map((i) => ({ start: isoFromMs(i.start), end: isoFromMs(i.end), minutes: msToMinutes(i.end - i.start) })),
    maintenance_windows: mergedMnt.map((i) => ({ start: isoFromMs(i.start), end: isoFromMs(i.end), minutes: msToMinutes(i.end - i.start) })),
    filing: filingStatus(endMs, tpl.filing_days, input.nowMs),
    cross_check: { method: "per-second coverage bitmap", agrees: bitmapMs === netMs, bitmap_downtime_minutes: msToMinutes(bitmapMs) },
    template: tpl.public,
    credit_cents: creditUsd,
    warnings,
  };
}

// ---------- import: JSON or CSV ----------

function* csvRecords(source) {
  let line = 1, start = 1, cells = [], value = "", state = "plain";
  const finishCell = () => {
    cells.push(state === "closed" ? value : value.trim());
    value = "";
    state = "plain";
  };
  for (let i = 0; i < source.length; i++) {
    let char = source[i];
    if (char === "\r" && source[i + 1] === "\n") { char = "\r\n"; i++; }
    const newline = char === "\n" || char === "\r\n" || char === "\r";
    if (newline) line++;
    if (state === "quoted") {
      if (char === '"' && source[i + 1] === '"') { value += '"'; i++; }
      else if (char === '"') state = "closed";
      else value += char;
    } else if (char === "," || newline) {
      const hasRecord = cells.length || state === "closed" || value.trim();
      finishCell();
      if (newline) {
        if (hasRecord) yield { line: start, cells };
        cells = [];
        start = line;
      }
    } else if (char === '"' && state === "plain" && value === "") state = "quoted";
    else if (state === "closed" || char === '"') throw new SlaInputError(`line ${line}: unexpected character in quoted CSV field`);
    else value += char;
  }
  if (state === "quoted") throw new SlaInputError(`line ${start}: unterminated quote`);
  const hasRecord = cells.length || state === "closed" || value.trim();
  finishCell();
  if (hasRecord) yield { line: start, cells };
}

/** Parse an incident log (JSON or CSV). Strict: any bad row rejects the whole import with row-level errors. */
export function parseIncidentLog(text) {
  const errors = [];
  const incidents = [], maintenance = [];
  const src = String(text ?? "").replace(/^\uFEFF/, "");
  const first = src.trimStart()[0];
  if (!first) return { ok: false, errors: ["log is empty"], incidents, maintenance };
  const ids = new Map();
  const add = (label, rec) => {
    try {
      const start = parseTimestamp(rec.start), end = parseTimestamp(rec.end);
      if (end <= start) throw new SlaInputError("end must be after start");
      const kind = String(rec.type || "incident").toLowerCase();
      if (!["incident", "maintenance"].includes(kind)) throw new SlaInputError(`type must be incident or maintenance, got "${clip(kind)}"`);
      const item = { start: isoFromMs(start), end: isoFromMs(end) };
      for (const k of ["id", "region", "service", "label"]) if (rec[k] !== undefined && rec[k] !== "") item[k] = String(rec[k]).slice(0, 120);
      if (item.id) {
        if (ids.has(item.id)) throw new SlaInputError(`duplicate ID "${clip(item.id)}" (first used at ${ids.get(item.id)})`);
        ids.set(item.id, label);
      }
      (kind === "maintenance" ? maintenance : incidents).push(item);
    } catch (e) { errors.push(`${label}: ${e.message}`); }
  };
  if (first === "{" || first === "[") {
    let data;
    try { data = JSON.parse(src); } catch (e) { return { ok: false, errors: [`JSON parse error: ${e.message}`], incidents, maintenance }; }
    const inc = Array.isArray(data) ? data : data.incidents, mnt = Array.isArray(data) ? [] : data.maintenance || [];
    if (!Array.isArray(inc) || !Array.isArray(mnt)) return { ok: false, errors: ["JSON must be an array or {incidents:[],maintenance:[]}"], incidents, maintenance };
    if (inc.length + mnt.length > MAX_ROWS) return { ok: false, errors: [`too many rows (max ${MAX_ROWS})`], incidents, maintenance };
    inc.forEach((r, i) => (r && typeof r === "object" ? add(`incidents[${i}]`, r) : errors.push(`incidents[${i}]: must be an object`)));
    mnt.forEach((r, i) => (r && typeof r === "object" ? add(`maintenance[${i}]`, { ...r, type: "maintenance" }) : errors.push(`maintenance[${i}]: must be an object`)));
  } else {
    try {
      let head, rows = 0;
      for (const { line, cells } of csvRecords(src)) {
        if (!head) {
          head = cells.map((h) => h.trim().toLowerCase());
          if (!head.includes("start") || !head.includes("end") || new Set(head).size !== head.length) {
            throw new SlaInputError('CSV header must include unique "start" and "end" columns');
          }
          continue;
        }
        if (++rows > MAX_ROWS) throw new SlaInputError(`too many rows (max ${MAX_ROWS})`);
        if (cells.length > head.length) errors.push(`line ${line}: expected at most ${head.length} columns, found ${cells.length}`);
        else add(`line ${line}`, Object.fromEntries(head.map((h, k) => [h, cells[k] ?? ""])));
      }
    } catch (e) { errors.push(e.message); }
  }
  if (!errors.length && !incidents.length && !maintenance.length) errors.push("no incident rows found");
  return errors.length ? { ok: false, errors: errors.slice(0, 50), incidents: [], maintenance: [] } : { ok: true, errors: [], incidents, maintenance };
}
