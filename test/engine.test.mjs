import test from "node:test";
import assert from "node:assert/strict";
import {
  computeAudit, mergeIntervals, subtractIntervals, periodBounds, parseTimestamp, getTemplate, normalizeTemplate, matchTier,
  parseIncidentLog, parseMoneyToCents, creditCents, formatCents, uptimeScaled, filingStatus, verifyByBitmap, SlaInputError, TEMPLATES,
} from "../src/sla-engine.mjs";
import { SCENARIOS } from "../src/audit-store.mjs";

const T = (s) => parseTimestamp(s);
const cloud = () => getTemplate("cloud-compute");
const audit = (extra) => computeAudit({ template: cloud(), period: "2026-03", incidents: [], maintenance: [], ...extra });

test("overlapping incidents are merged, never double counted (10:00-10:30 + 10:15-10:45 = 45 not 60)", () => {
  const a = audit({ incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T10:30:00Z" }, { start: "2026-03-04T10:15:00Z", end: "2026-03-04T10:45:00Z" }] });
  assert.equal(a.naive_downtime_minutes, 60);
  assert.equal(a.deduplicated_downtime_minutes, 45);
  assert.equal(a.net_downtime_minutes, 45);
  assert.equal(a.merged_incidents.length, 1);
});

test("fully contained and touching intervals merge; disjoint ones stay apart", () => {
  const m = mergeIntervals([{ start: 0, end: 100 }, { start: 10, end: 20 }, { start: 100, end: 150 }, { start: 200, end: 210 }]);
  assert.deepEqual(m, [{ start: 0, end: 150 }, { start: 200, end: 210 }]);
});

test("mergeIntervals does not mutate its input and ignores empty intervals", () => {
  const input = [{ start: 50, end: 60 }, { start: 5, end: 5 }, { start: 1, end: 10 }];
  const copy = JSON.stringify(input);
  mergeIntervals(input);
  assert.equal(JSON.stringify(input), copy);
  assert.equal(mergeIntervals(input).length, 2);
});

test("property: merged union equals a brute-force per-second union on random intervals", () => {
  let seed = 12345;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (let round = 0; round < 200; round++) {
    const list = Array.from({ length: 1 + Math.floor(rnd() * 8) }, () => { const s = Math.floor(rnd() * 500); return { start: s, end: s + 1 + Math.floor(rnd() * 120) }; });
    const merged = mergeIntervals(list);
    const covered = new Set();
    for (const i of list) for (let t = i.start; t < i.end; t++) covered.add(t);
    assert.equal(merged.reduce((n, i) => n + i.end - i.start, 0), covered.size);
    for (let i = 1; i < merged.length; i++) assert.ok(merged[i].start > merged[i - 1].end);
  }
});

test("property: subtraction equals brute-force set difference", () => {
  let seed = 777;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const mk = () => mergeIntervals(Array.from({ length: 1 + Math.floor(rnd() * 5) }, () => { const s = Math.floor(rnd() * 300); return { start: s, end: s + 1 + Math.floor(rnd() * 80) }; }));
  for (let round = 0; round < 200; round++) {
    const a = mk(), b = mk();
    const inB = new Set(); for (const i of b) for (let t = i.start; t < i.end; t++) inB.add(t);
    let expect = 0; for (const i of a) for (let t = i.start; t < i.end; t++) if (!inB.has(t)) expect++;
    assert.equal(subtractIntervals(a, b).reduce((n, i) => n + i.end - i.start, 0), expect);
  }
});

test("maintenance windows are excluded by interval subtraction, even when only partly overlapping", () => {
  const a = audit({
    incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T12:00:00Z" }],
    maintenance: [{ start: "2026-03-04T09:00:00Z", end: "2026-03-04T10:30:00Z" }, { start: "2026-03-04T11:45:00Z", end: "2026-03-04T13:00:00Z" }],
  });
  assert.equal(a.deduplicated_downtime_minutes, 120);
  assert.equal(a.maintenance_excluded_minutes, 45);
  assert.equal(a.net_downtime_minutes, 75);
});

test("calendar months: 28/29/30/31 days incl. leap years", () => {
  assert.equal(periodBounds("2026-02").totalMinutes, 28 * 1440);
  assert.equal(periodBounds("2028-02").totalMinutes, 29 * 1440);
  assert.equal(periodBounds("2100-02").totalMinutes, 28 * 1440, "2100 is not a leap year");
  assert.equal(periodBounds("2000-02").totalMinutes, 29 * 1440, "2000 is a leap year");
  assert.equal(periodBounds("2026-04").totalMinutes, 30 * 1440);
  assert.equal(periodBounds("2026-12").totalMinutes, 31 * 1440);
  assert.throws(() => periodBounds("2026-13"), SlaInputError);
  assert.throws(() => periodBounds("2026-1"), SlaInputError);
});

test("uptime percentage is exact to 4 decimals", () => {
  // 43.2 minutes of 43200 = 99.9% exactly
  assert.equal(audit({ period: "2026-04", incidents: [{ start: "2026-04-01T00:00:00Z", end: "2026-04-01T00:43:12Z" }] }).uptime_pct, "99.9000");
  assert.equal(uptimeScaled(1000000, 1), 999999);
  assert.equal(uptimeScaled(3, 1), 666667, "rounds half up from the exact ratio");
});

test("credit tier edge: 99.9000% meets a 99.9% SLA, 99.8999% breaches it", () => {
  const tpl = normalizeTemplate(getTemplate("managed-db"));
  assert.equal(matchTier(tpl.tiers, 999000), null, "exactly at the threshold is not below it");
  assert.equal(matchTier(tpl.tiers, 998999).credit2, 1000);
  // and through the full audit: 4-decimal rounded uptime decides
  const apr = (sec) => computeAudit({ template: getTemplate("managed-db"), period: "2026-04", incidents: [{ start: "2026-04-01T00:00:00Z", end: new Date(Date.UTC(2026, 3, 1) + sec * 1000).toISOString().replace(".000Z", "Z") }] });
  assert.equal(apr(2592).uptime_pct, "99.9000");           // 43.2 min
  assert.equal(apr(2592).credit_pct, "0.00");
  assert.equal(apr(2640).uptime_pct, "99.8981");           // 44 min
  assert.equal(apr(2640).credit_pct, "10.00");
});

test("all bracket boundaries pick the right credit", () => {
  const tpl = normalizeTemplate(getTemplate("cloud-compute"));
  const pick = (u) => matchTier(tpl.tiers, u)?.credit2 ?? 0;
  assert.equal(pick(999500), 0);
  assert.equal(pick(999499), 1000);
  assert.equal(pick(990000), 1000);
  assert.equal(pick(989999), 2500);
  assert.equal(pick(950000), 2500);
  assert.equal(pick(949999), 10000);
  assert.equal(pick(0), 10000);
});

test("cent rounding is half-up on integer math", () => {
  assert.equal(creditCents(4800000, 2500), 1200000);
  assert.equal(creditCents(1, 5000), 1, "0.5 cent rounds up");
  assert.equal(creditCents(10001, 1050), 1050, "1050.105 rounds down");
  assert.equal(creditCents(333, 1000), 33, "33.3 rounds down");
  assert.equal(creditCents(335, 1000), 34, "33.5 rounds up");
  assert.equal(formatCents(31050050), "$310,500.50");
  assert.equal(creditCents(0, 10000), 0);
});

test("numeric zero is preserved: $0 spend and 0% credit are real values, not fallbacks", () => {
  assert.equal(parseMoneyToCents(0), 0);
  assert.equal(parseMoneyToCents("0.00"), 0);
  const a = audit({ monthlySpendUsd: 0 });
  assert.equal(a.credit_cents, 0, "spend 0 stays 0, not null");
  const ok = audit({ monthlySpendUsd: 48000 });
  assert.equal(ok.credit_pct, "0.00");
  assert.equal(ok.credit_cents, 0);
  assert.equal(audit({}).credit_cents, null, "no spend given means unknown, not zero");
  const t = normalizeTemplate({ ...cloud(), filing_days: 0 });
  assert.equal(t.filing_days, 0, "filing_days 0 is kept");
  assert.equal(filingStatus(T("2026-04-01T00:00:00Z"), 0, T("2026-04-01T00:00:01Z")).status, "expired");
});

test("money parsing rejects junk and sub-cent precision", () => {
  for (const bad of ["abc", "-5", "1.234", "1e5", "", "12,34.5.6", null]) assert.throws(() => parseMoneyToCents(bad), SlaInputError, String(bad));
  assert.equal(parseMoneyToCents("$48,000.50"), 4800050);
});

test("filing deadline countdown: open, closes exactly at the deadline, expired, period still open", () => {
  const end = T("2026-04-01T00:00:00Z");
  const open = filingStatus(end, 30, T("2026-04-10T12:00:00Z"));
  assert.equal(open.status, "open");
  assert.equal(open.days_remaining, 20);
  assert.equal(open.hours_remaining, 12);
  assert.equal(open.deadline, "2026-05-01T00:00:00Z");
  assert.equal(filingStatus(end, 30, T("2026-05-01T00:00:00Z")).status, "expired");
  assert.equal(filingStatus(end, 30, T("2026-04-30T23:59:59Z")).status, "open");
  assert.equal(filingStatus(end, 30, T("2026-05-03T06:00:00Z")).days_remaining, 2);
  assert.equal(filingStatus(end, 30, T("2026-03-15T00:00:00Z")).status, "period_open");
});

test("incidents outside the period are ignored with a warning; spanning ones are clipped", () => {
  const a = audit({ incidents: [{ start: "2026-02-28T23:00:00Z", end: "2026-03-01T01:00:00Z" }, { start: "2026-05-01T00:00:00Z", end: "2026-05-01T01:00:00Z" }] });
  assert.equal(a.net_downtime_minutes, 60);
  assert.match(a.warnings[0], /1 incident/);
});

test("time zone offsets convert to UTC before merging", () => {
  const a = audit({ incidents: [{ start: "2026-03-04T12:00:00+02:00", end: "2026-03-04T12:30:00+02:00" }, { start: "2026-03-04T10:15:00Z", end: "2026-03-04T10:45:00Z" }] });
  assert.equal(a.net_downtime_minutes, 45);
});

test("timestamp validation: missing zone, impossible dates, fractional seconds, bad order", () => {
  for (const bad of ["2026-03-04T10:00:00", "2026-02-30T10:00:00Z", "2026-13-01T10:00:00Z", "2026-03-04T25:00:00Z", "2026-03-04T10:00:00.5Z", "yesterday", "2026-03-04 10:00:00Z", 12345]) assert.throws(() => parseTimestamp(bad), SlaInputError, String(bad));
  assert.equal(T("2026-03-04T10:00Z"), T("2026-03-04T10:00:00Z"));
  assert.throws(() => audit({ incidents: [{ start: "2026-03-04T11:00:00Z", end: "2026-03-04T10:00:00Z" }] }), /invalid incidents/);
});

test("second algorithm (per-second bitmap) agrees with interval algebra on every scenario", () => {
  for (const s of Object.values(SCENARIOS)) {
    const a = computeAudit({ template: getTemplate(s.templateId), period: s.period, incidents: s.incidents, maintenance: s.maintenance });
    assert.equal(a.cross_check.agrees, true, s.id);
  }
  const { startMs, endMs } = periodBounds("2026-03");
  assert.equal(verifyByBitmap(startMs, endMs, [{ start: startMs, end: startMs + 60000 }], [{ start: startMs, end: startMs + 30000 }]), 30000);
});

test("the three shipped scenarios land on their advertised credit tiers", () => {
  const run = (id) => { const s = SCENARIOS[id]; return computeAudit({ template: getTemplate(s.templateId), period: s.period, incidents: s.incidents, maintenance: s.maintenance, monthlySpendUsd: s.private.monthly_spend_usd, nowMs: Date.parse(s.asOf) }); };
  const a = run("multi-region-db"), b = run("maintenance-trap"), c = run("control-plane");
  assert.equal(a.credit_pct, "25.00"); assert.equal(a.net_downtime_minutes, 620); assert.equal(formatCents(a.credit_cents), "$12,000.00");
  assert.equal(b.credit_pct, "10.00"); assert.equal(b.net_downtime_minutes, 90); assert.equal(b.naive_credit_pct, "25.00", "naive sum would claim a bigger tier");
  assert.equal(c.credit_pct, "100.00"); assert.equal(formatCents(c.credit_cents), "$310,500.50");
});

test("templates: built-ins normalize; invalid custom brackets are rejected with reasons", () => {
  for (const t of TEMPLATES) assert.ok(normalizeTemplate(t).tiers.length >= 3);
  const bad = (patch) => assert.throws(() => normalizeTemplate({ ...cloud(), ...patch }), SlaInputError);
  bad({ sla_pct: "101" });
  bad({ sla_pct: "99.99999" });
  bad({ tiers: [] });
  bad({ filing_days: -1 });
  bad({ filing_days: 1.5 });
  bad({ tiers: [{ below_pct: "99", credit_pct: "50" }, { below_pct: "95", credit_pct: "10" }] });
  bad({ tiers: [{ below_pct: "99", credit_pct: "10" }, { below_pct: "99", credit_pct: "20" }] });
  bad({ tiers: [{ below_pct: "99", credit_pct: "101" }] });
  const custom = normalizeTemplate({ id: "c", name: "c", sla_pct: "99.5", filing_days: 15, tiers: [{ below_pct: "95", credit_pct: "30" }, { below_pct: "99.5", credit_pct: "5.5" }] });
  assert.equal(custom.tiers[0].below4, 995000, "tiers are sorted");
  assert.equal(audit({ template: custom, period: "2026-04", incidents: [{ start: "2026-04-01T00:00:00Z", end: "2026-04-01T06:00:00Z" }] }).credit_pct, "5.50");
});

test("CSV import: valid rows, maintenance rows, quoted fields", () => {
  const r = parseIncidentLog('start,end,type,region,label\n2026-03-04T10:00:00Z,2026-03-04T10:30:00Z,incident,us-east,"API, errors"\n2026-03-04T10:15:00Z,2026-03-04T10:45:00Z,maintenance,global,"say ""hi"""\n\n');
  assert.equal(r.ok, true);
  assert.equal(r.incidents.length, 1);
  assert.equal(r.maintenance.length, 1);
  assert.equal(r.incidents[0].label, "API, errors");
  assert.equal(r.maintenance[0].label, 'say "hi"');
});

test("CSV/JSON import errors are specific and reject the whole log", () => {
  const csv = parseIncidentLog("start,end\n2026-03-04T10:00:00Z,2026-03-04T09:00:00Z\nnot-a-date,2026-03-04T09:00:00Z\n2026-03-04T10:00:00,2026-03-04T11:00:00Z");
  assert.equal(csv.ok, false);
  assert.equal(csv.errors.length, 3);
  assert.match(csv.errors[0], /^line 2: end must be after start/);
  assert.match(csv.errors[1], /^line 3: invalid timestamp/);
  assert.match(csv.errors[2], /^line 4: invalid timestamp/);
  assert.deepEqual(csv.incidents, []);
  assert.equal(parseIncidentLog("a,b\n1,2").ok, false);
  assert.match(parseIncidentLog("a,b\n1,2").errors[0], /header/);
  assert.match(parseIncidentLog("").errors[0], /empty/);
  assert.match(parseIncidentLog("{bad json").errors[0], /JSON parse error/);
  assert.match(parseIncidentLog('start,end,type\n2026-03-04T10:00:00Z,2026-03-04T11:00:00Z,outage').errors[0], /type must be/);
  assert.match(parseIncidentLog('start,end\n"2026-03-04T10:00:00Z,2026-03-04T11:00:00Z').errors[0], /unterminated/);
  const json = parseIncidentLog(JSON.stringify({ incidents: [{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T11:00:00Z", label: "<img src=x onerror=alert(1)>" }, { start: "bad", end: "x" }] }));
  assert.equal(json.ok, false);
  assert.match(json.errors[0], /^incidents\[1\]/);
  const arr = parseIncidentLog(JSON.stringify([{ start: "2026-03-04T10:00:00Z", end: "2026-03-04T11:00:00Z" }]));
  assert.equal(arr.ok, true);
  assert.match(parseIncidentLog(JSON.stringify(Array.from({ length: 2001 }, () => ({ start: "2026-03-04T10:00:00Z", end: "2026-03-04T11:00:00Z" })))).errors[0], /too many rows/);
});
