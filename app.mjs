// SLAForge studio. All DOM is built with textContent and createElement; no HTML string is ever parsed.
import { loadBundle, NetworkRuntime, scanOutbound, validateNetwork } from "./runtime/oaw-runtime.mjs";
import { createBridgeTransport } from "./runtime/action-bridge.mjs";
import { createLlmDriver, DEFAULT_ROUTER } from "./runtime/byok.mjs";
import { App } from "./src/app-core.mjs";
import { SCENARIOS } from "./src/audit-store.mjs";
import { TEMPLATES, computeAudit, formatCents, normalizeTemplate, parseIncidentLog, parseMoneyToCents, parseTimestamp, SlaInputError, getTemplate } from "./src/sla-engine.mjs";
import { verifyDossier } from "./src/receipt.mjs";
import { installDeterministicAgents, runRedTeam, PEER_REF } from "./src/audit-agents.mjs";
import { registerActions, auditFromStore } from "./site-actions.js";

const $ = (id) => document.getElementById(id);
const h = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return e;
};
const clear = (el) => el.replaceChildren();

const PRIVATE_FIELDS = [["monthly_spend_usd", "p-spend", "Monthly spend"], ["account_id", "p-account", "Account ID"], ["billing_email", "p-email", "Billing email"], ["contract_notes", "p-notes", "Contract notes"]];
const ui = { periodError: "", rt: null, receipt: null, privateInputs: [], redTeam: null, scenarioId: null, simulated: false };

// ------------------------------------------------------------------ dialogs
function modal(dialog, buttons, fill) {
  return new Promise((resolve) => {
    fill();
    const done = (value) => { for (const [b, fn] of cleanups) b.removeEventListener("click", fn); dialog.removeEventListener("cancel", onCancel); if (dialog.open) dialog.close(); resolve(value); };
    const cleanups = buttons.map(([id, value]) => { const b = $(id), fn = () => done(value); b.addEventListener("click", fn); return [b, fn]; });
    const onCancel = (e) => { e.preventDefault(); done(false); };
    dialog.addEventListener("cancel", onCancel);
    dialog.showModal();
  });
}

function askConsent({ origin, request, action, args, privateFieldsAttached }) {
  return modal($("dlg-consent"), [["consent-allow", true], ["consent-deny", false]], () => {
    $("consent-origin").textContent = origin;
    $("consent-action").textContent = action;
    $("consent-request").textContent = request;
    $("consent-arguments").textContent = JSON.stringify(args);
    $("consent-fields").textContent = `${privateFieldsAttached} (zero sly_data fields are sent)`;
    $("consent-sim").hidden = !ui.simulated;
  });
}

function askSeal({ args, destination, action }) {
  return modal($("dlg-seal"), [["seal-confirm", true], ["seal-cancel", false]], () => {
    $("seal-destination").textContent = `${destination || location.href} · ${action || "seal_claim_dossier"}`;
    const cur = App.store.version;
    $("seal-expected").textContent = String(args.expectedVersion);
    $("seal-current").textContent = String(cur);
    $("seal-match").textContent = args.expectedVersion === cur ? "match: safe to seal" : "STALE: sealing would be refused";
    const c = computeCurrent();
    $("seal-summary").textContent = c.audit ? `${c.audit.uptime_pct}% uptime → ${c.audit.credit_pct}% credit` : "—";
  });
}

function askAction(proposal) {
  if (proposal.action === "seal_claim_dossier") return askSeal(proposal);
  return modal($("dlg-action"), [["action-approve", true], ["action-decline", false]], () => {
    $("action-destination").textContent = `${proposal.destination} · ${proposal.action}`;
    $("action-arguments").textContent = JSON.stringify(proposal.args, null, 2);
  });
}

// ------------------------------------------------------------------ compute
function currentSpend() { const v = ui.rt.sly.get("monthly_spend_usd"); return v === undefined ? undefined : v; }
function computeCurrent() {
  try { return { audit: auditFromStore({ monthly_spend_usd: currentSpend() }) }; }
  catch (e) { return { error: e instanceof SlaInputError ? [e.message, ...e.errors].join(" · ") : String(e.message) }; }
}

// ------------------------------------------------------------------ renderers
function metric(label, value, note, cls = "") { return h("div", { class: `metric ${cls}` }, h("small", { text: label }), h("strong", { text: value }), h("em", { text: note || "" })); }

function renderResults() {
  const { audit, error } = computeCurrent();
  $("audit-error").textContent = ui.periodError || error || "";
  const box = $("metrics"); clear(box); clear($("compare"));
  $("version-chip").textContent = `version ${App.store.version}${App.store.sealed ? " · sealed" : ""}`;
  $("chip-clock").textContent = App.store.asOf ? `demo clock ${App.store.asOf.replace(":00Z", "Z")}` : "real clock";
  if (!audit) { clear($("timeline")); return; }
  box.append(
    metric("Uptime", `${audit.uptime_pct}%`, `target ${audit.sla_target_pct}% · ${audit.meets_sla ? "met" : "missed"}`, audit.meets_sla ? "good" : "bad"),
    metric("Net billable downtime", `${audit.net_downtime_minutes} min`, `of ${audit.total_minutes} min (${audit.period_days} days)`),
    metric("Credit tier", `${audit.credit_pct}%`, audit.credit_tier, audit.credit_pct === "0.00" ? "good" : "bad"),
    audit.credit_cents === null ? metric("Credit amount", "enter spend", "private, computed locally", "priv") : metric("Credit amount", formatCents(audit.credit_cents), "private, computed locally", "priv"),
    metric("Filing window", audit.filing.status === "expired" ? "closed" : audit.filing.status === "unknown" ? "?" : `${audit.filing.days_remaining}d ${audit.filing.hours_remaining}h`, audit.filing.countdown || "", audit.filing.status === "expired" ? "bad" : ""),
  );
  $("compare").append(
    h("div", { class: "cmp naive" }, "Naive sum of incident durations", h("b", { text: `${audit.naive_downtime_minutes} min → ${audit.naive_uptime_pct}% → ${audit.naive_credit_pct}% credit` })),
    h("div", { class: "cmp true" }, "Deduplicated, maintenance excluded", h("b", { text: `${audit.net_downtime_minutes} min → ${audit.uptime_pct}% → ${audit.credit_pct}% credit` })),
  );
  renderTimeline(audit);
}

function renderTimeline(audit) {
  const tl = $("timeline"); clear(tl);
  const incs = App.store.incidents, mnts = App.store.maintenance;
  if (!incs.length) { tl.append(h("p", { class: "hint", text: "No incidents in this audit." })); return; }
  const ms = (t) => parseTimestamp(t);
  const all = [...incs, ...mnts].flatMap((i) => [ms(i.start), ms(i.end)]);
  const lo = Math.min(...all) - 3600000, hi = Math.max(...all) + 3600000, span = hi - lo;
  const track = (items, cls) => {
    const t = h("div", { class: "tl-track" });
    for (const i of items) {
      const a = ms(i.start), b = ms(i.end);
      const bar = h("div", { class: `tl-bar ${cls}`, title: `${i.label || ""} ${i.start} → ${i.end}`.trim() });
      bar.style.left = `${((a - lo) / span) * 100}%`; bar.style.width = `${Math.max(((b - a) / span) * 100, 0.4)}%`;
      t.append(bar);
    }
    return t;
  };
  for (const i of incs) tl.append(h("div", { class: "tl-row" }, h("span", { text: i.region || i.id }), track([i], "inc")));
  if (mnts.length) tl.append(h("div", { class: "tl-row" }, h("span", { text: "maintenance" }), track(mnts, "mnt")));
  tl.append(h("div", { class: "tl-row" }, h("span", { text: "merged" }), track(audit.merged_incidents, "merged")));
  tl.append(h("div", { class: "tl-row" }, h("span", { text: "net billable" }), track(audit.net_intervals, "net")));
  tl.append(h("div", { class: "tl-axis" }, h("span", { text: new Date(lo).toISOString().slice(0, 16) + "Z" }), h("span", { text: new Date(hi).toISOString().slice(0, 16) + "Z" })));
}

function renderTrace(events = ui.rt.trace) {
  const ol = $("trace"); clear(ol);
  if (!events.length) { ol.append(h("li", { class: "empty", text: "Run the audit to see every agent hop, tool call and limit counter." })); return; }
  for (const e of events) {
    let line;
    if (e.kind === "agent_start") line = [h("b", { text: e.agent }), e.caller ? ` ← ${e.caller}` : " (front man)", ` · depth ${e.depth}`];
    else if (e.kind === "agent_end") line = [h("b", { text: `${e.agent} done` }), ` · ${e.summary.slice(0, 110)}`];
    else if (e.kind === "tool_call") line = [`${e.agent} calls tool `, h("b", { text: e.action })];
    else if (e.kind === "tool_result") line = [`${e.action} → ${e.status}${e.ok === false ? " (refused)" : ""}`];
    else if (e.kind === "peer_call") line = [`${e.agent} calls peer `, h("b", { text: e.peer }), ` · ${e.action}`];
    else if (e.kind === "peer_result") line = [`peer reply is UNTRUSTED data · ${e.injection_flags.length} injection flag(s)`];
    else line = [`${e.kind}${e.reason ? `: ${e.reason}` : ""}${e.peer ? ` (${e.peer})` : ""}`];
    ol.append(h("li", { class: e.kind }, line));
  }
  const c = ui.rt.counters;
  $("trace-counters").textContent = `invocations ${c.invocations}/${ui.rt.limits.maxInvocations} · max depth ${c.maxDepth}/${ui.rt.limits.maxDepth} · remote calls ${c.remoteCalls}/${ui.rt.limits.maxRemoteCalls} · timeout ${ui.rt.limits.timeoutMs} ms`;
}

function kvRows(dl, rows, cls) { clear(dl); for (const [k, v] of rows) dl.append(h("dt", { text: k }), h("dd", { class: cls || "", text: v })); }

function renderPrivacy() {
  const rt = ui.rt, sly = rt.sly.snapshot();
  const local = PRIVATE_FIELDS.map(([key, , label]) => [label, sly[key] ? (key === "monthly_spend_usd" ? `${formatCents(parseMoneyToCents(sly[key]))}/mo` : sly[key]) : "—"]);
  local.push(["Credit amount", sly.credit_usd || "—"]);
  kvRows($("local-values"), local, "priv");
  kvRows($("public-values"), [["audit_hash", sly.audit_hash ? sly.audit_hash.slice(0, 16) + "…" : "—"], ["credit_tier_pct", sly.credit_tier_pct ? `${sly.credit_tier_pct}%` : "—"]]);
  $("fw-allowed").textContent = rt.firewall.allowedCount();
  $("fw-blocked").textContent = rt.firewall.blockedCount();
  $("fw-egress").textContent = rt.ledger.entries.length;
  const text = rt.ledger.entries.map((e) => e.payload).join("\n");
  $("fw-leaks").textContent = scanOutbound(text, sly, rt.privateKeys).length;
  const body = $("fw-log"); clear(body);
  for (const e of rt.firewall.log.slice(-40).reverse()) {
    body.append(h("tr", {}, h("td", { text: `${e.direction}: ${e.from}→${e.to}` }), h("td", { text: e.key }), h("td", { class: `dec-${e.decision}`, title: e.reason, text: `${e.decision}${e.reason ? ` · ${e.reason}` : ""}` })));
  }
  const eg = $("egress"); clear(eg);
  if (!rt.ledger.entries.length) eg.append(h("li", { class: "empty", text: "Nothing has left the browser." }));
  for (const e of rt.ledger.entries) eg.append(h("li", {}, `#${e.seq} ${e.kind} → ${e.target} · ${e.bytes} bytes · ${e.payload.slice(0, 160)}${e.payload.length > 160 ? "…" : ""}`));
}

function renderReceipt() {
  const card = $("receipt-card");
  card.hidden = !ui.receipt;
  if (!ui.receipt) return;
  $("receipt-hash").textContent = ui.receipt.sha256;
  $("receipt-meta").textContent = `SHA-256 over the canonical dossier payload · sealed audit version ${ui.receipt.version}`;
}

function renderAll() { renderResults(); renderPrivacy(); renderReceipt(); }

function say(kind, text) { const el = $("action-result"); clear(el); el.append(h("span", { class: kind, text })); }

// ------------------------------------------------------------------ editing
function afterMutation() {
  if (!App.store.sealed) {
    if (ui.receipt) say("no", "Inputs changed. Seal again to issue a receipt for this version.");
    ui.receipt = null;
    for (const key of ["claim_dossier", "claim_dossier_md", "audit_hash", "credit_tier_pct", "credit_usd"]) ui.rt.sly.delete(key);
    clear($("verify-result"));
  }
  renderAll();
}

function syncPrivateFromInputs(initializing = false) {
  const inputs = PRIVATE_FIELDS.map(([, id]) => $(id).value.trim());
  const changed = inputs.some((value, i) => value !== ui.privateInputs[i]);
  ui.privateInputs = inputs;
  const err = $("p-error"); err.textContent = "";
  for (const [i, [key]] of PRIVATE_FIELDS.entries()) {
    const v = inputs[i];
    if (!v) { ui.rt.sly.delete(key); continue; }
    if (key === "monthly_spend_usd") { try { parseMoneyToCents(v); ui.rt.sly.set(key, v); } catch (e) { ui.rt.sly.delete(key); err.textContent = e.message; } }
    else ui.rt.sly.set(key, v);
  }
  if (changed && !initializing) App.store.invalidateInputs();
  afterMutation();
}

function loadPrivateInputs(vals) { for (const [key, id] of PRIVATE_FIELDS) $(id).value = vals?.[key] || ""; syncPrivateFromInputs(true); }

function renderTemplateEditor() {
  const t = App.store.customTemplate || getTemplate(App.store.templateId);
  const n = normalizeTemplate(t).public;
  $("tpl-select").value = App.store.customTemplate ? "custom" : App.store.templateId;
  $("period").value = App.store.period;
  $("tpl-sla").value = n.sla_pct; $("tpl-filing").value = String(n.filing_days);
  const box = $("tiers"); clear(box);
  for (const [i, tier] of n.tiers.entries()) {
    box.append(h("div", { class: "tier-row" }, h("input", { type: "text", "data-tier": i, "data-f": "below", value: tier.below_pct, "aria-label": `Tier ${i + 1} uptime below percent`, inputmode: "decimal" }), h("input", { type: "text", "data-tier": i, "data-f": "credit", value: tier.credit_pct, "aria-label": `Tier ${i + 1} credit percent`, inputmode: "decimal" })));
  }
  $("tpl-note").textContent = App.store.customTemplate ? "Custom brackets (edited by you)." : (TEMPLATES.find((x) => x.id === App.store.templateId)?.note || "");
}

function editTemplate() {
  const tiers = [...$("tiers").querySelectorAll(".tier-row")].map((r) => { const [a, b] = r.querySelectorAll("input"); return { below_pct: a.value.trim(), credit_pct: b.value.trim() }; });
  const filing = Number($("tpl-filing").value.trim());
  const custom = { id: "custom", name: "Custom brackets", sla_pct: $("tpl-sla").value.trim(), filing_days: $("tpl-filing").value.trim() === "" ? NaN : filing, tiers };
  try { normalizeTemplate(custom); $("tpl-error").textContent = ""; } catch (e) { $("tpl-error").textContent = [e.message, ...(e.errors || [])].join(" · "); return; }
  App.store.setConfig({ customTemplate: custom });
  $("tpl-select").value = "custom";
  afterMutation();
}

function loadScenario(id) {
  App.store.loadScenario(id);
  ui.periodError = ""; ui.scenarioId = id; ui.rt.sly.clear(); ui.rt.ledger.clear(); ui.rt.firewall.log.length = 0; ui.receipt = null; ui.redTeam = null;
  loadPrivateInputs(SCENARIOS[id].private);
  renderTemplateEditor(); renderTrace([]); clear($("answer")); clear($("red-results")); clear($("action-result")); clear($("log-errors"));
  for (const b of document.querySelectorAll(".scn")) b.setAttribute("aria-pressed", String(b.dataset.id === id));
  afterMutation();
}

// ------------------------------------------------------------------ actions
async function runAudit() {
  const q = ($("byok-question").value || "").toLowerCase();
  ui.rt.plan = { federate: $("opt-peer").checked || (!ui.rt.llm && /peer|partner/.test(q)), seal: !ui.rt.llm && /\bseal\b/.test(q) };
  ui.simulated = false;
  $("btn-run").disabled = true;
  try {
    const request = ui.rt.llm ? ($("byok-question").value || "Audit the current outage and tell me which credit tier applies.") : "Audit the current outage against the contract SLA.";
    const result = await ui.rt.run(request);
    renderTrace(result.trace);
    const ans = $("answer"); clear(ans);
    ans.textContent = result.ok ? result.text : `Run stopped: ${result.error}`;
    captureReceipt();
  } catch (e) { $("answer").textContent = `Run failed: ${e.message}`; }
  finally { $("btn-run").disabled = false; renderAll(); }
}

function captureReceipt() {
  const json = ui.rt.sly.get("claim_dossier");
  if (!json || !App.store.sealed) return;
  ui.receipt = { sha256: App.store.sealed.receipt_sha256, version: App.store.sealed.version, json, md: ui.rt.sly.get("claim_dossier_md") };
}

async function sealNow() {
  const res = await ui.rt.registry.invoke("seal_claim_dossier", { expectedVersion: App.store.version });
  if (res.status === "cancelled") say("no", "Sealing declined. Nothing changed.");
  else if (res.status !== "succeeded") say("no", `Seal error: ${res.error}`);
  else if (res.result.ok === false) say("no", `Seal refused (${res.result.reason}): ${res.result.message || ""}`);
  else { captureReceipt(); say("ok", `Sealed. Receipt ${res.result.receipt_sha256}`); }
  renderAll();
}

async function addIncident(stale) {
  const state = App.store.snapshot();
  const base = Date.parse(`${App.store.period}-20T12:00:00Z`);
  const start = new Date(base).toISOString().replace(".000Z", "Z"), end = new Date(base + 20 * 60000).toISOString().replace(".000Z", "Z");
  const res = await ui.rt.registry.invoke("add_incident", { expectedVersion: stale ? Math.max(1, state.version - 1) : state.version, start, end, region: "manual", label: "Added from the studio" });
  if (res.status === "succeeded" && res.result.ok) say("ok", `Incident ${res.result.incident_id} added; audit is now version ${res.result.newVersion}.`);
  else say("no", `Refused: ${res.result?.reason || res.error}${res.result?.message ? ` — ${res.result.message}` : ""}`);
  afterMutation();
}

async function askPeerNow() {
  ui.simulated = false;
  const a = computeCurrent().audit;
  const args = { template_id: a?.template.id && TEMPLATES.some((t) => t.id === a.template.id) ? a.template.id : "cloud-compute", uptime_pct: a ? a.uptime_pct : "99.9" };
  ui.rt.beginRun();
  const ctx = ui.rt.agentContext("peer_federator", 1, {});
  const res = await ctx.callPeer(PEER_REF, { request: `Public credit tier for uptime ${args.uptime_pct}% on template ${args.template_id}`, action: "calculate_credit_tier", arguments: args });
  $("peer-result").textContent = res.status === "succeeded" ? `Peer answered (untrusted data): ${JSON.stringify(res.result.peer_data)}` : `${res.status}: ${res.error}`;
  renderTrace(); renderPrivacy();
}

async function redTeam() {
  ui.simulated = true;
  $("btn-red").disabled = true;
  const list = $("red-results"); clear(list);
  try {
    const r = await runRedTeam(ui.rt);
    for (const a of r.attempts) list.append(h("li", { class: a.outcome }, h("b", { text: `${a.layer}: ${a.outcome.toUpperCase()}` }), ` — ${a.detail}`));
    list.append(h("li", { class: `verdict ${r.ok ? "blocked" : "LEAKED"}`, text: r.ok ? `DEFENDED: ${r.blocked_total} boundary decisions blocked, ${r.egress_entries} outbound request(s), 0 private values left the browser.` : "FAILED: a private value may have left the browser." }));
    ui.redTeam = r;
  } catch (e) { list.append(h("li", { class: "LEAKED", text: `Red-team error: ${e.message}` })); }
  finally { ui.simulated = false; $("btn-red").disabled = false; renderTrace(); renderPrivacy(); }
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

async function verifyReceipt(tamper) {
  if (!ui.receipt) return;
  const current = ui.receipt;
  const d = JSON.parse(current.json);
  if (tamper) d.payload.audit.credit_pct = d.payload.audit.credit_pct === "0.00" ? "1.00" : "0.00";
  const r = await verifyDossier(d);
  if (current !== ui.receipt) return;
  const el = $("verify-result");
  el.className = `verify ${r.ok ? "ok" : "no"}`;
  el.textContent = r.ok ? `Receipt verified: recomputed SHA-256 matches ${r.sha256.slice(0, 16)}…` : `${tamper ? "Tampered copy: " : ""}verification FAILED (${r.reason}).`;
}

// ------------------------------------------------------------------ BYOK
function enableByok() {
  const status = $("byok-status");
  try {
    const driver = createLlmDriver({ endpoint: $("byok-endpoint").value, apiKey: $("byok-key").value, model: $("byok-model").value.trim() });
    $("byok-key").value = "";
    ui.rt.llm = driver;
    $("chip-mode").textContent = "Live LLM mode (BYOK)"; $("chip-mode").classList.add("live");
    status.textContent = `Live mode on: ${driver.endpoint} · ${driver.model}. Key is held in memory only. Private fields are scanned out of every request.`;
  } catch (e) { status.textContent = `Not enabled: ${e.message}`; }
}
function disableByok() {
  ui.rt.llm = null; $("byok-key").value = "";
  $("chip-mode").textContent = "Zero-key deterministic mode"; $("chip-mode").classList.remove("live");
  $("byok-status").textContent = "Zero-key deterministic mode is active. Key wiped.";
}

// ------------------------------------------------------------------ boot
async function boot() {
  const chip = $("chip-valid");
  let bundle;
  try { bundle = await loadBundle("./"); } catch (e) { chip.textContent = "manifest rejected"; chip.classList.add("bad"); $("banner").hidden = false; $("banner").textContent = `Cannot start: ${e.message}`; return; }
  const selfBase = new URL("./", location.href).href;
  const rt = new NetworkRuntime({
    manifest: bundle.manifest, network: bundle.network, links: bundle.links, baseUrl: selfBase,
    hooks: { confirmAction: askAction, consentPeer: askConsent },
    peerTransport: createBridgeTransport({ selfBase }),
  });
  ui.rt = rt;
  const mod = await import(new URL(bundle.manifest.actions.module, bundle.base).href);
  await mod.registerActions({ register: (d) => rt.registry.register(d) });
  installDeterministicAgents(rt);
  const agents = bundle.network.tools.filter((t) => t.function).length;
  chip.textContent = `MVP 0.3 manifest ✓ · network ✓ · ${agents} agents · ${rt.registry.names().length} actions`;
  chip.classList.add("ok");
  $("peers").textContent = bundle.manifest.allowed_peers.map((p) => (p === "self" ? "self (this site's public bridge)" : p)).join(", ");
  $("byok-endpoint").value = bundle.manifest.llm_router.base_url || DEFAULT_ROUTER;
  $("byok-model").value = bundle.network.llm_config?.model_name || "gpt-4o-mini";
  $("byok-question").value = bundle.manifest.networks[0].sample_queries[0];

  const sel = $("tpl-select");
  for (const t of TEMPLATES) sel.append(h("option", { value: t.id, text: t.name }));
  sel.append(h("option", { value: "custom", text: "Custom brackets (edit below)" }));
  const scn = $("scenarios");
  for (const s of Object.values(SCENARIOS)) {
    const credit = { "multi-region-db": "25% credit", "maintenance-trap": "10% credit", "control-plane": "100% credit" }[s.id];
    scn.append(h("button", { class: "scn", "data-id": s.id, "aria-pressed": "false", onclick: () => loadScenario(s.id) }, h("b", { text: `${s.title} — ${credit}` }), h("span", { text: s.blurb })));
  }
  sel.addEventListener("change", () => { if (sel.value === "custom") return editTemplate(); App.store.setConfig({ templateId: sel.value }); renderTemplateEditor(); afterMutation(); });
  $("period").addEventListener("change", () => {
    ui.periodError = "";
    try { computeAuditPeriodCheck($("period").value.trim()); App.store.setConfig({ period: $("period").value.trim() }); } catch (e) { ui.periodError = e.message; }
    afterMutation();
  });
  for (const id of ["tpl-sla", "tpl-filing"]) $(id).addEventListener("change", editTemplate);
  $("tiers").addEventListener("change", editTemplate);
  for (const [, id] of PRIVATE_FIELDS) $(id).addEventListener("input", () => syncPrivateFromInputs());
  $("log-import").addEventListener("click", () => {
    const r = parseIncidentLog($("log-input").value), errs = $("log-errors"); clear(errs);
    if (!r.ok) { for (const m of r.errors) errs.append(h("li", { text: m })); return; }
    App.store.replaceLog(r); ui.scenarioId = null; renderTrace([]); afterMutation();
    errs.append(h("li", { text: `Imported ${r.incidents.length} incident(s) and ${r.maintenance.length} maintenance window(s).` }));
  });
  $("log-sample").addEventListener("click", () => { $("log-input").value = "start,end,type,region,label\n2026-03-04T10:00:00Z,2026-03-04T10:30:00Z,incident,us-east,API errors\n2026-03-04T10:15:00Z,2026-03-04T10:45:00Z,incident,eu-west,Replication lag\n2026-03-04T10:20:00Z,2026-03-04T10:35:00Z,maintenance,global,Announced patching"; });
  $("btn-run").addEventListener("click", runAudit);
  $("btn-seal").addEventListener("click", sealNow);
  $("btn-add").addEventListener("click", () => addIncident(false));
  $("btn-stale").addEventListener("click", () => addIncident(true));
  $("btn-peer").addEventListener("click", askPeerNow);
  $("btn-red").addEventListener("click", redTeam);
  $("dl-json").addEventListener("click", () => ui.receipt && download(`slaforge-dossier-${ui.receipt.sha256.slice(0, 12)}.json`, ui.receipt.json, "application/json"));
  $("dl-md").addEventListener("click", () => ui.receipt && download(`slaforge-dossier-${ui.receipt.sha256.slice(0, 12)}.md`, ui.receipt.md, "text/markdown"));
  $("btn-verify").addEventListener("click", () => verifyReceipt(false));
  $("btn-tamper").addEventListener("click", () => verifyReceipt(true));
  $("byok-on").addEventListener("click", enableByok);
  $("byok-off").addEventListener("click", disableByok);
  rt.firewall.listeners.add(() => renderPrivacy());
  window.slaforge = { runtime: rt, App, ui };
  loadScenario("multi-region-db");
  document.documentElement.dataset.ready = "true";
}

function computeAuditPeriodCheck(period) { if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(period)) throw new SlaInputError(`invalid billing period "${period.slice(0, 20)}": use YYYY-MM`); }

boot().catch((e) => { const b = $("banner"); b.hidden = false; b.textContent = `Startup error: ${e.message}`; });
