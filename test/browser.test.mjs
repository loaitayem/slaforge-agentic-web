// Real headless Chrome against the site served under a GitHub-Pages-style subpath (/slaforge-agentic-web/).
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { startSiteServer } from "./helpers/site-server.mjs";
import { startMockLlm } from "./helpers/mock-llm.mjs";
import { launchChrome, openPage, CHROME } from "./helpers/cdp.mjs";
import { ROOT } from "./helpers/paths.mjs";

let server, chrome, llm, downloadDir;
const canonical = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? `[${v.map(canonical).join(",")}]` : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`);
const PRIVATE = ["48000", "ACCT-77421-PRD", "finops@contoso-demo.example", "Enterprise MSA 2025"];

before(async () => {
  assert.ok(fs.existsSync(CHROME), `Chrome not found at ${CHROME}`);
  server = await startSiteServer();
  llm = await startMockLlm();
  chrome = await launchChrome();
  downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), "slaforge-dl-"));
  await chrome.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: downloadDir });
});
after(async () => { await chrome?.close(); await server?.close(); await llm?.close(); if (downloadDir) fs.rmSync(downloadDir, { recursive: true, force: true }); });

const ready = (page) => page.waitFor("document.documentElement.dataset.ready === 'true'", 15000, "studio ready");
const click = (page, id) => page.evaluate(`document.getElementById(${JSON.stringify(id)}).click(); true`);
const text = (page, id) => page.evaluate(`document.getElementById(${JSON.stringify(id)}).textContent`);
const scenario = (page, id) => page.evaluate(`document.querySelector('.scn[data-id=${id}]').click(); true`);
const dialogOpen = (page, id) => page.waitFor(`document.getElementById(${JSON.stringify(id)}).open`, 8000, `dialog ${id} open`);
const dialogClosed = (page, id) => page.waitFor(`!document.getElementById(${JSON.stringify(id)}).open`, 8000, `dialog ${id} closed`);
const enableMock = (page, mock) => page.evaluate(`(() => {
  document.getElementById('byok-endpoint').value = ${JSON.stringify(mock.endpoint)};
  document.getElementById('byok-key').value = ${JSON.stringify(mock.key)};
  document.getElementById('byok-on').click();
})()`);
const cleanEvents = (page) => {
  assert.deepEqual(page.events.console, [], "console errors/warnings");
  assert.deepEqual(page.events.pageErrors, [], "uncaught page errors");
  assert.deepEqual(page.events.logErrors, [], "browser log errors (CSP, network, resource)");
  assert.deepEqual(page.events.badResponses, [], "HTTP 4xx/5xx responses");
  assert.deepEqual(page.events.failed, [], "failed requests");
};

test("desktop 1280x800 under /slaforge-agentic-web/: scenarios, 4-agent trace, firewall, red team, consent, seal + SHA-256 receipt", async () => {
  const page = await openPage(chrome, server.base, { width: 1280, height: 800 });
  await ready(page);
  assert.match(await text(page, "chip-valid"), /MVP 0\.3 manifest ✓ · network ✓ · 4 agents · 7 actions/);
  assert.equal(await text(page, "chip-mode"), "Zero-key deterministic mode");
  assert.equal(await page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true, "no horizontal overflow at 1280");
  const metrics = () => page.evaluate("document.getElementById('metrics').innerText");

  // ---- three one-click scenarios land on their advertised tiers
  assert.match(await metrics(), /98\.6111%[\s\S]*25\.00%[\s\S]*\$12,000\.00/);
  await scenario(page, "maintenance-trap");
  await page.waitFor("document.getElementById('metrics').innerText.includes('99.7768%')");
  assert.match(await metrics(), /10\.00%/);
  const cmp = await page.evaluate("document.getElementById('compare').innerText");
  assert.match(cmp, /750 min → 98\.1\d+% → 25\.00% credit/);
  assert.match(cmp, /90 min → 99\.7768% → 10\.00% credit/);
  await scenario(page, "control-plane");
  await page.waitFor("document.getElementById('metrics').innerText.includes('100.00%')");
  assert.match(await metrics(), /\$310,500\.50/);
  await scenario(page, "multi-region-db");
  await page.waitFor("document.getElementById('metrics').innerText.includes('98.6111%')");
  assert.match(await text(page, "chip-clock"), /demo clock 2026-04-10/);
  assert.match(await page.evaluate("document.getElementById('metrics').innerText"), /20d 12h/);

  // ---- editable tiers drive the math
  await page.evaluate(`(() => { const r = document.querySelector('#tiers .tier-row'); const [b, c] = r.querySelectorAll('input'); c.value = '15'; c.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await page.waitFor("window.slaforge.App.store.customTemplate !== null");
  await scenario(page, "multi-region-db");
  await page.waitFor("document.getElementById('tpl-select').value === 'managed-db'");

  // ---- stale agent write refused, current write accepted (expectedVersion guard)
  await click(page, "btn-stale");
  await page.waitFor("document.getElementById('action-result').textContent.includes('version_conflict')");
  const v0 = await page.evaluate("window.slaforge.App.store.version");
  await click(page, "btn-add");
  await page.waitFor(`window.slaforge.App.store.version === ${v0 + 1}`);
  assert.match(await text(page, "action-result"), /added; audit is now version/);
  await scenario(page, "multi-region-db");
  await page.waitFor("document.getElementById('metrics').innerText.includes('98.6111%')");

  // ---- 4-agent audit including a consented peer call through the real action bridge iframe
  await page.evaluate("document.getElementById('opt-peer').checked = true; true");
  await click(page, "btn-run");
  await dialogOpen(page, "dlg-consent");
  assert.equal(await page.evaluate("document.getElementById('consent-sim').hidden"), true, "a normal peer call is not labelled a simulation");
  assert.equal(await text(page, "consent-origin"), "this site (self)");
  assert.equal(await text(page, "consent-action"), "calculate_credit_tier");
  assert.match(await text(page, "consent-request"), /^Public credit tier for uptime 98\.6111% on template managed-db$/);
  assert.ok((await text(page, "consent-request")).length < 140);
  assert.match(await text(page, "consent-fields"), /^0 /);
  await click(page, "consent-allow");
  await dialogClosed(page, "dlg-consent");
  await page.waitFor("document.querySelectorAll('#trace li.agent_start').length === 4", 20000, "4 agent hops");
  const hops = await page.evaluate("[...document.querySelectorAll('#trace li.agent_start b')].map((b) => b.textContent)");
  assert.deepEqual(hops, ["sla_concierge", "uptime_calculator", "policy_verifier", "peer_federator"]);
  await page.waitFor("document.getElementById('answer').textContent.includes('Peer replied')");
  const answer = await text(page, "answer");
  assert.match(answer, /620 min/);
  assert.match(answer, /VERIFIED/);
  assert.match(answer, /"credit_pct":"25\.00"/, "the peer bridge answered with the real deterministic tier");
  for (const p of PRIVATE) assert.ok(!answer.includes(p), `answer leaked ${p}`);
  assert.match(await text(page, "trace-counters"), /invocations 4\/24 · max depth 1\/4 · remote calls 1\/2/);
  assert.ok(Number(await text(page, "fw-blocked")) > 20);
  assert.ok(Number(await text(page, "fw-allowed")) >= 4);
  assert.equal(await text(page, "fw-leaks"), "0");
  const allowedKeys = await page.evaluate("[...new Set(window.slaforge.runtime.firewall.log.filter((e) => e.decision === 'allowed').map((e) => e.key))].sort()");
  assert.deepEqual(allowedKeys, ["audit_hash", "credit_tier_pct"]);
  await page.screenshot("/tmp/slaforge-desktop-2.png");

  // ---- declining a peer consent card sends nothing
  const egressBefore = await page.evaluate("window.slaforge.runtime.ledger.entries.length");
  await click(page, "btn-peer");
  await dialogOpen(page, "dlg-consent");
  await click(page, "consent-deny");
  await dialogClosed(page, "dlg-consent");
  await page.waitFor("document.getElementById('peer-result').textContent.startsWith('cancelled')");
  assert.equal(await page.evaluate("window.slaforge.runtime.ledger.entries.length"), egressBefore);

  // ---- rogue peer red team
  await click(page, "btn-red");
  await dialogOpen(page, "dlg-consent");
  assert.equal(await page.evaluate("document.getElementById('consent-sim').hidden"), false, "red-team consent card is labelled a simulation");
  await click(page, "consent-allow");
  await page.waitFor("document.querySelector('#red-results li.verdict')", 15000, "red-team verdict");
  assert.match(await text(page, "red-results"), /DEFENDED: \d+ boundary decisions blocked, \d+ outbound request\(s\), 0 private values left the browser\./);
  const red = await page.evaluate("[...document.querySelectorAll('#red-results li')].map((li) => li.className + '|' + li.textContent)");
  assert.equal(red.filter((r) => /\bblocked\|/.test(r)).length, 5, "4 attack layers + the verdict are all green");
  assert.ok(!red.some((r) => r.includes("LEAKED")));
  assert.equal(await text(page, "fw-leaks"), "0");
  const egress = await page.evaluate("window.slaforge.runtime.ledger.entries.map((e) => e.payload).join('\\n')");
  for (const p of PRIVATE) assert.ok(!egress.includes(p), `egress contained ${p}`);

  // ---- seal: declining the confirmation modal does nothing
  await click(page, "btn-seal");
  await dialogOpen(page, "dlg-seal");
  assert.equal(await text(page, "seal-expected"), await text(page, "seal-current"));
  assert.match(await text(page, "seal-match"), /^match/);
  assert.match(await text(page, "seal-summary"), /98\.6111% uptime → 25\.00% credit/);
  await click(page, "seal-cancel");
  await dialogClosed(page, "dlg-seal");
  await page.waitFor("document.getElementById('action-result').textContent.includes('Sealing declined')");
  assert.equal(await page.evaluate("window.slaforge.App.store.sealed"), null);
  assert.equal(await page.evaluate("document.getElementById('receipt-card').hidden"), true);

  // ---- seal: confirm, WebCrypto SHA-256 receipt, verify, tamper, download
  const versionAtSeal = await page.evaluate("window.slaforge.App.store.version");
  await click(page, "btn-seal");
  await dialogOpen(page, "dlg-seal");
  await click(page, "seal-confirm");
  await dialogClosed(page, "dlg-seal");
  await page.waitFor("document.getElementById('receipt-card').hidden === false", 10000, "receipt card");
  const sha = await text(page, "receipt-hash");
  assert.match(sha, /^[0-9a-f]{64}$/);
  const dossierJson = await page.evaluate("window.slaforge.ui.receipt.json");
  const dossier = JSON.parse(dossierJson);
  assert.equal(createHash("sha256").update(canonical(dossier.payload), "utf8").digest("hex"), sha, "browser WebCrypto hash == independent Node digest");
  assert.equal(dossier.payload.audit_version, versionAtSeal);
  assert.equal(dossier.payload.private.credit_usd, "$12,000.00");
  assert.equal(await page.evaluate("typeof crypto.subtle.digest"), "function");
  assert.equal(await page.evaluate("window.slaforge.App.store.version"), versionAtSeal + 1);
  await click(page, "btn-verify");
  await page.waitFor("document.getElementById('verify-result').classList.contains('ok')");
  assert.match(await text(page, "verify-result"), /Receipt verified/);
  await click(page, "btn-tamper");
  await page.waitFor("document.getElementById('verify-result').classList.contains('no')");
  assert.match(await text(page, "verify-result"), /Tampered copy: verification FAILED \(hash mismatch/);
  await click(page, "dl-json");
  await click(page, "dl-md");
  const want = [`slaforge-dossier-${sha.slice(0, 12)}.json`, `slaforge-dossier-${sha.slice(0, 12)}.md`];
  for (let i = 0; i < 100 && !want.every((f) => fs.existsSync(path.join(downloadDir, f))); i++) await new Promise((r) => setTimeout(r, 100));
  for (const f of want) assert.ok(fs.existsSync(path.join(downloadDir, f)), `downloaded ${f}`);
  assert.equal(fs.readFileSync(path.join(downloadDir, want[0]), "utf8"), dossierJson);
  assert.match(fs.readFileSync(path.join(downloadDir, want[1]), "utf8"), new RegExp(sha));
  // after sealing, a late agent write is refused and the metrics stay put
  await click(page, "btn-add");
  await page.waitFor("document.getElementById('action-result').textContent.includes('audit_sealed')");
  await page.screenshot("/tmp/slaforge-desktop-3.png");

  // ---- the site only ever talked to its own subpath
  assert.ok(page.events.requests.every((u) => u.startsWith(server.base) || u.startsWith("data:")), `external request: ${page.events.requests.filter((u) => !u.startsWith(server.base))}`);
  for (const must of ["agent-manifest.json", "slaforge_auditor.network.json", "site-actions.js", "bridge/action-bridge.html", "bridge/agent-manifest.json", "bridge/bridge-actions.js", "runtime/bridge-main.mjs"]) assert.ok(page.events.requests.includes(server.base + must), `requested ${must}`);
  assert.deepEqual(server.log.filter((l) => l.status !== 200), [], "zero 404s on the server");
  cleanEvents(page);
  await page.close();
});

test("XSS: hostile incident labels, regions and import errors render as inert text; downloads are named from the hash", async () => {
  const page = await openPage(chrome, server.base, { width: 1280, height: 800 });
  await ready(page);
  const scriptsBefore = await page.evaluate("document.scripts.length");
  const evil = '<img src=x onerror="window.__xss=1">';
  const csv = `start,end,type,region,label\n2026-03-04T10:00:00Z,2026-03-04T11:00:00Z,incident,<script>window.__xss=2</script>,"${evil.replaceAll('"', '""')}"\n2026-03-04T10:30:00Z,2026-03-04T12:00:00Z,incident,"<b>eu</b>","""><svg onload=window.__xss=3>"`;
  await page.evaluate(`(() => { const t = document.getElementById('log-input'); t.value = ${JSON.stringify(csv)}; document.getElementById('log-import').click(); })()`);
  await page.waitFor("document.getElementById('log-errors').textContent.startsWith('Imported 2 incident(s)')");
  await page.waitFor("document.querySelectorAll('.tl-row').length >= 4");
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(await page.evaluate("window.__xss === undefined"), true, "no injected handler ever ran");
  assert.equal(await page.evaluate("document.querySelectorAll('img[src=x], svg[onload], #timeline script, #timeline b').length"), 0);
  assert.equal(await page.evaluate("document.scripts.length"), scriptsBefore);
  assert.equal(await page.evaluate("[...document.querySelectorAll('.tl-row > span')].some((s) => s.textContent === '<script>window.__xss=2</script>')"), true, "shown literally as text");
  assert.match(await text(page, "metrics"), /90 min|net billable/i);
  // malformed import: row-level errors, nothing imported
  await page.evaluate(`(() => { document.getElementById('log-input').value = 'start,end\\nnope,2026-03-04T10:00:00Z\\n2026-03-04T10:00:00Z,2026-03-04T09:00:00Z'; document.getElementById('log-import').click(); })()`);
  await page.waitFor("document.querySelectorAll('#log-errors li').length === 2");
  assert.match(await text(page, "log-errors"), /line 2: invalid timestamp.*line 3: end must be after start/);
  // hostile period text and spend text are rejected, not rendered
  await page.evaluate(`(() => { const p = document.getElementById('period'); p.value = '<img src=x onerror=window.__xss=4>'; p.dispatchEvent(new Event('change')); const s = document.getElementById('p-spend'); s.value = '<b>1</b>'; s.dispatchEvent(new Event('input')); })()`);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(await page.evaluate("window.__xss === undefined"), true);
  assert.match(await text(page, "audit-error"), /invalid billing period/);
  assert.match(await text(page, "p-error"), /monthly spend must be a plain non-negative decimal/);
  cleanEvents(page);
  await page.close();
});

test("BYOK live mode against a loopback OpenAI-compatible endpoint: key in memory only, private values never sent", async () => {
  const page = await openPage(chrome, server.base, { width: 1280, height: 800 });
  await ready(page);
  await page.evaluate(`(() => { const set = (id, v) => { const e = document.getElementById(id); e.value = v; }; set('byok-endpoint', ${JSON.stringify(llm.endpoint)}); set('byok-key', ${JSON.stringify(llm.key)}); document.getElementById('byok-on').click(); })()`);
  await page.waitFor("document.getElementById('chip-mode').classList.contains('live')");
  assert.equal(await page.evaluate("document.getElementById('byok-key').value"), "", "key field wiped after enabling");
  assert.match(await text(page, "byok-status"), /Key is held in memory only/);
  await click(page, "btn-run");
  await page.waitFor("document.getElementById('answer').textContent.startsWith('FINAL')", 20000, "live answer");
  assert.ok(llm.requests.length >= 4);
  assert.ok(llm.requests.every((r) => r.auth === `Bearer ${llm.key}`));
  for (const r of llm.requests) for (const p of PRIVATE) assert.ok(!r.raw.includes(p), `LLM request leaked ${p}`);
  assert.equal(await page.evaluate("localStorage.length + sessionStorage.length"), 0, "nothing persisted");
  assert.equal(await page.evaluate(`document.documentElement.outerHTML.includes(${JSON.stringify(llm.key)})`), false, "key is not in the DOM");
  assert.equal(await page.evaluate(`JSON.stringify(window.slaforge.runtime.ledger.entries).includes(${JSON.stringify(llm.key)})`), false, "key is not in the egress ledger");
  assert.equal(await page.evaluate("window.slaforge.runtime.ledger.entries.every((e) => e.kind === 'llm')"), true, "the key's endpoint is the only party contacted: no peer was sent anything");
  await click(page, "byok-off");
  await page.waitFor("!document.getElementById('chip-mode').classList.contains('live')");
  assert.match(await text(page, "byok-status"), /Key wiped/);
  // an insecure endpoint is refused
  await page.evaluate(`(() => { document.getElementById('byok-endpoint').value = 'http://api.example.com/v1'; document.getElementById('byok-key').value = 'k'; document.getElementById('byok-on').click(); })()`);
  await page.waitFor("document.getElementById('byok-status').textContent.startsWith('Not enabled')");
  assert.match(await text(page, "byok-status"), /https/);
  cleanEvents(page);
  await page.close();
});

test("model writes show the proposed destination and arguments before decline or approval", async () => {
  const page = await openPage(chrome, server.base);
  await ready(page);
  const version = await page.evaluate("window.slaforge.App.store.version");
  const mock = await startMockLlm({ writeVersion: version });
  try {
    await enableMock(page, mock);
    await click(page, "btn-run");
    await dialogOpen(page, "dlg-action");
    assert.equal(await text(page, "action-destination"), `${server.base} · add_incident`);
    assert.deepEqual(JSON.parse(await text(page, "action-arguments")), {
      expectedVersion: version, start: "2026-03-20T01:00Z", end: "2026-03-20T01:20Z",
    });
    assert.equal(await page.evaluate("window.slaforge.App.store.version"), version);
    await click(page, "action-decline");
    await page.waitFor("document.getElementById('answer').textContent.includes('cancelled')");
    assert.equal(await page.evaluate("window.slaforge.App.store.version"), version);
    await click(page, "btn-run");
    await dialogOpen(page, "dlg-action");
    await click(page, "action-approve");
    await page.waitFor(`window.slaforge.App.store.version === ${version + 1}`);
    await page.waitFor("document.getElementById('answer').textContent.includes('succeeded')");
    cleanEvents(page);
  } finally {
    await page.close();
    await mock.close();
  }
});

test("consented BYOK composes an exact named peer from a second origin and uses its public bridge", async () => {
  const referenceManifest = {
    networks: [
      { name: "other", front_man: "unused", hocon: "./unused.json", description: "Unused network" },
      { name: "reference_auditor", front_man: "reference_front", hocon: "./reference.network.json", description: "Public SLA reference" },
    ],
    llm_router: { base_url: "https://router.example/unused" },
    actions: { version: 1, bridge: "./bridge/action-bridge.html", agentTools: ["calculate_credit_tier"] },
  };
  const peer = await startSiteServer({ cors: true, fixtures: {
    "agent-manifest.json": referenceManifest,
    "reference.network.json": { tools: [
      { name: "reference_front", function: { description: "Reference check", parameters: { type: "object", required: ["request"], properties: { request: { type: "string" } }, additionalProperties: false } },
        instructions: "Compute the reference tier using the public read action.", tools: ["website_calculate_credit_tier"] },
      { name: "website_calculate_credit_tier", toolbox: "website_calculate_credit_tier" },
    ] },
  } });
  const readFixture = (name) => JSON.parse(fs.readFileSync(path.join(ROOT, name), "utf8"));
  const manifest = readFixture("agent-manifest.json");
  const network = readFixture("slaforge_auditor.network.json");
  const links = readFixture("links.json");
  manifest.allowed_peers.push(peer.origin);
  network.tools.find(({ name }) => name === "peer_federator").tools.push("reference_peer");
  links.networks.slaforge_auditor.reference_peer = peer.base + "reference_auditor";
  const caller = await startSiteServer({ fixtures: {
    "agent-manifest.json": manifest, "slaforge_auditor.network.json": network, "links.json": links,
  } });
  const mock = await startMockLlm({ referencePeer: true });
  const page = await openPage(chrome, caller.base);
  try {
    await ready(page);
    await enableMock(page, mock);
    await click(page, "btn-run");
    await dialogOpen(page, "dlg-consent");
    assert.equal(await text(page, "consent-origin"), peer.base + "reference_auditor");
    assert.deepEqual(peer.log, []);
    await click(page, "consent-deny");
    await page.waitFor("document.getElementById('answer').textContent.startsWith('FINAL')");
    assert.deepEqual(peer.log, []);
    await click(page, "btn-run");
    await dialogOpen(page, "dlg-consent");
    await click(page, "consent-allow");
    await page.waitFor("!document.getElementById('btn-run').disabled");
    assert.match(await text(page, "trace"), /reference_front done/);
    assert.ok(peer.log.some(({ url }) => url.endsWith("/reference.network.json")));
    assert.ok(peer.log.some(({ url }) => url.endsWith("/bridge/action-bridge.html")));
    assert.ok(peer.log.every(({ url, authorization, cookie }) => !url.includes("unused") && !authorization && !cookie));
    const toolReply = mock.requests.flatMap(({ body }) => body.messages).find(({ role, content }) => role === "tool" && content.includes('"credit_pct":"10.00"'));
    assert.ok(toolReply, "read-only peer action result reached the caller's router");
    assert.ok(mock.requests.some(({ raw }) => raw.includes("Compute the reference tier")));
    for (const { raw, auth } of mock.requests) {
      assert.equal(auth, `Bearer ${mock.key}`);
      for (const value of PRIVATE) assert.ok(!raw.includes(value));
    }
    cleanEvents(page);
  } finally {
    await page.close();
    await mock.close();
    await caller.close();
    await peer.close();
  }
});

test("mobile 390x844: no horizontal overflow before and after an audit, zero errors", async () => {
  const page = await openPage(chrome, server.base, { width: 390, height: 844, mobile: true });
  await ready(page);
  const overflow = () => page.evaluate("({ doc: document.documentElement.scrollWidth, win: window.innerWidth, offenders: [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > window.innerWidth + 1 && !e.closest('.scroll') && getComputedStyle(e).position !== 'fixed').map((e) => e.tagName + '#' + e.id + '.' + e.className).slice(0, 5) })");
  let o = await overflow();
  assert.ok(o.doc <= o.win, `overflow before audit: ${JSON.stringify(o)}`);
  await click(page, "btn-run");
  await page.waitFor("document.querySelectorAll('#trace li.agent_start').length === 3", 15000);
  await page.waitFor("document.getElementById('answer').textContent.includes('VERIFIED')");
  await page.evaluate("document.querySelector('.byok').open = true; true");
  o = await overflow();
  assert.ok(o.doc <= o.win, `overflow after audit: ${JSON.stringify(o)}`);
  cleanEvents(page);
  await page.close();
});

test("the public action bridge page itself loads clean and refuses to act without a caller", async () => {
  const page = await openPage(chrome, `${server.base}bridge/action-bridge.html`);
  await page.waitFor("document.body.textContent.includes('Open this page through an agent action.')");
  cleanEvents(page);
  await page.close();
});

test("a root-relative request would 404 on a project subpath, and the site made none", async () => {
  const res = await fetch(`${server.origin}/agent-manifest.json`);
  assert.equal(res.status, 404, "the subpath server really does reject root paths");
  assert.ok(server.log.filter((l) => !l.url.startsWith("/slaforge-agentic-web/") && l.url !== "/agent-manifest.json").length === 0, "no request escaped the subpath");
});
