import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { ROOT } from "./helpers/paths.mjs";

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === ".git" || e.name === "node_modules") continue;
    const p = path.join(dir, e.name);
    e.isDirectory() ? walk(p, out) : out.push(p);
  }
  return out;
}
const files = walk(ROOT);
const rel = (f) => path.relative(ROOT, f);
const read = (f) => fs.readFileSync(f, "utf8");
const isTest = (f) => rel(f).startsWith("test" + path.sep);
const SELF = "test/hygiene.test.mjs";
const code = files.filter((f) => /\.(html|css|js|mjs)$/.test(f) && !isTest(f));
const textFiles = files.filter((f) => /\.(html|css|js|mjs|json|md|txt)$/.test(f) || path.basename(f) === "LICENSE");

test("expected deliverables exist", () => {
  for (const f of ["agent-manifest.json", "slaforge_auditor.network.json", "links.json", "site-actions.js", "bridge/action-bridge.html", "bridge/bridge-actions.js", "bridge/agent-manifest.json", "runtime/oaw-runtime.mjs", "src/sla-engine.mjs", "index.html", "style.css", "app.mjs", ".nojekyll", "LICENSE", "README.md"]) assert.ok(fs.existsSync(path.join(ROOT, f)), f);
  assert.ok(fs.readdirSync(path.join(ROOT, "test")).filter((n) => n.endsWith(".test.mjs")).length >= 6);
});

test("external URLs in shipped HTML/CSS/JS/JSON are limited to declared infrastructure", () => {
  const allowed = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)|^http:\/\/www\.w3\.org\/2000\/svg$|^https:\/\/api\.otari\.ai\/api\/v1\/?$/;
  const offenders = [];
  for (const f of files.filter((x) => /\.(html|css|js|mjs|json)$/.test(x) && rel(x) !== SELF)) {
    for (const m of read(f).matchAll(/https?:\/\/[^\s"'`)<>\\]+/g)) {
      const url = m[0].replace(/[.,;]+$/, "");
      if (allowed.test(url)) continue;
      if (rel(f) === "links.json" && /^https:\/\/[a-z0-9-]+\.github\.io\/slaforge-agentic-web\/slaforge_auditor$/.test(url)) continue;
      if (isTest(f) && /^https?:\/\/([^/@]*@)?([a-z0-9.-]*\.)?(example\.(com|org)|example|invalid)(\/|$)/.test(url)) continue; // inert placeholders in negative tests
      offenders.push(`${rel(f)}: ${url}`);
    }
  }
  assert.deepEqual(offenders, []);
});

test("the Otari router URL appears only as the documented default (manifest + one constant)", () => {
  const hits = code.concat(files.filter((f) => f.endsWith(".json"))).filter((f) => read(f).includes("api.otari.ai"));
  assert.deepEqual(hits.map(rel).sort(), ["agent-manifest.json", "runtime/byok.mjs"]);
});

test("HTML has no external scripts, styles, fonts or images, and every asset path is relative", () => {
  for (const f of code.filter((x) => x.endsWith(".html"))) {
    const html = read(f);
    for (const m of html.matchAll(/\b(?:src|href)="([^"]*)"/g)) {
      const v = m[1];
      assert.ok(v.startsWith("./") || v.startsWith("../") || v.startsWith("data:") || v.startsWith("#"), `${rel(f)} asset ${v}`);
    }
    assert.ok(!/<link[^>]+rel="(?:preconnect|dns-prefetch)"/.test(html));
    assert.ok(!/@import|url\(/.test(html));
  }
  assert.ok(!/@import|url\(\s*["']?(?:https?:|\/)/.test(read(path.join(ROOT, "style.css"))));
});

test("every JS import and fetch is a relative path (works under a GitHub Pages subpath)", () => {
  for (const f of code.filter((x) => /\.(js|mjs)$/.test(x))) {
    const src = read(f);
    for (const m of src.matchAll(/(?:import|export)[^'"`;]*?from\s*["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g)) {
      const spec = m[1] || m[2];
      assert.ok(spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("node:"), `${rel(f)} imports ${spec}`);
    }
    assert.ok(!/fetch\(\s*["'`]\//.test(src), `${rel(f)} has a root-relative fetch`);
    assert.ok(!/(?:src|href)\s*=\s*["']\/[a-z]/i.test(src));
  }
});

test("no unsafe DOM sinks, dynamic code or persistent storage in shipped code", () => {
  const bad = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new Function|setTimeout\(\s*["'`])|setAttribute\(\s*["']style["']|\b(localStorage|sessionStorage|indexedDB)\b|document\.cookie/;
  const hits = code.map((f) => [rel(f), read(f).match(bad)?.[0]]).filter(([, m]) => m);
  assert.deepEqual(hits, []);
});

test("no internal-project names, local paths or tool-vendor names anywhere in the folder", () => {
  const bad = new RegExp(["fab" + "roq", "colo" + "ny", "/Us" + "ers/", "\\bclau" + "de\\b", "\\bcod" + "ex\\b", "\\bgem" + "ini\\b", "anthro" + "pic", "\\btow" + "er\\b", "one-" + "shot", "\\bants?/", "revenue[- ]b"].join("|"), "i");
  const hits = [];
  for (const f of textFiles) {
    if (rel(f) === SELF) continue;
    // The owner's order of December 17, 2026: the Fabroq logo on every product. Exactly one logo line at the foot of a page is allowed; the name stays banned everywhere else.
    const marks = read(f).match(/<p class="fabroq-mark">[\s\S]*?<\/p>/g) || [];
    if (marks.length > 1) hits.push(`${rel(f)}: more than one logo line`);
    const m = read(f).replace(/<p class="fabroq-mark">[\s\S]*?<\/p>/, '').match(bad);
    if (m) hits.push(`${rel(f)}: ${m[0]}`);
  }
  assert.deepEqual(hits, []);
  // Public copyright attribution and canonical Pages link are the only owner references.
  const loai = textFiles.filter((f) => /loai/i.test(read(f))).map(rel).filter((f) => f !== SELF);
  assert.deepEqual(loai, ["LICENSE", "links.json"]);
});

test("MIT LICENSE with the right holder and year", () => {
  const lic = read(path.join(ROOT, "LICENSE"));
  assert.match(lic, /^MIT License/);
  assert.match(lic, /Copyright \(c\) 2026 Loai Tayem/);
  assert.match(lic, /Permission is hereby granted, free of charge/);
  assert.match(lic, /THE SOFTWARE IS PROVIDED "AS IS"/);
});

test("zero dependencies: no package.json dependencies, no node_modules, no lockfile, no install scripts", () => {
  assert.ok(!fs.existsSync(path.join(ROOT, "node_modules")));
  assert.ok(!fs.existsSync(path.join(ROOT, "package-lock.json")));
  const pj = path.join(ROOT, "package.json");
  if (fs.existsSync(pj)) {
    const p = JSON.parse(read(pj));
    assert.ok(!p.dependencies && !p.devDependencies && !p.scripts?.install && !p.scripts?.postinstall);
  }
});

test("folder stays under 5 MB and ships a .nojekyll marker", () => {
  const total = files.reduce((n, f) => n + fs.statSync(f).size, 0);
  assert.ok(total < 5 * 1024 * 1024, `folder is ${total} bytes`);
  assert.ok(total < 1024 * 1024, "in practice it is far smaller");
  assert.equal(fs.statSync(path.join(ROOT, ".nojekyll")).size, 0);
});

test("README is a clean open-source README and the Pages tree has no owner prep", () => {
  const readme = read(path.join(ROOT, "README.md"));
  for (const must of [/MVP Profile 0\.3/, /node --test/, /GitHub Pages/, /MIT/, /sly_data/, /ASCII|\+--/i, /disclos/i, /BYOK/]) assert.match(readme, must);
  assert.ok(!files.some((f) => path.basename(f).toUpperCase() === "DEVPOST-FACTS.MD"));
  for (const f of textFiles.filter((f) => f.endsWith(".md"))) assert.doesNotMatch(read(f), /OWNER PREP/i);
  assert.ok(!readme.includes("DEVPOST-FACTS"), "the owner prep file is not linked from the public README");
});

test("every shipped JS module parses", async () => {
  for (const f of code.filter((x) => /\.(js|mjs)$/.test(x))) {
    if (/app\.mjs$|bridge-main\.mjs$|action-bridge\.mjs$/.test(f)) continue; // browser-only entry points are loaded by the headless Chrome test
    await import(f);
  }
});
