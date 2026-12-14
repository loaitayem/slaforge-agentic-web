// Serves the project folder under /slaforge-agentic-web/ over loopback HTTP, like GitHub Pages
// serves a project site. Everything outside the subpath is a 404 (so root-relative URLs fail loudly).
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { ROOT, SUBPATH } from "./paths.mjs";

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".md": "text/markdown", ".svg": "image/svg+xml" };

export async function startSiteServer({ fixtures = {}, cors = false } = {}) {
  const log = [];
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    let status = 404, body = "not found";
    let type = "text/plain";
    if (url.pathname.startsWith(SUBPATH)) {
      let rel = decodeURIComponent(url.pathname.slice(SUBPATH.length));
      if (rel === "" || rel.endsWith("/")) rel += "index.html";
      const file = path.resolve(ROOT, rel);
      if (Object.hasOwn(fixtures, rel)) {
        body = JSON.stringify(fixtures[rel]); status = 200; type = TYPES[".json"];
      } else if (file.startsWith(ROOT + path.sep) && !rel.startsWith("test/")) {
        try { body = await fs.readFile(file); status = 200; type = TYPES[path.extname(file)] || "application/octet-stream"; } catch { /* 404 */ }
      }
    }
    log.push({ url: url.pathname, status, authorization: req.headers.authorization, cookie: req.headers.cookie });
    res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...(cors ? { "access-control-allow-origin": "*" } : {}) });
    res.end(body);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return { port, origin: `http://127.0.0.1:${port}`, base: `http://127.0.0.1:${port}${SUBPATH}`, log, close: () => new Promise((r) => server.close(r)) };
}
