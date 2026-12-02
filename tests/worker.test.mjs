import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker, { CSP_HEADER, UNKERNEL_VERSION } from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createMockEnv() {
  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        if (url.pathname === "/styles.css") {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (url.pathname.endsWith(".js")) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };
}

describe("Cloudflare Worker, CSP, asset headers, and HTML/CSS/tone hygiene", () => {
  it("serves / with exact strict CSP, no X-Frame-Options, and Cache-Control: no-cache", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://vm-messageport-container-mesh.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.equal(csp, CSP_HEADER);
    assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/);
    assert.match(csp, /worker-src 'self' blob:/);
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  });

  it("keeps /vendor/* out of run_worker_first and configures immutable _headers for unkernel assets", () => {
    const wranglerCfg = JSON.parse(
      fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8")
    );
    const workerFirst = wranglerCfg.assets?.run_worker_first || [];
    for (const required of ["/", "/index.html", "/styles.css", "/app.js", "/*.js", "/lib/*", "/api/*"]) {
      assert.ok(workerFirst.includes(required), `run_worker_first missing ${required}`);
    }
    assert.equal(
      workerFirst.some((p) => p.startsWith("/vendor")),
      false,
      "/vendor/* must NOT be in run_worker_first"
    );

    const headersFile = fs.readFileSync(path.join(root, "public/_headers"), "utf8");
    assert.match(headersFile, /\/vendor\/unkernel\/\*/);
    assert.match(headersFile, /Cache-Control:\s*public, max-age=31536000, immutable/);
    assert.match(headersFile, /X-Content-Type-Options:\s*nosniff/);

    const vendorDir = path.join(root, "public/vendor/unkernel", UNKERNEL_VERSION);
    for (const rel of ["web.mjs", "unkernel.wasm", "_chunks/core.mjs", "_chunks/rolldown-runtime.mjs"]) {
      assert.ok(fs.existsSync(path.join(vendorDir, rel)), `Missing vendored asset ${rel}`);
    }
  });

  it("serves fixtures on GET /api/fixtures and echoes metadata on POST /api/audit-echo", async () => {
    const env = createMockEnv();
    const fixRes = await worker.fetch(
      new Request("https://vm-messageport-container-mesh.kinlan-test.workers.dev/api/fixtures"),
      env
    );
    assert.equal(fixRes.status, 200);
    const fixData = await fixRes.json();
    assert.equal(fixData.ok, true);
    assert.ok(fixData.ingestFiles["raw-orders.csv"]);
    assert.ok(fixData.vaultFiles["pricing.json"]);
    assert.ok(fixData.vaultFiles["canary-secret.txt"]);

    const echoRes = await worker.fetch(
      new Request("https://vm-messageport-container-mesh.kinlan-test.workers.dev/api/audit-echo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "policy-mediated",
          op: "read_secret",
          decision: "DENY",
          status: 403,
          code: "POLICY_DENIED",
          transport: "transferable-arraybuffer",
          payloadBytes: 0,
          durationMs: 0.4,
        }),
      }),
      env
    );
    assert.equal(echoRes.status, 200);
    const echoData = await echoRes.json();
    assert.equal(echoData.ok, true);
    assert.equal(echoData.echo.code, "POLICY_DENIED");
  });

  it("enforces strict CSP-safe HTML/JS, CSS table/container/dark-mode rules, and non-anthropomorphic tone", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
    const workerJs = fs.readFileSync(path.join(root, "public/container-worker.js"), "utf8");
    const brokerJs = fs.readFileSync(path.join(root, "public/lib/port-broker.js"), "utf8");
    const edgeTs = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
    const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");

    // No inline handlers, no inline styles, no innerHTML/eval
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "HTML must not contain inline on*= handlers");
    assert.equal(/\sstyle\s*=/i.test(html), false, "HTML must not contain inline style= attributes");
    for (const [name, src] of [
      ["app.js", appJs],
      ["container-worker.js", workerJs],
      ["port-broker.js", brokerJs],
    ]) {
      assert.equal(/\.innerHTML\b/.test(src), false, `${name} must not use innerHTML`);
      assert.equal(/\beval\s*\(/.test(src), false, `${name} must not use eval()`);
    }

    // CSS hygiene
    assert.equal(/overflow-wrap\s*:\s*anywhere/i.test(css), false, "CSS must not use overflow-wrap: anywhere");
    assert.equal(/word-break\s*:\s*break-all/i.test(css), false, "CSS must not use word-break: break-all");
    assert.match(css, /\.audit-table th\s*\{[\s\S]*?white-space:\s*nowrap/);
    assert.match(css, /\.table-wrap\s*\{/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);
    assert.match(css, /#1c1a17/i);

    // Embed mode & ResizeObserver height bridge
    assert.match(appJs, /get\("embed"\)\s*===\s*"1"/);
    assert.match(appJs, /ResizeObserver/);
    assert.match(appJs, /aifocus:lab-height/);

    // Collapsible glossary inside #live-demo
    const liveDemoMatch = html.match(/<div id="live-demo"[\s\S]*?<section class="concept-grid"/);
    assert.ok(liveDemoMatch, "Expected #live-demo container");
    assert.match(liveDemoMatch[0], /<details class="glossary-panel">/);

    // Zero anthropomorphizing terms anywhere
    const forbidden = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
    for (const [name, text] of [
      ["index.html", html],
      ["styles.css", css],
      ["app.js", appJs],
      ["container-worker.js", workerJs],
      ["port-broker.js", brokerJs],
      ["worker.ts", edgeTs],
      ["README.md", readme],
    ]) {
      const m = text.match(forbidden);
      assert.equal(m, null, `Forbidden anthropomorphizing word "${m?.[0]}" found in ${name}`);
    }
  });
});
