// Capture-harness driver for Node.js clients.
//
// Usage: node node_client.mjs CLIENT_ID URL OUTDIR N NODE_MODULES_DIR [PLAYWRIGHT_MODULES_DIR]
// Makes N requests with the client's DEFAULT configuration (no User-Agent or
// header overrides) and writes each response body to OUTDIR/<i>.json.
// Prints one JSON line on stdout: {"version": ..., "runtime": ...}.
import { createRequire } from "node:module";
import { writeFileSync, readFileSync } from "node:fs";
import https from "node:https";
import path from "node:path";

const [clientId, url, outdir, nStr, modules, pwModules] = process.argv.slice(2);
const n = Number(nStr);
const base = url.replace(/\/fingerprint$/, "");
const KEY = "harness-placeholder-not-a-real-key";
const requireFrom = (dir) => createRequire(path.join(dir, "noop.js"));
const pkgVersion = (dir, name) => JSON.parse(readFileSync(path.join(dir, "node_modules", name, "package.json"), "utf8")).version;
const save = (i, body) => writeFileSync(path.join(outdir, `${i}.json`), body);

async function fetchLike() {
  for (let i = 1; i <= n; i++) save(i, Buffer.from(await (await fetch(url)).arrayBuffer()));
  return `Node.js fetch (undici ${process.versions.undici})`;
}

function httpsGet() {
  const once = () => new Promise((resolve, reject) => {
    https.get(url, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks)));
    }).on("error", reject);
  });
  return (async () => { for (let i = 1; i <= n; i++) save(i, await once()); return "Node.js https"; })();
}

async function sdk(pkg, ctor, opts) {
  const mod = requireFrom(modules)(pkg);
  const Client = ctor(mod);
  const client = new Client({ ...opts, apiKey: KEY, baseURL: base, maxRetries: 0 });
  for (let i = 1; i <= n; i++) {
    const out = await client.get("/fingerprint");
    save(i, Buffer.from(JSON.stringify(out)));
  }
  return pkgVersion(modules, pkg);
}

async function browser(engine) {
  const b = await requireFrom(pwModules)("playwright")[engine].launch({ headless: true });
  try {
    for (let i = 1; i <= n; i++) {
      const ctx = await b.newContext();
      const page = await ctx.newPage();
      const wait = page.waitForResponse((r) => r.url().includes("/api/v1/fingerprint"), { timeout: 30000 });
      await page.goto(new URL(url).origin + "/", { waitUntil: "load" });
      save(i, Buffer.from(await (await wait).body()));
      await ctx.close();
    }
    return b.version();
  } finally {
    await b.close();
  }
}

const drivers = {
  "stack-node-fetch": async () => ({ v: process.versions.undici, r: await fetchLike() }),
  "stack-node-https": async () => ({ v: process.version, r: await httpsGet() }),
  "sdk-openai-node": async () => ({ v: await sdk("openai", (m) => m.OpenAI ?? m.default ?? m, {}) }),
  "sdk-anthropic-node": async () => ({ v: await sdk("@anthropic-ai/sdk", (m) => m.Anthropic ?? m.default ?? m, {}) }),
  "stack-playwright-chromium": async () => ({ v: await browser("chromium") }),
  "stack-playwright-firefox": async () => ({ v: await browser("firefox") }),
  "stack-playwright-webkit": async () => ({ v: await browser("webkit") }),
};

const res = await drivers[clientId]();
console.log(JSON.stringify({ version: res.v, runtime: `Node.js ${process.version}` }));
