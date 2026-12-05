// Fail-open test for the MiniShop Sentinel agent (Node 20+).
//
// Starts a production build of MiniShop four times, each with a different state
// of the Sentinel API, and measures what visitors experience:
//   off      SENTINEL_ENABLED=false (baseline)
//   healthy  a local fake API that verifies the HMAC signature and answers 201
//   refused  nothing listening on the API port (API down)
//   hanging  the API accepts connections but never answers (API stuck)
// Pass: every request succeeds in every mode and latency stays at baseline.
//
// Usage: node e2e/failopen_test.mjs <path-to-minishop-build>
import { spawn } from "node:child_process";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { createServer as createTcpServer } from "node:net";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SHOP_DIR = process.argv[2];
if (!SHOP_DIR) {
  console.error("usage: node e2e/failopen_test.mjs <minishop dir (built)>");
  process.exit(2);
}
const SHOP_PORT = 3301;
const FAKE_API_PORT = 3398;
const HANGING_PORT = 3399;
const SECRET = randomBytes(32).toString("hex"); // throwaway, never the real secret
const ROUNDS = 40;
const PATHS = ["/api/search?q=laptop", "/products/3", "/api/search?q=%27+OR+1%3D1--"];

// --- fake healthy API: verifies signatures like the real one -----------------
const received = { ok: 0, badSignature: 0 };
const fakeApi = createHttpServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const ts = req.headers["x-sentinel-timestamp"] ?? "";
    const sig = Buffer.from(String(req.headers["x-sentinel-signature"] ?? ""), "hex");
    const expected = createHmac("sha256", SECRET).update(`${ts}.${body}`).digest();
    const valid = sig.length === expected.length && timingSafeEqual(sig, expected);
    valid ? received.ok++ : received.badSignature++;
    res.writeHead(valid ? 201 : 401, { "content-type": "application/json" }).end("{}");
  });
});
// --- hanging API: accepts the connection, never answers ----------------------
const hanging = createTcpServer(() => {});

const listen = (srv, port) => new Promise((r) => srv.listen(port, "127.0.0.1", r));
await listen(fakeApi, FAKE_API_PORT);
await listen(hanging, HANGING_PORT);

const MODES = {
  off: { SENTINEL_ENABLED: "false" },
  healthy: { SENTINEL_ENABLED: "true", SENTINEL_API_URL: `http://127.0.0.1:${FAKE_API_PORT}` },
  refused: { SENTINEL_ENABLED: "true", SENTINEL_API_URL: "http://127.0.0.1:9" },
  hanging: { SENTINEL_ENABLED: "true", SENTINEL_API_URL: `http://127.0.0.1:${HANGING_PORT}` },
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pct = (a, q) => {
  const s = [...a].sort((x, y) => x - y);
  return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : null;
};

async function startShop(env) {
  const child = spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(SHOP_PORT)], {
    cwd: SHOP_DIR,
    env: { ...process.env, NODE_ENV: "production", SENTINEL_INGEST_SECRET: SECRET, SENTINEL_DEBUG: "false", ...env },
    stdio: "ignore",
  });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch(`http://localhost:${SHOP_PORT}/`);
      return child;
    } catch {
      await sleep(500);
    }
  }
  child.kill();
  throw new Error("MiniShop did not start");
}

const results = {};
for (const [mode, env] of Object.entries(MODES)) {
  const before = { ...received };
  const shop = await startShop(env);
  // warm-up so the first-request compile/cache cost is not measured
  for (const p of PATHS) await fetch(`http://localhost:${SHOP_PORT}${p}`).then((r) => r.arrayBuffer());
  const lat = [];
  let failures = 0;
  for (let i = 0; i < ROUNDS; i++) {
    for (const p of PATHS) {
      const t = performance.now();
      try {
        const r = await fetch(`http://localhost:${SHOP_PORT}${p}`);
        await r.arrayBuffer();
        if (r.status !== 200) failures++;
      } catch {
        failures++;
      }
      lat.push(performance.now() - t);
    }
  }
  await sleep(2500); // let after() deliveries finish (or time out)
  shop.kill();
  await sleep(1000);
  results[mode] = {
    requests: lat.length,
    failures,
    p50_ms: +pct(lat, 0.5).toFixed(1),
    p95_ms: +pct(lat, 0.95).toFixed(1),
    max_ms: +Math.max(...lat).toFixed(1),
    events_received_by_api: received.ok - before.ok,
    events_with_bad_signature: received.badSignature - before.badSignature,
  };
  console.log(mode, JSON.stringify(results[mode]));
}

fakeApi.close();
hanging.close();

const base = results.off.p95_ms;
const pass =
  Object.values(results).every((r) => r.failures === 0) &&
  ["refused", "hanging"].every((m) => results[m].p95_ms < base + 50) &&
  // + warm-up requests + the readiness probe on "/" (also a visit, also reported)
  results.healthy.events_received_by_api === results.healthy.requests + PATHS.length + 1 &&
  results.healthy.events_with_bad_signature === 0;

const out = join(dirname(fileURLToPath(import.meta.url)), "reports", `failopen_${new Date().toISOString().slice(0, 10).replace(/-/g, "")}.json`);
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({ rounds: ROUNDS, paths: PATHS, results, pass }, null, 2));
console.log(pass ? "PASS" : "FAIL", "->", out);
process.exit(pass ? 0 : 1);
