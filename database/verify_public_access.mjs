// Verifies what the PUBLIC (publishable/anon key) can and cannot do.
// Usage:  node database/verify_public_access.mjs <SUPABASE_URL> <PUBLISHABLE_KEY>
// Reads must succeed; every write and every privileged RPC must be refused.

const [url, key] = process.argv.slice(2);
if (!url || !key) {
  console.error("usage: node verify_public_access.mjs <SUPABASE_URL> <PUBLISHABLE_KEY>");
  process.exit(2);
}

const headers = { apikey: key, "Content-Type": "application/json", Prefer: "return=minimal" };
const rest = (path, init = {}) => fetch(`${url}/rest/v1/${path}`, { ...init, headers });

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
}

// Reads: allowed.
for (const t of ["websites", "request_events", "predictions", "security_alerts", "model_registry", "v_events", "v_alerts"]) {
  const r = await rest(`${t}?select=*&limit=1`);
  check(`anon can read ${t}`, r.status === 200, `HTTP ${r.status}`);
}
const sites = await (await rest("websites?select=slug")).json();
check("seed row 'minishop' exists", Array.isArray(sites) && sites.some((s) => s.slug === "minishop"));

const now = new Date();
const from = new Date(now.getTime() - 24 * 3600e3);
const an = await rest("rpc/dashboard_analytics", {
  method: "POST",
  body: JSON.stringify({ p_from: from.toISOString(), p_to: now.toISOString(), p_bucket: "1 hour" }),
});
const anBody = await an.json();
check("anon can call dashboard_analytics", an.status === 200 && anBody?.summary?.total !== undefined, `HTTP ${an.status}`);
check("timeline has 24 hourly buckets", anBody?.timeline?.length === 24, `got ${anBody?.timeline?.length}`);

// Writes: refused.
const writes = [
  ["insert websites", "websites", "POST", { name: "x", slug: "evil", domain: "x" }],
  ["update websites", "websites?slug=eq.minishop", "PATCH", { is_active: false }],
  ["delete websites", "websites?slug=eq.minishop", "DELETE"],
  ["insert security_alerts", "security_alerts", "POST", { severity: "high", title: "x", description: "x" }],
  ["update model_registry", "model_registry?version=neq.__", "PATCH", { is_active: true }],
];
for (const [name, path, method, body] of writes) {
  const r = await rest(path, { method, body: body ? JSON.stringify(body) : undefined });
  check(`anon cannot ${name}`, r.status === 401 || r.status === 403, `HTTP ${r.status}`);
}
const after = await (await rest("websites?select=slug,is_active")).json();
check("minishop row unchanged after attempts", after.some((s) => s.slug === "minishop" && s.is_active));

// Privileged RPCs: refused.
for (const [fn, body] of [
  ["ingest_event", { p_website_slug: "minishop", p_event: {}, p_prediction: {} }],
  ["purge_old_telemetry", { p_days: 1 }],
]) {
  const r = await rest(`rpc/${fn}`, { method: "POST", body: JSON.stringify(body) });
  check(`anon cannot call ${fn}`, r.status === 401 || r.status === 403 || r.status === 404, `HTTP ${r.status}`);
}

console.log(failures === 0 ? "\nAll checks passed." : `\n${failures} check(s) FAILED.`);
process.exit(failures === 0 ? 0 : 1);
