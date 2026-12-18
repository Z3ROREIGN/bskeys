const PLANS = { "1d": 1, "7d": 7, "30d": 30, lifetime: null };
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const hex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
const randomKey = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return "BSK-" + hex(bytes).toUpperCase().match(/.{1,6}/g).join("-");
};
async function digest(value) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}
function authorized(request, env) {
  const token = request.headers.get("authorization") || "";
  return !!env.ADMIN_TOKEN && token === `Bearer ${env.ADMIN_TOKEN}`;
}
function validId(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 128 && /^[A-Za-z0-9._:-]+$/.test(value);
}
async function check(request, env) {
  const body = await request.json().catch(() => null);
  if (!body || typeof body.key !== "string" || !validId(body.deviceId)) return json({ valid: false, code: "INVALID_INPUT" }, 400);
  const keyHash = await digest(body.key.trim().toUpperCase());
  const license = await env.DB.prepare("SELECT id, expires_at, revoked_at FROM licenses WHERE key_hash = ?").bind(keyHash).first();
  if (!license) return json({ valid: false, code: "KEY_NOT_FOUND" }, 200);
  if (license.revoked_at) return json({ valid: false, code: "REVOKED" }, 200);
  const now = Math.floor(Date.now() / 1000);
  if (license.expires_at !== null && license.expires_at <= now) return json({ valid: false, code: "EXPIRED" }, 200);
  const activation = await env.DB.prepare("SELECT device_id FROM activations WHERE license_id = ?").bind(license.id).first();
  if (activation && activation.device_id !== body.deviceId) return json({ valid: false, code: "DEVICE_LIMIT" }, 200);
  if (!activation) {
    await env.DB.prepare("INSERT INTO activations (license_id, device_id, activated_at, last_seen_at) VALUES (?, ?, ?, ?)").bind(license.id, body.deviceId, now, now).run();
  } else {
    await env.DB.prepare("UPDATE activations SET last_seen_at = ? WHERE license_id = ?").bind(now, license.id).run();
  }
  return json({ valid: true, expiresAt: license.expires_at, plan: license.expires_at === null ? "lifetime" : "subscription" });
}
async function createKey(request, env) {
  if (!authorized(request, env)) return json({ error: "UNAUTHORIZED" }, 401);
  const body = await request.json().catch(() => null);
  if (!body || !Object.hasOwn(PLANS, body.plan)) return json({ error: "INVALID_PLAN", allowed: Object.keys(PLANS) }, 400);
  const key = randomKey();
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = PLANS[body.plan] === null ? null : now + PLANS[body.plan] * 86400;
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO licenses (id, key_hash, plan, created_at, expires_at, note) VALUES (?, ?, ?, ?, ?, ?)").bind(id, await digest(key), body.plan, now, expiresAt, typeof body.note === "string" ? body.note.slice(0, 200) : null).run();
  return json({ id, key, plan: body.plan, expiresAt }, 201);
}
async function revokeKey(request, env, id) {
  if (!authorized(request, env)) return json({ error: "UNAUTHORIZED" }, 401);
  const result = await env.DB.prepare("UPDATE licenses SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(Math.floor(Date.now() / 1000), id).run();
  return json({ revoked: result.meta.changes > 0 });
}
async function listKeys(request, env) {
  if (!authorized(request, env)) return json({ error: "UNAUTHORIZED" }, 401);
  const { results } = await env.DB.prepare("SELECT id, plan, created_at, expires_at, revoked_at, note FROM licenses ORDER BY created_at DESC LIMIT 200").all();
  return json({ licenses: results });
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": env.ALLOWED_ORIGIN || "*", "access-control-allow-methods": "GET,POST,DELETE,OPTIONS", "access-control-allow-headers": "content-type,authorization" } });
    let response;
    if (url.pathname === "/api/health" && request.method === "GET") response = json({ ok: true, service: "license-api" });
    else if (url.pathname === "/api/check" && request.method === "POST") response = await check(request, env);
    else if (url.pathname === "/api/admin/keys" && request.method === "POST") response = await createKey(request, env);
    else if (url.pathname === "/api/admin/keys" && request.method === "GET") response = await listKeys(request, env);
    else if (url.pathname.startsWith("/api/admin/keys/") && request.method === "DELETE") response = await revokeKey(request, env, url.pathname.split("/").pop());
    else response = json({ error: "NOT_FOUND" }, 404);
    const headers = new Headers(response.headers);
    headers.set("access-control-allow-origin", env.ALLOWED_ORIGIN || "*");
    headers.set("vary", "Origin");
    return new Response(response.body, { status: response.status, headers });
  }
};