const PLANS = { "1d": 1, "7d": 7, "30d": 30, lifetime: null };
const PRODUCTS = ["v1", "v2"];
const now = () => Math.floor(Date.now() / 1000);
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const hex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
const randomKey = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return "BSK-" + hex(bytes).toUpperCase().match(/.{1,6}/g).join("-");
};
async function digest(value) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}
// Compara os hashes byte a byte, sem parar no primeiro diferente (evita ataque por tempo)
async function authorized(request, env) {
  if (!env.ADMIN_TOKEN) return false;
  const [x, y] = await Promise.all([digest(request.headers.get("authorization") || ""), digest(`Bearer ${env.ADMIN_TOKEN}`)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
const hashKey = key => digest(key.trim().toUpperCase());
function validId(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 128 && /^[A-Za-z0-9._:-]+$/.test(value);
}
async function check(request, env) {
  const body = await request.json().catch(() => null);
  if (!body || typeof body.key !== "string" || !validId(body.deviceId)) return json({ valid: false, code: "INVALID_INPUT" }, 400);
  if (env.REQUIRE_PRODUCT === "1" && !PRODUCTS.includes(body.product)) return json({ valid: false, code: "INVALID_INPUT" }, 400);
  const license = await env.DB.prepare("SELECT id, product, expires_at, revoked_at FROM licenses WHERE key_hash = ?").bind(await hashKey(body.key)).first();
  if (!license) return json({ valid: false, code: "KEY_NOT_FOUND" });
  if (license.revoked_at) return json({ valid: false, code: "REVOKED" });
  // Antes de ativar: chave de uma versão não pode prender aparelho no app da outra
  if (license.product && body.product !== undefined && body.product !== license.product) return json({ valid: false, code: "WRONG_PRODUCT" });
  const t = now();
  if (license.expires_at !== null && license.expires_at <= t) return json({ valid: false, code: "EXPIRED" });
  // INSERT OR IGNORE + leitura: duas ativações simultâneas não geram erro nem liberam dois aparelhos
  await env.DB.prepare("INSERT OR IGNORE INTO activations (license_id, device_id, activated_at, last_seen_at) VALUES (?, ?, ?, ?)").bind(license.id, body.deviceId, t, t).run();
  const activation = await env.DB.prepare("SELECT device_id FROM activations WHERE license_id = ?").bind(license.id).first();
  if (!activation || activation.device_id !== body.deviceId) return json({ valid: false, code: "DEVICE_LIMIT" });
  await env.DB.prepare("UPDATE activations SET last_seen_at = ? WHERE license_id = ?").bind(t, license.id).run();
  return json({ valid: true, expiresAt: license.expires_at, plan: license.expires_at === null ? "lifetime" : "subscription", product: license.product });
}
async function createKey(request, env) {
  const body = await request.json().catch(() => null);
  if (!body || !Object.hasOwn(PLANS, body.plan)) return json({ error: "INVALID_PLAN", allowed: Object.keys(PLANS) }, 400);
  const product = body.product ?? null;
  if (product !== null && !PRODUCTS.includes(product)) return json({ error: "INVALID_PRODUCT", allowed: PRODUCTS }, 400);
  const key = randomKey();
  const t = now();
  const expiresAt = PLANS[body.plan] === null ? null : t + PLANS[body.plan] * 86400;
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO licenses (id, key_hash, plan, created_at, expires_at, note, product) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(id, await digest(key), body.plan, t, expiresAt, typeof body.note === "string" ? body.note.slice(0, 200) : null, product).run();
  return json({ id, key, plan: body.plan, product, expiresAt }, 201);
}
// Ações pela própria chave (o bot guarda a chave, não o id)
async function keyAction(request, env, action) {
  const body = await request.json().catch(() => null);
  if (!body || typeof body.key !== "string") return json({ error: "INVALID_INPUT" }, 400);
  const license = await env.DB.prepare("SELECT id, expires_at FROM licenses WHERE key_hash = ?").bind(await hashKey(body.key)).first();
  if (!license) return json({ error: "KEY_NOT_FOUND" }, 404);
  if (action === "revoke") {
    await env.DB.prepare("UPDATE licenses SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").bind(now(), license.id).run();
  } else if (action === "restore") {
    await env.DB.prepare("UPDATE licenses SET revoked_at = NULL WHERE id = ?").bind(license.id).run();
  } else if (action === "reset-device") {
    await env.DB.prepare("DELETE FROM activations WHERE license_id = ?").bind(license.id).run();
  } else {
    if (!Number.isInteger(body.days) || body.days === 0 || Math.abs(body.days) > 3650) return json({ error: "INVALID_DAYS" }, 400);
    if (license.expires_at === null) return json({ error: "LIFETIME" }, 409);
    await env.DB.prepare("UPDATE licenses SET expires_at = expires_at + ? WHERE id = ?").bind(body.days * 86400, license.id).run();
  }
  return json({ ok: true });
}
async function revokeKey(env, id) {
  const result = await env.DB.prepare("UPDATE licenses SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now(), id).run();
  return json({ revoked: result.meta.changes > 0 });
}
async function listKeys(env) {
  const { results } = await env.DB.prepare("SELECT l.id, l.plan, l.product, l.created_at, l.expires_at, l.revoked_at, l.note, a.activated_at, a.last_seen_at FROM licenses l LEFT JOIN activations a ON a.license_id = l.id ORDER BY l.created_at DESC LIMIT 200").all();
  return json({ licenses: results });
}
async function route(request, env) {
  const { pathname } = new URL(request.url);
  const method = request.method;
  if (pathname === "/api/health" && method === "GET") return json({ ok: true, service: "license-api" });
  if (pathname === "/api/check" && method === "POST") return check(request, env);
  if (!pathname.startsWith("/api/admin/")) return json({ error: "NOT_FOUND" }, 404);
  if (!await authorized(request, env)) return json({ error: "UNAUTHORIZED" }, 401);
  if (pathname === "/api/admin/keys" && method === "POST") return createKey(request, env);
  if (pathname === "/api/admin/keys" && method === "GET") return listKeys(env);
  const action = pathname.match(/^\/api\/admin\/keys\/(revoke|restore|extend|reset-device)$/);
  if (action && method === "POST") return keyAction(request, env, action[1]);
  if (pathname.startsWith("/api/admin/keys/") && method === "DELETE") return revokeKey(env, pathname.split("/").pop());
  return json({ error: "NOT_FOUND" }, 404);
}
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": env.ALLOWED_ORIGIN || "*", "access-control-allow-methods": "GET,POST,DELETE,OPTIONS", "access-control-allow-headers": "content-type,authorization" } });
    let response;
    try {
      response = await route(request, env);
    } catch (error) {
      console.error(error);
      response = json({ error: "INTERNAL_ERROR" }, 500);
    }
    const headers = new Headers(response.headers);
    headers.set("access-control-allow-origin", env.ALLOWED_ORIGIN || "*");
    headers.set("vary", "Origin");
    return new Response(response.body, { status: response.status, headers });
  }
};