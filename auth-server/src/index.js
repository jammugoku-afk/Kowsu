// Kowsu authentication server — Cloudflare Worker + D1.
// One key binds to one device. Same device can reactivate after reinstall.
// Secrets (wrangler secret put): ADMIN_TOKEN, TOKEN_SECRET
// Binding: DB (D1 database, see schema.sql)

const enc = new TextEncoder();

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(text));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function makeKey() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const chars = [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
  return `KOWSU-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}-${chars.slice(12, 16)}`;
}

function normalizeKey(key) {
  return String(key || "").trim().toUpperCase().replace(/\s+/g, "");
}

async function issueToken(env, keyHash, deviceHash) {
  const exp = Math.floor(Date.now() / 1000) + 7 * 24 * 3600; // 7 days offline grace
  const payload = `${keyHash}.${deviceHash}.${exp}`;
  const sig = await hmacHex(env.TOKEN_SECRET, payload);
  return { token: `${payload}.${sig}`, expires_at: exp };
}

async function activate(env, body) {
  const key = normalizeKey(body.key);
  const deviceId = String(body.device_id || "").trim();
  if (!key || deviceId.length < 16) return json({ ok: false, error: "invalid_request" }, 400);

  const keyHash = await sha256Hex(key);
  const deviceHash = await sha256Hex(deviceId);
  const row = await env.DB.prepare("SELECT * FROM license_keys WHERE key_hash = ?").bind(keyHash).first();
  if (!row) return json({ ok: false, error: "invalid_key" }, 403);
  if (row.revoked) return json({ ok: false, error: "key_revoked" }, 403);
  if (row.expires_at && row.expires_at < Math.floor(Date.now() / 1000)) return json({ ok: false, error: "key_expired" }, 403);

  if (!row.device_hash) {
    // First activation: bind this key to this device (atomic, first writer wins).
    const res = await env.DB.prepare(
      "UPDATE license_keys SET device_hash = ?, activated_at = ? WHERE key_hash = ? AND device_hash IS NULL"
    ).bind(deviceHash, Math.floor(Date.now() / 1000), keyHash).run();
    if (!res.meta.changes) {
      const again = await env.DB.prepare("SELECT device_hash FROM license_keys WHERE key_hash = ?").bind(keyHash).first();
      if (!again || again.device_hash !== deviceHash) return json({ ok: false, error: "device_mismatch" }, 403);
    }
  } else if (row.device_hash !== deviceHash) {
    return json({ ok: false, error: "device_mismatch" }, 403);
  }

  const { token, expires_at } = await issueToken(env, keyHash, deviceHash);
  return json({ ok: true, token, expires_at });
}

async function verify(env, body) {
  // Re-check a stored key+device (used on app launch when online).
  return activate(env, body);
}

function isAdmin(env, request) {
  const auth = request.headers.get("authorization") || "";
  return env.ADMIN_TOKEN && auth === `Bearer ${env.ADMIN_TOKEN}`;
}

async function adminCreateKeys(env, body) {
  const count = Math.min(Math.max(parseInt(body.count || "1", 10) || 1, 1), 100);
  const days = parseInt(body.days || "0", 10) || 0;
  const expiresAt = days > 0 ? Math.floor(Date.now() / 1000) + days * 86400 : null;
  const keys = [];
  for (let i = 0; i < count; i++) {
    const key = makeKey();
    await env.DB.prepare(
      "INSERT INTO license_keys (key_hash, label, created_at, expires_at) VALUES (?, ?, ?, ?)"
    ).bind(await sha256Hex(key), String(body.label || ""), Math.floor(Date.now() / 1000), expiresAt).run();
    keys.push(key);
  }
  return json({ ok: true, keys });
}

async function adminUpdate(env, body, sql) {
  const keyHash = await sha256Hex(normalizeKey(body.key));
  const res = await env.DB.prepare(sql).bind(keyHash).run();
  return json({ ok: !!res.meta.changes });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/") return json({ ok: true, service: "kowsu-auth" });
    if (request.method !== "POST") return json({ ok: false, error: "not_found" }, 404);
    let body = {};
    try { body = await request.json(); } catch { return json({ ok: false, error: "bad_json" }, 400); }

    if (url.pathname === "/activate") return activate(env, body);
    if (url.pathname === "/verify") return verify(env, body);

    if (url.pathname.startsWith("/admin/")) {
      if (!isAdmin(env, request)) return json({ ok: false, error: "unauthorized" }, 401);
      if (url.pathname === "/admin/keys") return adminCreateKeys(env, body);
      if (url.pathname === "/admin/revoke") return adminUpdate(env, body, "UPDATE license_keys SET revoked = 1 WHERE key_hash = ?");
      if (url.pathname === "/admin/unbind") return adminUpdate(env, body, "UPDATE license_keys SET device_hash = NULL, activated_at = NULL WHERE key_hash = ?");
    }
    return json({ ok: false, error: "not_found" }, 404);
  },
};
