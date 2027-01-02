// Kowsu / BakaSU authentication server — Cloudflare Worker + D1.
// One key binds to one device. Same device can reactivate after reinstall.
// Hardened: peppered key hashes (legacy upgraded on use), strong generated
// keys, rate limiting with exponential lockout, generic activation errors,
// short-lived signed tokens (48h offline grace by default), single-use
// challenge nonces + optional Android Keystore device signature, audit log.
// Secrets (wrangler secret put): ADMIN_TOKEN, TOKEN_SECRET
// Optional vars: OFFLINE_GRACE_HOURS (default 48),
//   ALLOWED_SIGNING_HASHES (comma-separated cert SHA-256 hex; unset = warn only),
//   REQUIRE_SIGNATURE ("1" rejects legacy unsigned clients after rollout).
// Binding: DB (D1 database, see schema.sql). Tables are also created lazily
// so deploying this file needs no manual migration.

const enc = new TextEncoder();
const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
const GENERIC_FAIL = { ok: false, error: "activation_failed" };

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(text));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  const x = enc.encode(String(a));
  const y = enc.encode(String(b));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i % x.length] || 0) ^ (y[i % y.length] || 0);
  return diff === 0;
}

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64ToBytes(s) {
  const bin = atob(String(s).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function securityHeaders(extra = {}) {
  return {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    ...extra,
  };
}
function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: securityHeaders({ "content-type": "application/json" }),
  });
}

function randomChars(n) {
  // Rejection sampling: no modulo bias.
  const out = [];
  const limit = 256 - (256 % KEY_ALPHABET.length);
  while (out.length < n) {
    for (const b of crypto.getRandomValues(new Uint8Array(n * 2))) {
      if (b < limit) out.push(KEY_ALPHABET[b % KEY_ALPHABET.length]);
      if (out.length === n) break;
    }
  }
  return out.join("");
}

function makeStrongKey(label) {
  const slug = String(label || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12) || "KOWSU";
  const r = randomChars(12); // ~60 bits from a 32-symbol alphabet
  return `${slug}-${r.slice(0, 4)}-${r.slice(4, 8)}-${r.slice(8, 12)}`;
}

const WEAK_KEYS = new Set(["PASSWORD", "PASSWORD123", "KOWSU123", "BAKASU123", "1234567890", "QWERTY123", "ADMIN123", "LETMEIN123"]);
function legacyKeyStrongEnough(key) {
  if (key.length < 10) return false;
  if (!/[A-Z]/.test(key) || !/[0-9]/.test(key)) return false;
  if (new Set(key.replace(/-/g, "")).size < 6) return false;
  if (WEAK_KEYS.has(key.replace(/-/g, ""))) return false;
  return true;
}

function normalizeKey(key) {
  return String(key || "").trim().toUpperCase().replace(/\s+/g, "");
}
function nowSec() { return Math.floor(Date.now() / 1000); }
function graceHours(env) {
  const h = parseInt(env.OFFLINE_GRACE_HOURS || "48", 10);
  return Number.isFinite(h) ? Math.min(168, Math.max(1, h)) : 48;
}
function clientIp(request) {
  return request.headers.get("cf-connecting-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "unknown";
}

// ---------- schema (lazy, migration-safe) ----------
let schemaReady = null;
function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = (async () => {
      const stmts = [
        `CREATE TABLE IF NOT EXISTS license_keys (
           key_hash TEXT PRIMARY KEY, label TEXT DEFAULT '', device_hash TEXT,
           created_at INTEGER NOT NULL, activated_at INTEGER, expires_at INTEGER,
           revoked INTEGER NOT NULL DEFAULT 0)`,
        `CREATE TABLE IF NOT EXISTS auth_attempts (
           bucket TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0,
           locked_until INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)`,
        `CREATE TABLE IF NOT EXISTS auth_audit (
           id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, event TEXT NOT NULL,
           ip_hash TEXT, key_prefix TEXT, detail TEXT)`,
        `CREATE TABLE IF NOT EXISTS auth_nonces (
           nonce_hash TEXT PRIMARY KEY, device_hash TEXT, app TEXT, expires_at INTEGER NOT NULL)`,
        `CREATE TABLE IF NOT EXISTS device_pubkeys (
           key_hash TEXT NOT NULL, app TEXT NOT NULL, pubkey TEXT NOT NULL,
           created_at INTEGER NOT NULL, PRIMARY KEY (key_hash, app))`,
      ];
      for (const sql of stmts) await env.DB.prepare(sql).run();
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

async function audit(env, event, ip, keyHash, detail) {
  try {
    await env.DB.prepare("INSERT INTO auth_audit (ts, event, ip_hash, key_prefix, detail) VALUES (?, ?, ?, ?, ?)")
      .bind(nowSec(), event, ip ? (await sha256Hex("ip:" + ip)).slice(0, 16) : null,
        keyHash ? keyHash.slice(0, 12) : null, detail ? String(detail).slice(0, 200) : null).run();
  } catch { /* audit must never break auth */ }
}

// ---------- rate limiting ----------
async function lockRemaining(env, bucket) {
  const row = await env.DB.prepare("SELECT locked_until FROM auth_attempts WHERE bucket = ?").bind(bucket).first();
  return row && row.locked_until > nowSec() ? row.locked_until - nowSec() : 0;
}
async function recordFail(env, bucket, threshold = 5) {
  const now = nowSec();
  const row = await env.DB.prepare("SELECT fails, updated_at FROM auth_attempts WHERE bucket = ?").bind(bucket).first();
  let fails = row && now - row.updated_at < 3600 ? row.fails + 1 : 1;
  const lockedUntil = fails >= threshold ? now + Math.min(3600, 60 * 2 ** (fails - threshold)) : 0;
  await env.DB.prepare(
    "INSERT INTO auth_attempts (bucket, fails, locked_until, updated_at) VALUES (?, ?, ?, ?) " +
    "ON CONFLICT(bucket) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until, updated_at = excluded.updated_at"
  ).bind(bucket, fails, lockedUntil, now).run();
  return lockedUntil > now ? lockedUntil - now : 0;
}
async function clearFails(env, bucket) {
  await env.DB.prepare("DELETE FROM auth_attempts WHERE bucket = ?").bind(bucket).run();
}

// ---------- key hashing (peppered v2, legacy sha256 upgraded on use) ----------
async function keyHashes(env, key) {
  return {
    v2: await hmacHex(env.TOKEN_SECRET, "kowsu-key-v2:" + key),
    legacy: await sha256Hex(key),
  };
}
async function findKeyRow(env, key) {
  const { v2, legacy } = await keyHashes(env, key);
  let row = await env.DB.prepare("SELECT * FROM license_keys WHERE key_hash = ?").bind(v2).first();
  if (row) return { row, keyHash: v2, legacy: false };
  row = await env.DB.prepare("SELECT * FROM license_keys WHERE key_hash = ?").bind(legacy).first();
  if (row) return { row, keyHash: legacy, legacy: true, v2 };
  return { row: null, keyHash: v2, legacy: false };
}
async function upgradeKeyHash(env, legacyHash, v2Hash) {
  try {
    await env.DB.prepare("UPDATE license_keys SET key_hash = ? WHERE key_hash = ?").bind(v2Hash, legacyHash).run();
    await env.DB.prepare("UPDATE device_pubkeys SET key_hash = ? WHERE key_hash = ?").bind(v2Hash, legacyHash).run();
    return v2Hash;
  } catch { return legacyHash; }
}

// ---------- tokens ----------
async function issueToken(env, keyHash, deviceHash, app) {
  const iat = nowSec();
  const exp = iat + graceHours(env) * 3600;
  const payload = b64url(enc.encode(JSON.stringify({
    v: 2, kh: keyHash.slice(0, 16), dh: deviceHash.slice(0, 16),
    aud: app, iat, exp, jti: b64url(crypto.getRandomValues(new Uint8Array(12))),
  })));
  const sig = await hmacHex(env.TOKEN_SECRET, "kowsu-token-v2:" + payload);
  return { token: `${payload}.${sig}`, expires_at: exp };
}
async function verifyToken(env, token) {
  const [payload, sig] = String(token || "").split(".");
  if (!payload || !sig) return null;
  const expected = await hmacHex(env.TOKEN_SECRET, "kowsu-token-v2:" + payload);
  if (!timingSafeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64ToBytes(payload)));
    if (data.exp < nowSec()) return null;
    return data;
  } catch { return null; }
}

// ---------- challenge / device signature ----------
async function challenge(env, request, body) {
  const ip = clientIp(request);
  const bucket = "challenge:ip:" + (await sha256Hex(ip)).slice(0, 16);
  const wait = await lockRemaining(env, bucket);
  if (wait) return json({ ok: false, error: "rate_limited", retry_after: wait }, 429);
  await recordFail(env, bucket, 60); // count issuance; lock only on abuse
  const deviceId = String(body.device_id || "").trim();
  const app = String(body.app || "legacy").slice(0, 32);
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO auth_nonces (nonce_hash, device_hash, app, expires_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256Hex(nonce), deviceId ? await sha256Hex(deviceId) : null, app, nowSec() + 300).run();
  return json({ ok: true, nonce, expires_at: nowSec() + 300 });
}

async function consumeNonce(env, nonce, deviceHash, app) {
  if (!nonce) return false;
  const hash = await sha256Hex(String(nonce));
  const row = await env.DB.prepare("SELECT * FROM auth_nonces WHERE nonce_hash = ?").bind(hash).first();
  if (!row) return false;
  const del = await env.DB.prepare("DELETE FROM auth_nonces WHERE nonce_hash = ?").bind(hash).run();
  if (!del.meta.changes) return false; // replay / race: someone consumed it
  return row.expires_at >= nowSec() && row.device_hash === deviceHash && row.app === app;
}

async function verifyDeviceSignature(pubkeyB64, signatureB64, message) {
  try {
    const key = await crypto.subtle.importKey(
      "spki", b64ToBytes(pubkeyB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, b64ToBytes(signatureB64), enc.encode(message));
  } catch { return false; }
}

// ---------- activation ----------
async function activate(env, request, body) {
  const ip = clientIp(request);
  const key = normalizeKey(body.key);
  const deviceId = String(body.device_id || "").trim();
  const app = String(body.app || "legacy").slice(0, 32);
  if (!key || key.length > 128 || deviceId.length < 16 || deviceId.length > 256) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const deviceHash = await sha256Hex(deviceId);
  const { v2: candidateHash } = await keyHashes(env, key);
  const buckets = [
    "act:ip:" + (await sha256Hex(ip)).slice(0, 16),
    "act:dev:" + deviceHash.slice(0, 16),
    "act:key:" + candidateHash.slice(0, 16),
  ];
  for (const b of buckets) {
    const wait = await lockRemaining(env, b);
    if (wait) {
      await audit(env, "activate_rate_limited", ip, candidateHash, app);
      return json({ ok: false, error: "rate_limited", retry_after: wait }, 429);
    }
  }
  const fail = async (reason) => {
    for (const b of buckets) await recordFail(env, b);
    await audit(env, "activate_fail", ip, candidateHash, reason + " app=" + app);
    return json(GENERIC_FAIL, 403); // no oracle: same response for every failure
  };

  const found = await findKeyRow(env, key);
  if (!found.row) return fail("unknown_key");
  let { row, keyHash } = found;
  if (row.revoked) return fail("revoked");
  if (row.expires_at && row.expires_at < nowSec()) return fail("expired");

  // Signing-cert allowlist (enforced only when configured; warn-mode otherwise).
  const allowed = String(env.ALLOWED_SIGNING_HASHES || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const cert = String(body.signing_cert_sha256 || "").toLowerCase();
  if (allowed.length && (app === "kowsu" || app === "bakasu")) {
    if (!allowed.includes(cert)) return fail("signing_cert");
  } else if (cert) {
    await audit(env, "signing_cert_seen", ip, keyHash, app + " " + cert.slice(0, 16));
  }

  // Device binding (atomic first-writer-wins).
  if (!row.device_hash) {
    const res = await env.DB.prepare(
      "UPDATE license_keys SET device_hash = ?, activated_at = ? WHERE key_hash = ? AND device_hash IS NULL"
    ).bind(deviceHash, nowSec(), keyHash).run();
    if (!res.meta.changes) {
      const again = await env.DB.prepare("SELECT device_hash FROM license_keys WHERE key_hash = ?").bind(keyHash).first();
      if (!again || again.device_hash !== deviceHash) return fail("device_mismatch");
    }
  } else if (!timingSafeEqual(row.device_hash, deviceHash)) {
    return fail("device_mismatch");
  }

  // Device signature (Keystore challenge-response) when the client sends one.
  const stored = await env.DB.prepare("SELECT pubkey FROM device_pubkeys WHERE key_hash = ? AND app = ?")
    .bind(keyHash, app).first();
  if (body.device_pubkey && body.signature && body.nonce) {
    const ts = parseInt(body.ts || "0", 10);
    if (!ts || Math.abs(nowSec() - ts) > 300) return fail("stale_ts");
    if (!(await consumeNonce(env, body.nonce, deviceHash, app))) return fail("bad_nonce");
    const message = `${body.nonce}|${deviceId}|${app}|${ts}`;
    if (!(await verifyDeviceSignature(body.device_pubkey, body.signature, message))) return fail("bad_signature");
    if (stored && stored.pubkey !== body.device_pubkey) {
      // Reinstall creates a new Keystore keypair on the same bound device.
      // Signature is valid and device_hash already matched, so rebind.
      await env.DB.prepare("UPDATE device_pubkeys SET pubkey = ?, created_at = ? WHERE key_hash = ? AND app = ?")
        .bind(String(body.device_pubkey), nowSec(), keyHash, app).run();
      await audit(env, "pubkey_rebound", ip, keyHash, app);
    }
    if (!stored) {
      await env.DB.prepare("INSERT INTO device_pubkeys (key_hash, app, pubkey, created_at) VALUES (?, ?, ?, ?)")
        .bind(keyHash, app, String(body.device_pubkey), nowSec()).run();
    }
  } else {
    if (stored) return fail("signature_required");
    if (String(env.REQUIRE_SIGNATURE || "") === "1") return fail("signature_required");
    await audit(env, "activate_unsigned_fallback", ip, keyHash, app);
  }

  if (body.risk && (body.risk.root || body.risk.hook || body.risk.emulator)) {
    await audit(env, "risk_signals", ip, keyHash,
      app + " root=" + !!body.risk.root + " hook=" + !!body.risk.hook + " emu=" + !!body.risk.emulator);
  }

  if (found.legacy) keyHash = await upgradeKeyHash(env, found.keyHash, found.v2);
  for (const b of buckets) await clearFails(env, b);
  await audit(env, "activate_ok", ip, keyHash, app);
  const { token, expires_at } = await issueToken(env, keyHash, deviceHash, app);
  return json({ ok: true, token, expires_at });
}

// ---------- admin ----------
async function isAdmin(env, request) {
  const auth = request.headers.get("authorization") || "";
  if (!env.ADMIN_TOKEN || !auth.startsWith("Bearer ")) return false;
  const [a, b] = await Promise.all([sha256Hex(auth.slice(7)), sha256Hex(env.ADMIN_TOKEN)]);
  return timingSafeEqual(a, b);
}

async function adminCreateKeys(env, request, body) {
  const count = Math.min(Math.max(parseInt(body.count || "1", 10) || 1, 1), 100);
  const days = parseInt(body.days || "0", 10) || 0;
  const expiresAt = days > 0 ? nowSec() + days * 86400 : null;
  const label = String(body.label || "").slice(0, 64);

  if (body.legacy_label_key) {
    // Explicit opt-in: key is exactly the label. Weak labels are refused.
    const custom = normalizeKey(body.custom_key || label);
    if (!legacyKeyStrongEnough(custom)) {
      return json({ ok: false, error: "legacy_key_too_weak",
        hint: "Use 10+ chars with letters and numbers, or use a strong generated key." }, 400);
    }
    const { v2, legacy } = await keyHashes(env, custom);
    const existing = await env.DB.prepare("SELECT key_hash FROM license_keys WHERE key_hash IN (?, ?)")
      .bind(v2, legacy).first();
    if (existing) return json({ ok: false, error: "key_already_exists" }, 409);
    await env.DB.prepare("INSERT INTO license_keys (key_hash, label, created_at, expires_at) VALUES (?, ?, ?, ?)")
      .bind(v2, label, nowSec(), expiresAt).run();
    await audit(env, "admin_create_legacy_key", clientIp(request), v2, label);
    return json({ ok: true, keys: [custom], warning: "Label keys are guessable. Prefer strong generated keys." });
  }

  const keys = [];
  for (let i = 0; i < count; i++) {
    const key = makeStrongKey(label);
    const { v2 } = await keyHashes(env, key);
    await env.DB.prepare("INSERT INTO license_keys (key_hash, label, created_at, expires_at) VALUES (?, ?, ?, ?)")
      .bind(v2, label, nowSec(), expiresAt).run();
    keys.push(key);
  }
  await audit(env, "admin_create_keys", clientIp(request), null, "count=" + count + " label=" + label);
  return json({ ok: true, keys });
}

async function adminUpdate(env, request, body, action) {
  const found = await findKeyRow(env, normalizeKey(body.key));
  if (!found.row) return json({ ok: false });
  const keyHash = found.keyHash;
  let res;
  if (action === "revoke") {
    res = await env.DB.prepare("UPDATE license_keys SET revoked = 1 WHERE key_hash = ?").bind(keyHash).run();
  } else if (action === "unrevoke") {
    res = await env.DB.prepare("UPDATE license_keys SET revoked = 0 WHERE key_hash = ?").bind(keyHash).run();
  } else { // unbind: also drop stored device pubkeys so a new device can bind cleanly
    res = await env.DB.prepare("UPDATE license_keys SET device_hash = NULL, activated_at = NULL WHERE key_hash = ?").bind(keyHash).run();
    await env.DB.prepare("DELETE FROM device_pubkeys WHERE key_hash = ?").bind(keyHash).run();
  }
  await audit(env, "admin_" + action, clientIp(request), keyHash, "");
  return json({ ok: !!res.meta.changes });
}

async function adminList(env) {
  const { results } = await env.DB.prepare(
    "SELECT key_hash, label, device_hash, created_at, activated_at, expires_at, revoked FROM license_keys ORDER BY created_at DESC LIMIT 500"
  ).all();
  // Never expose full hashes to the browser.
  return json({ ok: true, keys: results.map((k) => ({
    ...k, key_hash: k.key_hash.slice(0, 12), device_hash: k.device_hash ? k.device_hash.slice(0, 8) : null,
  })) });
}

async function adminAudit(env) {
  const { results } = await env.DB.prepare(
    "SELECT ts, event, key_prefix, detail FROM auth_audit ORDER BY id DESC LIMIT 100").all();
  return json({ ok: true, events: results });
}

const DASHBOARD_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kowsu / BakaSU Key Dashboard</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#111318;color:#e8eaf0;padding:16px;max-width:760px;margin:auto}
h1{font-size:22px;margin:8px 0 4px}.sub{color:#9aa3b2;font-size:14px;margin-bottom:16px}
.card{background:#1b1f27;border:1px solid #2a303c;border-radius:16px;padding:16px;margin-bottom:14px}
label{font-size:13px;color:#9aa3b2;display:block;margin:10px 0 4px}
input,select{width:100%;padding:12px;border-radius:10px;border:1px solid #343b49;background:#12151c;color:#fff;font-size:16px}
input[type=checkbox]{width:auto}
button{padding:12px 16px;border:0;border-radius:10px;background:#6c5cff;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button.secondary{background:#2a303c}button.danger{background:#b3261e}button.small{padding:8px 10px;font-size:13px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.row button{flex:1}
.key{font-family:ui-monospace,Menlo,monospace;background:#12151c;border:1px dashed #3a4254;border-radius:10px;padding:12px;margin-top:8px;word-break:break-all}
.item{border-top:1px solid #2a303c;padding:12px 0}.item:first-child{border-top:0}
.meta{color:#9aa3b2;font-size:13px;margin-top:2px}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;background:#2a303c;margin-left:6px}
.badge.ok{background:#14532d}.badge.bad{background:#7f1d1d}.badge.warn{background:#713f12}
.warnbox{color:#fbbf24;font-size:13px;margin-top:6px}
#msg{white-space:pre-wrap;font-size:14px;margin-top:10px}
</style></head><body>
<h1>Key Dashboard</h1>
<div class="sub">Kowsu + BakaSU &middot; one key = one device &middot; strong keys by default</div>

<div class="card">
  <label>Admin token</label>
  <input id="token" type="password" placeholder="Paste ADMIN_TOKEN" autocomplete="off">
  <div class="row">
    <button onclick="saveToken()">Save &amp; load keys</button>
    <button class="secondary" onclick="forgetToken()">Forget</button>
  </div>
  <div class="meta">Token is kept only for this browser session and auto-clears after 15 minutes idle.</div>
  <div id="msg"></div>
</div>

<div class="card">
  <b>Generate keys</b>
  <label>Label (display name only, e.g. person name)</label><input id="label" placeholder="e.g. RAVI">
  <label>Count</label><input id="count" type="number" value="1" min="1" max="100">
  <label>Validity</label>
  <select id="days">
    <option value="0">Lifetime</option><option value="7">7 days</option>
    <option value="30">30 days</option><option value="90">90 days</option>
    <option value="365">1 year</option>
  </select>
  <label><input id="legacy" type="checkbox" onchange="legacyWarn()"> Legacy mode: key = label exactly (not recommended)</label>
  <div id="legacywarn" class="warnbox" style="display:none">Warning: a label key can be guessed by anyone who knows the name.
  It must be 10+ characters with letters and numbers. Strong generated keys look like RAVI-XXXX-XXXX-XXXX and cannot be guessed.</div>
  <div class="row"><button onclick="gen()">Generate strong key</button></div>
  <div id="newkeys"></div>
</div>

<div class="card">
  <b>Manage a key</b>
  <label>Key</label><input id="mkey" placeholder="RAVI-XXXX-XXXX-XXXX" style="text-transform:uppercase">
  <div class="row">
    <button class="secondary" onclick="act('/admin/unbind')">Reset device</button>
    <button class="danger" onclick="act('/admin/revoke')">Revoke</button>
    <button class="secondary" onclick="act('/admin/unrevoke')">Un-revoke</button>
  </div>
</div>

<div class="card">
  <b>All keys</b> <span class="meta">(only hashes are stored, so old keys can't be shown again)</span>
  <div class="row"><button class="secondary" onclick="load()">Refresh list</button></div>
  <div id="list" style="margin-top:8px"></div>
</div>

<script>
const $=id=>document.getElementById(id);
const msg=t=>$('msg').textContent=t;
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let idleTimer=null;
function armIdle(){clearTimeout(idleTimer);idleTimer=setTimeout(()=>{forgetToken();msg('Session timed out. Enter admin token again.')},15*60*1000)}
['click','keydown','touchstart'].forEach(ev=>document.addEventListener(ev,()=>{if(token())armIdle()},{passive:true}));
function token(){return $('token').value.trim()}
function saveToken(){msg('Checking token...');try{sessionStorage.setItem('admin_token',token())}catch(e){}armIdle();load()}
function forgetToken(){try{sessionStorage.removeItem('admin_token')}catch(e){}$('token').value='';msg('Token forgotten on this device.')}
function legacyWarn(){$('legacywarn').style.display=$('legacy').checked?'block':'none'}
async function api(path,body){
  const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json','authorization':'Bearer '+token()},body:JSON.stringify(body||{})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error==='rate_limited'?('Too many attempts. Wait '+(d.retry_after||60)+'s.'):(d.hint||d.error||('HTTP '+r.status)));
  return d;
}
function copyKey(b){navigator.clipboard.writeText(b.dataset.key);msg('Copied.')}
async function gen(){
  msg('Generating...');
  try{
    const d=await api('/admin/keys',{count:+$('count').value||1,label:$('label').value.trim(),days:+$('days').value,legacy_label_key:$('legacy').checked});
    $('newkeys').innerHTML=d.keys.map(k=>'<div class="key">'+esc(k)+'<div class="row"><button class="small secondary" data-key="'+esc(k)+'" onclick="copyKey(this)">Copy</button></div></div>').join('');
    msg('Generated '+d.keys.length+' key(s). Copy and save them now — they cannot be shown again.'+(d.warning?' '+d.warning:''));
    load();
  }catch(e){msg('Error: '+e.message)}
}
async function act(path){
  const key=$('mkey').value.trim().toUpperCase();
  if(!key)return msg('Enter a key first.');
  if(path==='/admin/revoke'&&!confirm('Revoke this key permanently?'))return;
  try{const d=await api(path,{key});msg(d.ok?'Done.':'Key not found.');load();}
  catch(e){msg('Error: '+e.message)}
}
function fmt(ts){return ts?new Date(ts*1000).toLocaleString():'—'}
async function load(){
  if(!token())return msg('Enter your admin token first.');
  msg('Loading keys...');
  try{
    const d=await api('/admin/list',{});
    msg('Loaded '+d.keys.length+' key(s).');
    $('list').innerHTML=d.keys.map(k=>{
      const st=k.revoked?'<span class="badge bad">revoked</span>':(k.expires_at&&k.expires_at*1000<Date.now()?'<span class="badge warn">expired</span>':(k.device_hash?'<span class="badge ok">active</span>':'<span class="badge">unused</span>'));
      return '<div class="item"><b>'+esc(k.label||'(no label)')+'</b>'+st+
      '<div class="meta">Key hash: '+esc(k.key_hash)+'…</div>'+
      '<div class="meta">Created: '+fmt(k.created_at)+' &middot; Activated: '+fmt(k.activated_at)+'</div>'+
      '<div class="meta">Expires: '+(k.expires_at?fmt(k.expires_at):'lifetime')+'</div></div>';
    }).join('')||'<div class="meta">No keys yet.</div>';
  }catch(e){msg('Error: '+e.message)}
}
try{$('token').value=sessionStorage.getItem('admin_token')||''}catch(e){}
if($('token').value){armIdle();load()}
</script></body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/") {
      return json({ ok: true, service: "kowsu-auth", version: 2 });
    }
    if (request.method === "GET" && (url.pathname === "/admin" || url.pathname === "/admin/")) {
      return new Response(DASHBOARD_HTML, {
        headers: securityHeaders({
          "content-type": "text/html; charset=utf-8",
          "content-security-policy":
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        }),
      });
    }
    if (request.method !== "POST") return json({ ok: false, error: "not_found" }, 404);
    if (parseInt(request.headers.get("content-length") || "0", 10) > 16384) {
      return json({ ok: false, error: "invalid_request" }, 413);
    }
    let body = {};
    try { body = await request.json(); } catch { return json({ ok: false, error: "bad_json" }, 400); }
    if (!body || typeof body !== "object") return json({ ok: false, error: "bad_json" }, 400);

    await ensureSchema(env);

    if (url.pathname === "/challenge") return challenge(env, request, body);
    if (url.pathname === "/activate" || url.pathname === "/verify") return activate(env, request, body);

    if (url.pathname.startsWith("/admin/")) {
      const ip = clientIp(request);
      const bucket = "admin:ip:" + (await sha256Hex(ip)).slice(0, 16);
      const wait = await lockRemaining(env, bucket);
      if (wait) return json({ ok: false, error: "rate_limited", retry_after: wait }, 429);
      if (!(await isAdmin(env, request))) {
        await recordFail(env, bucket);
        await audit(env, "admin_auth_fail", ip, null, url.pathname);
        return json({ ok: false, error: "unauthorized" }, 401);
      }
      await clearFails(env, bucket);
      if (url.pathname === "/admin/keys") return adminCreateKeys(env, request, body);
      if (url.pathname === "/admin/list") return adminList(env);
      if (url.pathname === "/admin/audit") return adminAudit(env);
      if (url.pathname === "/admin/unrevoke") return adminUpdate(env, request, body, "unrevoke");
      if (url.pathname === "/admin/revoke") return adminUpdate(env, request, body, "revoke");
      if (url.pathname === "/admin/unbind") return adminUpdate(env, request, body, "unbind");
    }
    return json({ ok: false, error: "not_found" }, 404);
  },
};

// Exported for unit tests only (not routed).
export const __test = { makeStrongKey, legacyKeyStrongEnough, normalizeKey, issueToken, verifyToken, timingSafeEqual, graceHours };
