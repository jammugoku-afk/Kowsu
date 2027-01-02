import assert from "node:assert";
import worker, { __test } from "../src/index.js";

// Minimal in-memory D1 fake covering exactly the SQL shapes index.js uses.
class FakeDB {
  constructor() {
    this.keys = new Map(); this.attempts = new Map(); this.audit = [];
    this.nonces = new Map(); this.pubkeys = new Map();
  }
  prepare(sql) {
    const db = this; const q = sql.replace(/\s+/g, " ").trim();
    return {
      args: [],
      bind(...a) { this.args = a; return this; },
      async first() {
        const a = this.args;
        if (q.startsWith("SELECT * FROM license_keys WHERE key_hash = ?")) return db.keys.get(a[0]) || null;
        if (q.startsWith("SELECT device_hash FROM license_keys")) { const r = db.keys.get(a[0]); return r ? { device_hash: r.device_hash } : null; }
        if (q.startsWith("SELECT key_hash FROM license_keys WHERE key_hash IN")) return db.keys.get(a[0]) || db.keys.get(a[1]) || null;
        if (q.startsWith("SELECT locked_until FROM auth_attempts")) return db.attempts.get(a[0]) || null;
        if (q.startsWith("SELECT fails, updated_at FROM auth_attempts")) return db.attempts.get(a[0]) || null;
        if (q.startsWith("SELECT * FROM auth_nonces")) return db.nonces.get(a[0]) || null;
        if (q.startsWith("SELECT pubkey FROM device_pubkeys")) { const v = db.pubkeys.get(a[0] + "|" + a[1]); return v ? { pubkey: v } : null; }
        throw new Error("fake first: " + q);
      },
      async all() {
        if (q.startsWith("SELECT key_hash, label")) return { results: [...db.keys.values()] };
        if (q.startsWith("SELECT ts, event")) return { results: db.audit.slice(-100).reverse() };
        throw new Error("fake all: " + q);
      },
      async run() {
        const a = this.args; let changes = 0;
        if (q.startsWith("CREATE TABLE")) return { meta: { changes: 0 } };
        if (q.startsWith("INSERT INTO license_keys")) {
          db.keys.set(a[0], { key_hash: a[0], label: a[1], device_hash: null, created_at: a[2], activated_at: null, expires_at: a[3], revoked: 0 }); changes = 1;
        } else if (q.startsWith("UPDATE license_keys SET device_hash = ?, activated_at")) {
          const r = db.keys.get(a[2]); if (r && !r.device_hash) { r.device_hash = a[0]; r.activated_at = a[1]; changes = 1; }
        } else if (q.startsWith("UPDATE license_keys SET key_hash")) {
          const r = db.keys.get(a[1]); if (r) { db.keys.delete(a[1]); r.key_hash = a[0]; db.keys.set(a[0], r); changes = 1; }
        } else if (q.startsWith("UPDATE device_pubkeys SET key_hash")) {
          for (const [k, v] of [...db.pubkeys]) if (k.startsWith(a[1] + "|")) { db.pubkeys.delete(k); db.pubkeys.set(a[0] + k.slice(a[1].length), v); changes++; }
        } else if (q.startsWith("UPDATE license_keys SET revoked = 1")) { const r = db.keys.get(a[0]); if (r) { r.revoked = 1; changes = 1; } }
        else if (q.startsWith("UPDATE license_keys SET revoked = 0")) { const r = db.keys.get(a[0]); if (r) { r.revoked = 0; changes = 1; } }
        else if (q.startsWith("UPDATE license_keys SET device_hash = NULL")) { const r = db.keys.get(a[0]); if (r) { r.device_hash = null; r.activated_at = null; changes = 1; } }
        else if (q.startsWith("DELETE FROM device_pubkeys")) { for (const k of [...db.pubkeys.keys()]) if (k.startsWith(a[0] + "|")) { db.pubkeys.delete(k); changes++; } }
        else if (q.startsWith("INSERT INTO auth_attempts")) { db.attempts.set(a[0], { bucket: a[0], fails: a[1], locked_until: a[2], updated_at: a[3] }); changes = 1; }
        else if (q.startsWith("DELETE FROM auth_attempts")) { changes = db.attempts.delete(a[0]) ? 1 : 0; }
        else if (q.startsWith("INSERT INTO auth_audit")) { db.audit.push({ ts: a[0], event: a[1], key_prefix: a[3], detail: a[4] }); changes = 1; }
        else if (q.startsWith("INSERT INTO auth_nonces")) { db.nonces.set(a[0], { nonce_hash: a[0], device_hash: a[1], app: a[2], expires_at: a[3] }); changes = 1; }
        else if (q.startsWith("DELETE FROM auth_nonces")) { changes = db.nonces.delete(a[0]) ? 1 : 0; }
        else if (q.startsWith("UPDATE device_pubkeys SET pubkey")) { db.pubkeys.set(a[2] + "|" + a[3], a[0]); changes = 1; }
        else if (q.startsWith("INSERT INTO device_pubkeys")) { db.pubkeys.set(a[0] + "|" + a[1], a[2]); changes = 1; }
        else throw new Error("fake run: " + q);
        return { meta: { changes } };
      },
    };
  }
}

const env = () => ({ DB: new FakeDB(), ADMIN_TOKEN: "test-admin-token-123", TOKEN_SECRET: "test-token-secret-456" });
const req = (path, body, headers = {}) => new Request("https://auth.test" + path, {
  method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "1.2.3.4", ...headers },
  body: JSON.stringify(body || {}),
});
const admin = { authorization: "Bearer test-admin-token-123" };
let passed = 0;
const ok = (name, cond) => { assert(cond, name); passed++; console.log("PASS", name); };

// strong key format + entropy helpers
ok("strong key format", /^RAVI-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/.test(__test.makeStrongKey("Ravi")));
ok("strong keys unique", new Set(Array.from({ length: 200 }, () => __test.makeStrongKey("X"))).size === 200);
ok("normalize label key", __test.normalizeKey(" ravi ") === "RAVI");
ok("grace default 48h", __test.graceHours({}) === 48);

// token issue/verify/tamper/expiry
{
  const e = env();
  const { token, expires_at } = await __test.issueToken(e, "a".repeat(64), "b".repeat(64), "kowsu");
  ok("token 48h expiry", Math.abs(expires_at - (Date.now() / 1000 + 48 * 3600)) < 5);
  ok("token verifies", (await __test.verifyToken(e, token))?.aud === "kowsu");
  ok("tampered token rejected", (await __test.verifyToken(e, token.slice(0, -2) + "00")) === null);
}

// full flow: create optional strong key, activate, device mismatch generic, revoke generic
{
  const e = env();
  let r = await worker.fetch(req("/admin/keys", { label: "Ravi", count: 1, strong_key: true }, admin), e);
  let d = await r.json();
  ok("admin creates optional strong key", d.ok && /^RAVI-/.test(d.keys[0]));
  const key = d.keys[0];
  r = await worker.fetch(req("/activate", { key, device_id: "device-aaaaaaaaaaaa", app: "kowsu" }), e);
  d = await r.json();
  ok("activate ok + token", d.ok && d.token && d.expires_at > Date.now() / 1000);
  r = await worker.fetch(req("/activate", { key, device_id: "device-bbbbbbbbbbbb", app: "kowsu" }), e);
  const mismatch = await r.json();
  r = await worker.fetch(req("/activate", { key: "NOPE-XXXX-XXXX-XXXX", device_id: "device-cccccccccccc", app: "kowsu" }), e);
  const unknown = await r.json();
  ok("generic error, no oracle", mismatch.error === "activation_failed" && unknown.error === "activation_failed");
  r = await worker.fetch(req("/admin/revoke", { key }, admin), e);
  ok("revoke ok", (await r.json()).ok);
  r = await worker.fetch(req("/activate", { key, device_id: "device-aaaaaaaaaaaa", app: "kowsu" }), e);
  ok("revoked generic fail", (await r.json()).error === "activation_failed");
}

// default label key: key is exactly the label, no weak-label refusal;
// pre-existing plain-sha256 key hash upgraded on use
{
  const e = env();
  let r = await worker.fetch(req("/admin/keys", { label: "RAVI" }, admin), e);
  let d = await r.json();
  ok("default key is exactly the label", d.ok && d.keys[0] === "RAVI");
  r = await worker.fetch(req("/admin/keys", { label: "RAVI" }, admin), e);
  ok("duplicate label key refused", r.status === 409);
  r = await worker.fetch(req("/admin/keys", { label: "" }, admin), e);
  ok("empty label refused", r.status === 400);
  r = await worker.fetch(req("/activate", { key: "RAVI", device_id: "device-aaaaaaaaaaaa", app: "kowsu" }), e);
  ok("label key activates", (await r.json()).ok);
  e.DB.keys.clear();
  // simulate pre-existing legacy key stored as plain sha256 (old server)
  const legacyHash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("OLDKEY2027XYZ")))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  e.DB.keys.set(legacyHash, { key_hash: legacyHash, label: "old", device_hash: null, created_at: 1, activated_at: null, expires_at: null, revoked: 0 });
  r = await worker.fetch(req("/activate", { key: "OLDKEY2027XYZ", device_id: "device-aaaaaaaaaaaa", app: "legacy" }), e);
  ok("existing legacy key still activates", (await r.json()).ok);
  ok("legacy hash upgraded to peppered", !e.DB.keys.has(legacyHash) && e.DB.keys.size === 1);
  r = await worker.fetch(req("/activate", { key: "OLDKEY2027XYZ", device_id: "device-aaaaaaaaaaaa", app: "legacy" }), e);
  ok("upgraded key keeps working", (await r.json()).ok);
}

// rate limiting + lockout on guessing
{
  const e = env();
  let last;
  for (let i = 0; i < 6; i++) {
    last = await worker.fetch(req("/activate", { key: "GUESS" + i + "XXXXXX", device_id: "device-aaaaaaaaaaaa", app: "kowsu" }), e);
  }
  ok("lockout after repeated guesses", last.status === 429 && (await last.json()).error === "rate_limited");
}

// admin auth: wrong token fails + lockout; dashboard has CSP + session storage
{
  const e = env();
  let r;
  for (let i = 0; i < 6; i++) r = await worker.fetch(req("/admin/list", {}, { authorization: "Bearer wrong" }), e);
  ok("admin lockout", r.status === 429);
  r = await worker.fetch(new Request("https://auth.test/admin"), e);
  const html = await r.text();
  ok("dashboard CSP + sessionStorage + label-key default, strong optional off",
    (r.headers.get("content-security-policy") || "").includes("frame-ancestors") &&
    html.includes("sessionStorage") && html.includes("Generate key") &&
    html.includes('id="strong"') && !html.includes('id="strong" type="checkbox" checked') &&
    !html.includes("localStorage"));
}

// challenge-response: sign, replay rejected, unsigned after binding rejected
{
  const e = env();
  let r = await worker.fetch(req("/admin/keys", { label: "Sig", count: 1 }, admin), e);
  const key = (await r.json()).keys[0];
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = Buffer.from(await crypto.subtle.exportKey("spki", kp.publicKey)).toString("base64");
  const device = "device-aaaaaaaaaaaa";
  const signActivate = async () => {
    const cr = await worker.fetch(req("/challenge", { device_id: device, app: "kowsu" }), e);
    const { nonce } = await cr.json();
    const ts = Math.floor(Date.now() / 1000);
    const sig = Buffer.from(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, kp.privateKey,
      new TextEncoder().encode(`${nonce}|${device}|kowsu|${ts}`))).toString("base64");
    return { nonce, ts, sig };
  };
  const a1 = await signActivate();
  const body = { key, device_id: device, app: "kowsu", nonce: a1.nonce, ts: a1.ts, device_pubkey: spki, signature: a1.sig };
  r = await worker.fetch(req("/activate", body), e);
  ok("signed activation ok", (await r.json()).ok);
  r = await worker.fetch(req("/activate", body), e); // same nonce replay
  ok("nonce replay rejected", (await r.json()).error === "activation_failed");
  r = await worker.fetch(req("/activate", { key, device_id: device, app: "kowsu" }), e);
  ok("unsigned after pubkey bound rejected", (await r.json()).error === "activation_failed");
  const a2 = await signActivate();
  r = await worker.fetch(req("/activate", { key, device_id: device, app: "kowsu", nonce: a2.nonce, ts: a2.ts, device_pubkey: spki, signature: a2.sig }), e);
  ok("fresh signed verify ok", (await r.json()).ok);
}

// reinstall: new keypair, same bound device -> pubkey rebinds, no lockout
{
  const e = env();
  let r = await worker.fetch(req("/admin/keys", { label: "Re", count: 1 }, admin), e);
  const key = (await r.json()).keys[0];
  const device = "device-aaaaaaaaaaaa";
  const attempt = async (kp) => {
    const spki = Buffer.from(await crypto.subtle.exportKey("spki", kp.publicKey)).toString("base64");
    const cr = await worker.fetch(req("/challenge", { device_id: device, app: "kowsu" }), e);
    const { nonce } = await cr.json();
    const ts = Math.floor(Date.now() / 1000);
    const sig = Buffer.from(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey,
      new TextEncoder().encode(`${nonce}|${device}|kowsu|${ts}`))).toString("base64");
    return worker.fetch(req("/activate", { key, device_id: device, app: "kowsu", nonce, ts, device_pubkey: spki, signature: sig }), e);
  };
  const kp1 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const kp2 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  ok("first signed activation", (await (await attempt(kp1)).json()).ok);
  ok("reinstall new keypair rebinds", (await (await attempt(kp2)).json()).ok);
}

console.log(`\nALL ${passed} SERVER TESTS PASSED`);
