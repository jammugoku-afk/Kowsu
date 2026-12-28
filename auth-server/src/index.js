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
  const custom = normalizeKey(body.custom_key || "");
  if (custom) {
    if (custom.length < 4) return json({ ok: false, error: "custom_key_too_short" }, 400);
    const hash = await sha256Hex(custom);
    const existing = await env.DB.prepare("SELECT key_hash FROM license_keys WHERE key_hash = ?").bind(hash).first();
    if (existing) return json({ ok: false, error: "key_already_exists" }, 409);
    await env.DB.prepare(
      "INSERT INTO license_keys (key_hash, label, created_at, expires_at) VALUES (?, ?, ?, ?)"
    ).bind(hash, String(body.label || ""), Math.floor(Date.now() / 1000), expiresAt).run();
    return json({ ok: true, keys: [custom] });
  }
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
button{padding:12px 16px;border:0;border-radius:10px;background:#6c5cff;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button.secondary{background:#2a303c}button.danger{background:#b3261e}button.small{padding:8px 10px;font-size:13px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.row button{flex:1}
.key{font-family:ui-monospace,Menlo,monospace;background:#12151c;border:1px dashed #3a4254;border-radius:10px;padding:12px;margin-top:8px;word-break:break-all}
.item{border-top:1px solid #2a303c;padding:12px 0}.item:first-child{border-top:0}
.meta{color:#9aa3b2;font-size:13px;margin-top:2px}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;background:#2a303c;margin-left:6px}
.badge.ok{background:#14532d}.badge.bad{background:#7f1d1d}.badge.warn{background:#713f12}
#msg{white-space:pre-wrap;font-size:14px;margin-top:10px}
</style></head><body>
<h1>Key Dashboard</h1>
<div class="sub">Kowsu + BakaSU &middot; one key = one device</div>

<div class="card">
  <label>Admin token</label>
  <input id="token" type="password" placeholder="Paste ADMIN_TOKEN" autocomplete="off">
  <div class="row">
    <button onclick="saveToken()">Save &amp; load keys</button>
    <button class="secondary" onclick="forgetToken()">Forget</button>
  </div>
  <div id="msg"></div>
</div>

<div class="card">
  <b>Generate keys</b>
  <label>Label (user name)</label><input id="label" placeholder="e.g. ravi">
  <label>Custom key (optional, leave empty for random)</label><input id="customkey" placeholder="e.g. RAVI123" style="text-transform:uppercase">
  <label>Count</label><input id="count" type="number" value="1" min="1" max="100">
  <label>Validity</label>
  <select id="days">
    <option value="0">Lifetime</option><option value="7">7 days</option>
    <option value="30">30 days</option><option value="90">90 days</option>
    <option value="365">1 year</option>
  </select>
  <div class="row"><button onclick="gen()">Generate</button></div>
  <div id="newkeys"></div>
</div>

<div class="card">
  <b>Manage a key</b>
  <label>Key</label><input id="mkey" placeholder="KOWSU-XXXX-XXXX-XXXX-XXXX" style="text-transform:uppercase">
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
function token(){return $('token').value.trim()}
function saveToken(){msg('Checking token...');try{localStorage.setItem('admin_token',token())}catch(e){}load()}
function forgetToken(){try{localStorage.removeItem('admin_token')}catch(e){}$('token').value='';msg('Token forgotten on this device.')}
async function api(path,body){
  const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json','authorization':'Bearer '+token()},body:JSON.stringify(body||{})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
  return d;
}
function copyKey(b){navigator.clipboard.writeText(b.dataset.key);msg('Copied.')}
async function gen(){
  msg('Generating...');
  try{
    const d=await api('/admin/keys',{count:+$('count').value||1,label:$('label').value.trim(),days:+$('days').value,custom_key:$('customkey').value.trim()});
    $('newkeys').innerHTML=d.keys.map(k=>'<div class="key">'+k+'<div class="row"><button class="small secondary" data-key="'+k+'" onclick="copyKey(this)">Copy</button></div></div>').join('');
    msg('Generated '+d.keys.length+' key(s). Copy and save them now — they cannot be shown again.');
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
      return '<div class="item"><b>'+(k.label||'(no label)')+'</b>'+st+
      '<div class="meta">Key hash: '+k.key_hash.slice(0,12)+'…</div>'+
      '<div class="meta">Created: '+fmt(k.created_at)+' &middot; Activated: '+fmt(k.activated_at)+'</div>'+
      '<div class="meta">Expires: '+(k.expires_at?fmt(k.expires_at):'lifetime')+'</div></div>';
    }).join('')||'<div class="meta">No keys yet.</div>';
  }catch(e){msg('Error: '+e.message)}
}
try{$('token').value=localStorage.getItem('admin_token')||''}catch(e){}
if($('token').value)load();
</script></body></html>`;

async function adminList(env) {
  const { results } = await env.DB.prepare(
    "SELECT key_hash, label, device_hash, created_at, activated_at, expires_at, revoked FROM license_keys ORDER BY created_at DESC LIMIT 500"
  ).all();
  return json({ ok: true, keys: results });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/") return json({ ok: true, service: "kowsu-auth" });
    if (request.method === "GET" && (url.pathname === "/admin" || url.pathname === "/admin/")) {
      return new Response(DASHBOARD_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
    }
    if (request.method !== "POST") return json({ ok: false, error: "not_found" }, 404);
    let body = {};
    try { body = await request.json(); } catch { return json({ ok: false, error: "bad_json" }, 400); }

    if (url.pathname === "/activate") return activate(env, body);
    if (url.pathname === "/verify") return verify(env, body);

    if (url.pathname.startsWith("/admin/")) {
      if (!isAdmin(env, request)) return json({ ok: false, error: "unauthorized" }, 401);
      if (url.pathname === "/admin/keys") return adminCreateKeys(env, body);
      if (url.pathname === "/admin/list") return adminList(env);
      if (url.pathname === "/admin/unrevoke") return adminUpdate(env, body, "UPDATE license_keys SET revoked = 0 WHERE key_hash = ?");
      if (url.pathname === "/admin/revoke") return adminUpdate(env, body, "UPDATE license_keys SET revoked = 1 WHERE key_hash = ?");
      if (url.pathname === "/admin/unbind") return adminUpdate(env, body, "UPDATE license_keys SET device_hash = NULL, activated_at = NULL WHERE key_hash = ?");
    }
    return json({ ok: false, error: "not_found" }, 404);
  },
};
