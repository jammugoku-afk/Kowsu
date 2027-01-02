# Kowsu authentication server

Free Cloudflare Worker + D1. One key = one device. Same device can
reactivate after deleting/reinstalling the app. A shared key on another
device is rejected.

## Hardening (v2)

- **Keys are exactly the label typed** (unchanged): type a label in the
  dashboard and that label is the key. Optional strong random keys
  (`LABEL-XXXX-XXXX-XXXX`, ~60 bits) are available via a dashboard toggle
  that is OFF by default (`"strong_key": true` in the API). Existing keys,
  including strong keys created earlier, keep working.
- **Peppered key hashes**: keys stored as HMAC(TOKEN_SECRET, key). Old
  plain-SHA-256 rows verify once and are upgraded in place.
- **Rate limiting**: per-IP / per-device / per-key exponential lockout on
  activation and admin login (5 failures -> 60s, doubling to 1h).
- **Generic errors**: every activation failure returns the same
  `activation_failed`, so responses cannot be used to probe whether a key
  exists, is revoked, expired, or bound elsewhere.
- **Short-lived tokens**: signed token, app-bound, 48h offline grace
  (override with `OFFLINE_GRACE_HOURS` var, 1-168). Revocation takes effect
  at the next online check, at most 48h later offline.
- **Device signature**: new manager builds sign a single-use server nonce
  with an Android Keystore EC key; the public key is bound per key+app.
  Unsigned legacy/injector clients still work until you set
  `REQUIRE_SIGNATURE=1` (do that only after everyone is on new builds).
- **Signing-cert allowlist**: set `ALLOWED_SIGNING_HASHES` (comma-separated
  SHA-256 cert hashes, lowercase hex) to enforce; unset = audit-log only.
  Check `POST /admin/audit` for `signing_cert_seen` entries to learn hashes.
- **Audit log**: activations, failures, lockouts, admin actions, risk
  signals in `auth_audit` (read via `POST /admin/audit`).
- Dashboard: CSP + security headers, admin token in sessionStorage only,
  15-minute idle auto-clear, label HTML-escaping.

Honest limit: a skilled reverse engineer can patch the local gate out of an
APK. This hardening makes guessing, sharing, replay and casual cracking
hard, and keeps server-side revocation effective.

## Deploy / redeploy

```bash
cd auth-server
git pull
npx wrangler deploy
```

No manual DB migration needed: new tables are created lazily by the Worker.
Secrets stay as before (`ADMIN_TOKEN`, `TOKEN_SECRET` — do not rotate
`TOKEN_SECRET` casually: peppered key hashes depend on it; rotating it
would invalidate v2 key hashes).

Rollback: redeploy the previous `src/index.js` from git history. Keys created
while v2 was live are peppered-hash only, so rolling back makes those new
keys unverifiable — prefer fixing forward.

## Generate keys

Dashboard: `https://kowsu-auth.<you>.workers.dev/admin`

```bash
curl -X POST https://kowsu-auth.<you>.workers.dev/admin/keys \
  -H "Authorization: Bearer <ADMIN_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"label": "RAVI"}'
```

Returns `{"ok":true,"keys":["RAVI"]}` — the key is exactly the label.
Give one key per user/device. Optional expiry: add `"days": 30`.
No `days` = lifetime key. Optional strong random keys instead:
add `"strong_key": true` (and `"count": 5` for a batch).

## Manage keys

Revoke / unbind / audit:

```bash
curl -X POST .../admin/revoke  -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" -d '{"key":"RAVI"}'
curl -X POST .../admin/unbind  -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" -d '{"key":"RAVI"}'
curl -X POST .../admin/audit   -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" -d '{}'
```

Tests: `node test/auth.test.mjs`
