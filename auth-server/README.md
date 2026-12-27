# Kowsu authentication server

Free Cloudflare Worker + D1. One key = one device. Same device can
reactivate after deleting/reinstalling the app. A shared key on another
device is rejected.

## Deploy (one time, free)

```bash
npm install -g wrangler
wrangler login
cd auth-server
wrangler d1 create kowsu-auth
# paste the database_id into wrangler.toml
wrangler d1 execute kowsu-auth --remote --file=schema.sql
wrangler secret put ADMIN_TOKEN     # invent a long random password, keep it private
wrangler secret put TOKEN_SECRET    # invent another long random password
wrangler deploy
```

Deploy prints your URL, e.g. `https://kowsu-auth.<you>.workers.dev`.
Put that URL in the Build Manager workflow input `auth_url`
(or as repo variable `KOWSU_AUTH_URL`).

## Generate keys

```bash
curl -X POST https://kowsu-auth.<you>.workers.dev/admin/keys \
  -H "Authorization: Bearer YOUR_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"count": 5, "label": "batch-1"}'
```

Returns keys like `KOWSU-XXXX-XXXX-XXXX-XXXX`. Give one key per user/device.
Optional expiry: add `"days": 30`. No `days` = lifetime key.

Keys are stored only as SHA-256 hashes — if you lose a key, generate a new one.

## Manage keys

Revoke a key:
```bash
curl -X POST .../admin/revoke -H "Authorization: Bearer YOUR_ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{"key":"KOWSU-...."}'
```

Unbind (user changed phone, allow re-activation on a new device):
```bash
curl -X POST .../admin/unbind -H "Authorization: Bearer YOUR_ADMIN_TOKEN" \
  -H "Content-Type: application/json" -d '{"key":"KOWSU-...."}'
```
