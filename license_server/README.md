# FileGuard License Server 🔑

Issues and **revokes** license keys. Host it on your own server (Render/VPS).
Without it, keys made by `keygen.py` still work but can't be revoked.

## Setup

1. Copy your **private key** here (same one `keygen.py init` made):
   - either set env `PRIVATE_KEY_PEM` to the PEM text, **or**
   - put `license_private_key.pem` next to `server.py` (never commit it).
2. Set env vars:
   | Env | Meaning |
   |-----|---------|
   | `ADMIN_TOKEN` | secret for `/admin/*` endpoints (required) |
   | `PRIVATE_KEY_PEM` or `PRIVATE_KEY_FILE` | your Ed25519 private key |
   | `PAYMENT_WEBHOOK_SECRET` | (optional) for `/webhook/payment` |
3. Install & run:
   ```bash
   pip install -r requirements.txt
   python server.py
   ```

## Deploy on Render

- New **Web Service**, root `license_server/`
- Build: `pip install -r requirements.txt`
- Start: `gunicorn server:app`  (add `gunicorn` to requirements) or `python server.py`
- Set `ADMIN_TOKEN` and `PRIVATE_KEY_PEM` in Environment (paste the PEM text).

## Use

Create a key to sell:
```bash
curl -X POST https://your-server/admin/create \
  -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"customer":"Sok Dara","days":365,"features":["userbot","group"]}'
```

Revoke a key (refund / piracy / non-payment):
```bash
curl -X POST https://your-server/admin/revoke \
  -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"key_id":"5bf53675"}'
```

List all keys:
```bash
curl https://your-server/admin/list -H "X-Admin-Token: $ADMIN_TOKEN"
```

## Connect the product to it

In each customer's config (or Render env), set:
```
LICENSE_SERVER=https://your-server
```
The guard then phones home to `/validate/<key_id>`. If the key is revoked, the
guard drops to FREE mode. If the server is unreachable, it stays PRO (fail-open),
so a network blip never punishes a paying customer.

## Payment (next step)

`/webhook/payment` is a stub. Wire it to Stripe / ABA / Wing: on a verified
paid event, call `_sign_license(...)` and email the key to the buyer.
