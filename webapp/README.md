# FileGuard — Managed Platform + Telegram Mini App 🛡️

Lets **phone-only customers** protect their Telegram account 24/7 with no PC and
no technical setup. They open a Mini App inside Telegram, enter their phone +
login code, and their guard runs on your server.

```
Customer (Telegram) → Mini App → phone → code → ✅ protected 24/7
```

One seller `API_ID/API_HASH` hosts many customer accounts. Sessions are stored
**encrypted** (Fernet/AES).

## 1. Create the bot + Mini App (BotFather)

1. `/newbot` → get the **BOT_TOKEN**.
2. `/newapp` (or Bot Settings → **Menu Button** / **Web App**) → set the Mini App
   URL to your deployed site, e.g. `https://fileguard-app.onrender.com/`.
3. Customers open it from the bot's menu button.

## 2. Environment variables

| Env | Meaning |
|-----|---------|
| `API_ID`, `API_HASH` | seller's app creds (my.telegram.org) |
| `BOT_TOKEN` | the Mini App's bot token (verifies initData) |
| `FERNET_KEY` | session encryption key (generate below) |
| `VT_SCAN`, `VT_API_KEY` | optional VirusTotal for all tenants |
| `ON_DETECT`, `WATCH_GROUPS`, ... | same scanner knobs as the single-user tool |

Generate the encryption key once:
```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

## 3. Run

```bash
pip install -r webapp/requirements.txt
python -m uvicorn webapp.app:app --host 0.0.0.0 --port 8000
```
Open `http://localhost:8000/` (inside Telegram for a real login).

## 4. Deploy on Render

- New **Web Service**, repo root (NOT a subdir — it imports the core scanner).
- Build: `pip install -r webapp/requirements.txt`
- Start: `python -m uvicorn webapp.app:app --host 0.0.0.0 --port $PORT`
- Set env: `API_ID API_HASH BOT_TOKEN FERNET_KEY` (+ VT_* optional).
- Point the BotFather Mini App URL at the service URL.

> Keep the service awake (UptimeRobot) so tenants stay protected.

## Security & responsibility

- Customer sessions = full account access. They are encrypted at rest; the
  `FERNET_KEY` lives only in env, never in the DB.
- You are hosting other people's accounts — have a clear Terms/Privacy page and
  only run this for customers who opted in.
- Telegram may rate-limit many logins from one API_ID/datacenter IP. Start small.

## Capacity

Each tenant is one Telethon client in one process. A 512MB host handles a
handful; scale with more memory / multiple workers / sharding as you grow.

## API (used by the Mini App)

| Endpoint | Body | Does |
|----------|------|------|
| `POST /api/send_code` | `{phone}` | sends the login code |
| `POST /api/sign_in` | `{phone, code, password?}` | creates session, starts guard |
| `GET /api/status` | `?init_data=` | protection on/off |
| `POST /api/start` / `/api/stop` | — | resume / pause |

All calls carry Telegram `init_data`, which the server verifies with `BOT_TOKEN`.
