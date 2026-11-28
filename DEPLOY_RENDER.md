# Deploy the Guard Userbot on Render 🚀

This runs your Telegram protection 24/7 in the cloud. Follow the steps in order.

> ⚠️ **Account-ban note:** running a userbot from a datacenter IP carries some
> risk that Telegram limits the account. Prefer a secondary account, or your
> home PC, for your main account.

---

## Step 1 — Generate your SESSION_STRING (on your PC, once)

The server has no terminal to type a login code, so we log in once locally and
produce a reusable session string.

```bash
python gen_session.py
```

Enter the code Telegram sends you (and your 2FA password if you have one). It
prints a long **SESSION_STRING**. Copy it somewhere safe for the next step.

> 🔒 That string = full access to your account. Never paste it in a chat or a
> public repo — only into Render's private Environment settings.

---

## Step 2 — Put the code on GitHub

Render deploys from a Git repo. From this project folder:

```bash
git add .
git commit -m "Telegram guard userbot"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

> ✅ `.gitignore` already excludes `.env*` and `*.session`, so your secrets are
> NOT uploaded. Good.

---

## Step 3 — Create the service on Render

1. Go to https://dashboard.render.com → **New** → **Blueprint**.
2. Connect your GitHub repo. Render reads `render.yaml` automatically and
   creates a **Web Service** named `telegram-fileguard`.
3. When prompted (or in the service's **Environment** tab), fill the secrets:

   | Key | Value |
   |-----|-------|
   | `API_ID` | from my.telegram.org |
   | `API_HASH` | from my.telegram.org |
   | `PHONE` | `+855...` |
   | `SESSION_STRING` | the string from Step 1 |
   | `VT_API_KEY` | (optional) VirusTotal key |

   The non-secret settings (`ON_DETECT`, `WATCH_GROUPS`, …) are already in
   `render.yaml` — change them there anytime.

4. Click **Create** / **Apply**. Render installs and starts it.

5. Open **Logs**. You should see:
   ```
   Health server listening on port 10000
   Userbot starting (action=delete_warn, watch_groups=true, ...)
   Logged in as <you> (id=...)
   Protecting your personal chats.
   ```
   🎉 It's live.

---

## Step 4 — Keep it awake (free plan only)

Render's **free** Web Service sleeps after ~15 min without inbound HTTP. While
asleep it can miss messages. Keep it awake with a free pinger:

1. Copy your service URL (e.g. `https://telegram-fileguard.onrender.com`).
2. Go to https://uptimerobot.com → add an **HTTP(s)** monitor to that URL,
   interval **5 minutes**.

> 💡 Prefer zero hassle? In `render.yaml` switch to a paid **Background Worker**
> (`type: worker`, `plan: starter`, remove `healthCheckPath`). It never sleeps
> and needs no pinger. The code runs unchanged.

---

## Updating later

Push to GitHub and Render auto-deploys (`autoDeploy: true`):

```bash
git add . && git commit -m "tweak" && git push
```

## Turning it off

In the Render dashboard: **Settings → Suspend** (or delete the service).

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `SESSION_STRING is empty` in logs | Set the `SESSION_STRING` env var (Step 1 & 3). |
| `invalid API key` / login fails | Re-check `API_ID` / `API_HASH`. |
| Service keeps restarting | Open Logs; a bad `SESSION_STRING` or wrong `API_ID` is the usual cause — regenerate with `gen_session.py`. |
| Files not deleted while asleep | Add the UptimeRobot pinger (Step 4) or use a paid Worker. |
