# Telegram Guard Bot 🛡️

A Telegram bot that protects a group: when someone sends a dangerous file
(executable, script, APK, disguised malware, etc.), the bot **deletes the
message automatically** and optionally **warns / mutes / bans** the sender.

> ការពារ group ពេលមានគេ send file hack / file គ្រោះថ្នាក់ — bot លុបចោលភ្លាម។

## What it blocks

- Windows executables & installers: `.exe .msi .scr .bat .cmd .ps1 .vbs .com .cpl .dll .lnk .reg …`
- Scripts & bytecode: `.js .jar .py .sh .pl .rb …`
- Mobile packages: `.apk .xapk .ipa`
- macOS: `.app .dmg .pkg .command`
- Macro-enabled Office: `.docm .xlsm .pptm …`
- Disk images used to smuggle payloads: `.iso .img .vhd …`
- **Disguised double-extensions** like `invoice.pdf.exe`, `photo.jpg .scr`
- Files whose **MIME type** is executable even when the name looks safe

### Extra protection layers

- **Inside archives** — opens `.zip` / `.tar(.gz/.bz2/.xz)` and blocks them if
  they contain a dangerous file; guards against zip bombs. `.rar`/`.7z` can't
  be read by the standard library (blocked only if `KEEP_ARCHIVES=false`).
- **VirusTotal** (optional) — real content scan by 70+ antivirus engines.
  This catches **renamed, unknown, or brand-new malware** that the
  name/extension rules miss. Free key: https://www.virustotal.com/gui/my-apikey
  → set `VT_SCAN=true` and `VT_API_KEY=...`. Scans by hash (nothing uploaded)
  unless `VT_UPLOAD_UNKNOWN=true`.
- **Phishing links** — scans message text & captions for malicious links:
  raw-IP links, lookalike/brand-impersonation domains, high-risk TLDs
  (`.tk .xyz .top …`), URL shorteners, embedded credentials, bait keywords.

> ⚠️ No tool is 100%. These layers greatly raise the catch rate, but always
> combine them with the golden rule: don't open unexpected files or links,
> even from friends (their account may be hacked).

## Setup

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy the token.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Configure:
   ```bash
   cp .env.example .env
   # edit .env and paste your BOT_TOKEN
   ```
4. Run:
   ```bash
   python bot.py
   ```
5. Add the bot to your group and make it an **admin** with:
   - **Delete messages** (required)
   - **Ban users** (only if you use `ON_DETECT=mute` or `ban`)

## Configuration (`.env`)

| Key | Meaning |
|-----|---------|
| `BOT_TOKEN` | Token from @BotFather (required) |
| `ON_DETECT` | `none` / `warn` / `mute` / `ban` — what to do to the sender |
| `MUTE_MINUTES` | Mute duration when `ON_DETECT=mute` |
| `ADMIN_IDS` | Comma-separated user IDs allowed to run `/status` |
| `LOG_CHAT_ID` | Optional chat/channel ID to receive alerts |
| `MAX_INSPECT_MB` | Skip inspecting files larger than this (0 = no limit) |

## Commands

- `/start` — activation message
- `/help` — what the bot does
- `/status` — current config (admins only)

## Notes

- To disable Telegram group privacy mode so the bot sees all messages:
  in @BotFather → your bot → **Bot Settings → Group Privacy → Turn off**.
- Group admins' own uploads are still inspected; privileged users in
  `ADMIN_IDS` are exempt from mute/ban (their files are still deleted).

## Test the rules without a bot

```bash
python test_rules.py
```
