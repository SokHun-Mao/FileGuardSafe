"""Generate a Telethon SESSION_STRING (run this ONCE on your own PC).

It logs you in interactively (phone -> code -> optional 2FA password) and prints
a session string. Copy that string into the SESSION_STRING environment variable
on Render so the server can run without an interactive login.

Run:  python gen_session.py

SECURITY: the printed string is as powerful as your account login. Never paste
it into a chat, a public repo, or anywhere untrusted — only into Render's
private "Environment" settings.
"""

from __future__ import annotations

import asyncio
import os

from dotenv import load_dotenv
from telethon import TelegramClient
from telethon.sessions import StringSession

load_dotenv(".env.userbot")
load_dotenv()

API_ID = int(os.getenv("API_ID", "0") or "0")
API_HASH = os.getenv("API_HASH", "").strip()
PHONE = os.getenv("PHONE", "").strip()


async def main() -> None:
    if not API_ID or not API_HASH:
        raise SystemExit("Set API_ID and API_HASH in .env.userbot first.")

    # StringSession() with NO argument = a brand-new, dedicated login with its
    # own auth key. This must be used ONLY on the server (Render). Do not also
    # run userbot.py locally with the same session, or Telegram will invalidate
    # the key (AuthKeyDuplicatedError).
    async with TelegramClient(StringSession(), API_ID, API_HASH) as client:
        await client.start(phone=PHONE or None)
        me = await client.get_me()
        string = client.session.save()
        out_path = os.path.abspath("session_string.txt")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(string)
        print("\n" + "=" * 70)
        print(f"Logged in as: {me.first_name} (id={me.id})")
        print("=" * 70)
        print(f"\n[OK] Saved to file: {out_path}\n")
        print("Your SESSION_STRING (copy the whole line below):\n")
        print(string)
        print("\n" + "=" * 70)
        print("Paste it into Render -> Environment -> SESSION_STRING")
        print("Use it ONLY on Render. Do NOT run userbot.py locally with it.\n")


if __name__ == "__main__":
    asyncio.run(main())
