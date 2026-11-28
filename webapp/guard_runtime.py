"""Multi-tenant guard runtime.

Runs one Telethon client per customer, all on the same asyncio loop as the web
app. Each client watches that customer's incoming messages and removes dangerous
files/links using the shared scanner (rules + magic bytes + archives + docscan +
VirusTotal + phishing links).

All tenants are authorized via ONE seller API_ID/API_HASH (that is the Telegram
"app" identity; it can host many different user accounts).
"""

from __future__ import annotations

import logging
import os
import sys

# Make the core modules (in the repo root) importable when run from root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from telethon import TelegramClient, events
from telethon.sessions import StringSession

import links
import scanner

log = logging.getLogger("guard_runtime")

API_ID = int(os.getenv("API_ID", "0") or "0")
API_HASH = os.getenv("API_HASH", "").strip()
CHECK_LINKS = os.getenv("CHECK_LINKS", "true").strip().lower() in {"1", "true", "yes"}
# Cap concurrent tenants so a small host (e.g. Render free 512MB) can't be
# OOM-crashed. Raise it on a bigger server / VPS.
MAX_TENANTS = int(os.getenv("MAX_TENANTS", "25"))
SCAN_CFG = scanner.ScanConfig.from_env()


class CapacityError(Exception):
    pass

WARN = ("🛡️ ខ្លឹមសារគ្រោះថ្នាក់ត្រូវបានលុបដោយស្វ័យប្រវត្តិ។\n"
        "ឈ្មោះ៖ {name}\nមូលហេតុ៖ {reason}\n"
        "⚠️ កុំ download ឬចុចវា — account អ្នកផ្ញើប្រហែលត្រូវបានគេ hack។")


def _attach(client: TelegramClient) -> None:
    @client.on(events.NewMessage(incoming=True))
    async def _on(event):
        msg = event.message
        if msg is None:
            return
        reason = ""
        name = "(message)"
        blocked = False

        if msg.document is not None and not msg.sticker:
            doc = msg.document
            filename = None
            for attr in getattr(doc, "attributes", []) or []:
                if attr.__class__.__name__ == "DocumentAttributeFilename":
                    filename = attr.file_name
            mime = getattr(doc, "mime_type", None)
            name = filename or "(no name)"
            size = getattr(msg.file, "size", 0) or 0

            async def _loader():
                return await client.download_media(msg, file=bytes)

            async def _head():
                async for ch in client.iter_download(msg, request_size=4096, limit=1):
                    return bytes(ch[:64])
                return b""

            verdict = await scanner.scan_file(filename, mime, size, _loader,
                                              SCAN_CFG, head_loader=_head)
            if verdict.block:
                reason, blocked = verdict.reason, True

        if not blocked and CHECK_LINKS and msg.message:
            lb, lr, _ = await links.scan_text_async(msg.message)
            if lb:
                reason, name, blocked = lr, "(link)", True

        if not blocked:
            return

        try:
            await client.delete_messages(event.chat_id, [msg.id], revoke=True)
        except Exception as e:  # noqa: BLE001
            log.warning("delete failed: %s", e)
        if event.is_private:
            try:
                await client.send_message(event.chat_id, WARN.format(name=name, reason=reason))
            except Exception:  # noqa: BLE001
                pass
        log.warning("BLOCKED name=%r reason=%r chat=%s", name, reason, event.chat_id)


class TenantManager:
    def __init__(self) -> None:
        self._clients: dict[int, TelegramClient] = {}

    def is_running(self, user_id: int) -> bool:
        c = self._clients.get(user_id)
        return bool(c and c.is_connected())

    async def start(self, user_id: int, session_string: str) -> bool:
        if self.is_running(user_id):
            return True
        if self.count() >= MAX_TENANTS:
            raise CapacityError(f"platform is full ({MAX_TENANTS} max)")
        client = TelegramClient(StringSession(session_string), API_ID, API_HASH)
        _attach(client)
        await client.connect()
        if not await client.is_user_authorized():
            await client.disconnect()
            log.warning("tenant %s not authorized", user_id)
            return False
        self._clients[user_id] = client
        log.info("tenant %s guard started", user_id)
        return True

    async def stop(self, user_id: int) -> None:
        c = self._clients.pop(user_id, None)
        if c:
            try:
                await c.disconnect()
            except Exception:  # noqa: BLE001
                pass
            log.info("tenant %s guard stopped", user_id)

    def count(self) -> int:
        return sum(1 for c in self._clients.values() if c.is_connected())
