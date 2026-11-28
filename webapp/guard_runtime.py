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

import asyncio

from telethon import TelegramClient, events
from telethon.errors import FloodWaitError
from telethon.sessions import StringSession

import links
import scanner
from . import storage as _storage

log = logging.getLogger("guard_runtime")

API_ID = int(os.getenv("API_ID", "0") or "0")
API_HASH = os.getenv("API_HASH", "").strip()


def _parse_pool() -> list[tuple[int, str]]:
    """Read API_POOL='id:hash,id:hash' — lets us spread customer logins across
    several Telegram apps so no single API_ID carries everyone (anti-flag).
    Falls back to the single API_ID/API_HASH when API_POOL is unset."""
    pool: list[tuple[int, str]] = []
    for part in os.getenv("API_POOL", "").split(","):
        part = part.strip()
        if ":" not in part:
            continue
        sid, shash = part.split(":", 1)
        try:
            pool.append((int(sid.strip()), shash.strip()))
        except ValueError:
            continue
    if not pool and API_ID and API_HASH:
        pool.append((API_ID, API_HASH))
    return pool


API_POOL = _parse_pool()


def api_hash_for(api_id: int | None) -> str:
    """Hash that pairs with a given api_id (fallback to the single API_HASH)."""
    for aid, ah in API_POOL:
        if aid == api_id:
            return ah
    return API_HASH


CHECK_LINKS = os.getenv("CHECK_LINKS", "true").strip().lower() in {"1", "true", "yes"}
MAX_TENANTS = int(os.getenv("MAX_TENANTS", "25"))
TENANT_DL_CONCURRENCY = int(os.getenv("TENANT_DL_CONCURRENCY", "1"))
SCAN_CFG = scanner.ScanConfig.from_env()

OWNER_ID = int(os.getenv("OWNER_ID", "0") or "0")
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()


class CapacityError(Exception):
    pass

WARN = ("🛡️ ខ្លឹមសារគ្រោះថ្នាក់ត្រូវបានលុបដោយស្វ័យប្រវត្តិ។\n"
        "ឈ្មោះ៖ {name}\nមូលហេតុ៖ {reason}\n"
        "⚠️ កុំ download ឬចុចវា — account អ្នកផ្ញើប្រហែលត្រូវបានគេ hack។")


async def _notify_owner(uid: int, name: str, reason: str, layer: str) -> None:
    """Send a Telegram alert to the owner when a file/link is blocked."""
    if not BOT_TOKEN or not OWNER_ID:
        return
    try:
        import httpx
        text = (f"🚨 <b>FileGuard Blocked</b>\n"
                f"👤 Tenant: <code>{uid}</code>\n"
                f"📄 File: <code>{name}</code>\n"
                f"🔍 Layer: <code>{layer}</code>\n"
                f"⚠️ {reason[:300]}")
        async with httpx.AsyncClient(timeout=5) as c:
            await c.post(
                f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
                json={"chat_id": OWNER_ID, "text": text, "parse_mode": "HTML"},
            )
    except Exception:  # noqa: BLE001
        pass


def _attach(client: TelegramClient, sem: asyncio.Semaphore, uid: int) -> None:
    # Downloads are serialized via `sem` (TENANT_DL_CONCURRENCY).
    # scan tasks run concurrently — only the actual iter_download/download_media
    # calls are mutually exclusive via the semaphore, which is enough to prevent
    # Telethon concurrent-download conflicts without serializing everything.

    async def _scan_doc(msg):
        """Scan a document message. Returns (verdict, name). verdict is None if not a doc."""
        if msg.document is None or getattr(msg, "sticker", None):
            return None, "(no doc)"
        doc = msg.document
        filename = None
        for attr in getattr(doc, "attributes", []) or []:
            if attr.__class__.__name__ == "DocumentAttributeFilename":
                filename = attr.file_name
        mime = getattr(doc, "mime_type", None)
        name = filename or "(no name)"
        size = getattr(msg.file, "size", 0) or 0

        async def _loader():
            async with sem:
                return await client.download_media(msg, file=bytes)

        async def _head():
            async with sem:
                chunks: list[bytes] = []
                total = 0
                async for ch in client.iter_download(msg, request_size=65536):
                    chunks.append(bytes(ch))
                    total += len(chunks[-1])
                    if total >= 1024 * 1024:
                        break
                return b"".join(chunks)[:1024 * 1024]

        mb = round(size / 1024 / 1024, 1) if size else "?"
        log.info("scan start uid=%s name=%r size=%sMB", uid, name, mb)
        verdict = await scanner.scan_file(filename, mime, size, _loader,
                                          SCAN_CFG, head_loader=_head)
        log.info("scan done  uid=%s name=%r layer=%s block=%s", uid, name, verdict.layer, verdict.block)
        return verdict, name

    def _make_task(coro, label: str):
        """Create a task and log any unhandled exception so scans never fail silently."""
        async def _guarded():
            try:
                await asyncio.wait_for(coro, timeout=120)  # 2-min hard cap per file
            except asyncio.TimeoutError:
                log.error("scan TIMEOUT uid=%s label=%s — file skipped", uid, label)
            except Exception as e:  # noqa: BLE001
                log.error("scan FAILED uid=%s label=%s: %s", uid, label, e)
        asyncio.create_task(_guarded())

    @client.on(events.NewMessage(incoming=True))
    async def _on(event):
        _make_task(_handle_incoming(event), "incoming")

    async def _handle_incoming(event):
        msg = event.message
        if msg is None:
            return
        reason = ""
        name = "(message)"
        blocked = False

        if msg.document is not None and not msg.sticker:
            verdict, name = await _scan_doc(msg)
            if verdict.block:
                reason, blocked = verdict.reason, True
            elif verdict.layer == "archive-warn":
                # Uninspectable archive (RAR/ACE) — warn but keep the file.
                if event.is_private:
                    try:
                        await client.send_message(
                            event.chat_id,
                            f"⚠️ ឯកសារ '{name}' ជា archive ដែល scan ខាងក្នុងមិនបាន។\n"
                            f"🔐 Download **តែបើអ្នកជឿជាក់** អ្នកផ្ញើ!\n"
                            f"FileGuard មិនអាចផ្ទៀងផ្ទាត់ content ខាងក្នុងបាន។"
                        )
                    except Exception:  # noqa: BLE001
                        pass
                log.info("WARNED (kept) name=%r chat=%s", name, event.chat_id)
                return

        # ---- Photo scan: magic bytes only (catches executables disguised as images) ----
        # YARA intentionally skipped — steganography rules produce false positives on JPEG/PNG.
        if not blocked and getattr(msg, "photo", None) is not None and event.is_private:
            try:
                head_bytes = b""
                async with sem:  # same semaphore as doc downloads — prevents concurrent iter_download
                    async for _ch in client.iter_download(msg, request_size=65536):
                        head_bytes = bytes(_ch)[:64]
                        break
                if head_bytes:
                    import archives as _arch2
                    label = _arch2.executable_label(head_bytes)
                    if label:
                        reason = f"Photo ជា executable លាក់ — {label}"
                        name, blocked = "(photo)", True
            except Exception:  # noqa: BLE001
                pass

        if not blocked and CHECK_LINKS and msg.message:
            lb, lr, _ = await links.scan_text_async(msg.message)
            if lb:
                reason, name, blocked = lr, "(link)", True
            elif lr.startswith("suspicious link:") and event.is_private:
                # Score=2: suspicious but not certain — warn without deleting
                try:
                    await client.send_message(
                        event.chat_id,
                        f"⚠️ Link គួរសង្ស័យ — កុំ click បើអ្នកមិនស្គាល់!\n{lr}"
                    )
                except Exception:  # noqa: BLE001
                    pass

        if not blocked:
            return

        deleted = False
        for _attempt in range(3):
            try:
                await client.delete_messages(event.chat_id, [msg.id], revoke=True)
                deleted = True
                break
            except FloodWaitError as e:
                log.warning("delete FloodWait %ss — retrying", e.seconds)
                await asyncio.sleep(min(e.seconds + 1, 30))
            except Exception as e:  # noqa: BLE001
                log.warning("delete failed: %s", e)
                break
        if event.is_private:
            try:
                if deleted:
                    await client.send_message(event.chat_id, WARN.format(name=name, reason=reason))
                else:
                    await client.send_message(
                        event.chat_id,
                        f"⚠️ FileGuard រកឃើញ file គ្រោះថ្នាក់ ប៉ុន្តែ**លុបមិនបាន**!\n"
                        f"ឈ្មោះ៖ {name}\nមូលហេតុ៖ {reason}\n"
                        f"⛔ **កុំ download** ឬ open file នេះ!"
                    )
            except Exception:  # noqa: BLE001
                pass
        log.warning("BLOCKED name=%r reason=%r chat=%s", name, reason, event.chat_id)
        asyncio.create_task(_notify_owner(uid, name, reason, "guard"))
        asyncio.get_running_loop().run_in_executor(None, _storage.log_scan_event, uid, name, reason, "guard")

    @client.on(events.NewMessage(outgoing=True))
    async def _on_out(event):
        _make_task(_handle_outgoing(event), "outgoing")

    async def _handle_outgoing(event):
        """Scan files sent FROM the protected account (hacked-account scenario)."""
        msg = event.message
        if msg is None or msg.document is None or getattr(msg, "sticker", None):
            return

        verdict, name = await _scan_doc(msg)
        if not verdict.block:
            return

        reason = verdict.reason
        deleted = False
        for _attempt in range(3):
            try:
                await client.delete_messages(event.chat_id, [msg.id], revoke=True)
                deleted = True
                break
            except FloodWaitError as e:
                log.warning("outgoing delete FloodWait %ss — retrying", e.seconds)
                await asyncio.sleep(min(e.seconds + 1, 30))
            except Exception as e:  # noqa: BLE001
                log.warning("outgoing delete failed: %s", e)
                break

        status_line = ("✅ FileGuard លុបចោលស្វ័យប្រវត្តិហើយ"
                       if deleted else
                       "❌ លុបមិនបានទេ — ពិនិត្យ + លុបដៃជាបន្ទាន់!")
        try:
            await client.send_message(
                "me",
                f"🚨 <b>FileGuard — Outgoing Threat Detected!</b>\n\n"
                f"📄 ឈ្មោះ: <code>{name}</code>\n"
                f"⚠️ មូលហេតុ: {reason}\n\n"
                f"{status_line}\n\n"
                f"⛔ <b>Account អ្នកប្រហែលត្រូវបាន hack!</b>\n"
                f"→ ប្ដូរ password + 2FA ភ្លាម\n"
                f"→ Revoke sessions: <b>Settings › Privacy › Active Sessions</b>",
            )
        except Exception:  # noqa: BLE001
            pass

        log.warning("OUTGOING-BLOCKED uid=%s name=%r reason=%r chat=%s",
                    uid, name, reason, event.chat_id)
        asyncio.create_task(_notify_owner(uid, name, reason, "outgoing-guard"))
        asyncio.get_running_loop().run_in_executor(None, _storage.log_scan_event, uid, name, reason, "outgoing-guard")


class TenantManager:
    def __init__(self) -> None:
        self._clients: dict[int, TelegramClient] = {}
        self._api: dict[int, int] = {}  # user_id -> api_id in use
        self._sems: dict[int, "asyncio.Semaphore"] = {}  # user_id -> download sem

    def is_running(self, user_id: int) -> bool:
        c = self._clients.get(user_id)
        return bool(c and c.is_connected())

    def pick_api(self) -> tuple[int, str]:
        """Choose the least-loaded API from the pool for a NEW login."""
        if not API_POOL:
            raise RuntimeError("no API_ID/API_HASH or API_POOL configured")
        counts = {aid: 0 for aid, _ in API_POOL}
        for aid in self._api.values():
            if aid in counts:
                counts[aid] += 1
        aid = min(API_POOL, key=lambda p: counts.get(p[0], 0))[0]
        return aid, api_hash_for(aid)

    async def start(self, user_id: int, session_string: str,
                    api_id: int | None = None, api_hash: str = "") -> bool:
        if self.is_running(user_id):
            return True
        if self.count() >= MAX_TENANTS:
            raise CapacityError(f"platform is full ({MAX_TENANTS} max)")
        try:
            t = _storage.get_tenant(user_id)
            if t and t.get("blocked"):
                log.warning("tenant %s is blocked — refusing to start", user_id)
                return False
        except Exception:
            pass
        # Default to the single API for legacy tenants (api_id is NULL in old rows).
        aid = api_id or API_ID
        ahash = api_hash or api_hash_for(aid) or API_HASH
        client = TelegramClient(StringSession(session_string), aid, ahash)
        sem = asyncio.Semaphore(TENANT_DL_CONCURRENCY)
        self._sems[user_id] = sem
        _attach(client, sem, user_id)
        await client.connect()
        if not await client.is_user_authorized():
            await client.disconnect()
            log.warning("tenant %s not authorized", user_id)
            return False
        self._clients[user_id] = client
        self._api[user_id] = aid
        log.info("tenant %s guard started (api_id=%s)", user_id, aid)
        return True

    async def stop(self, user_id: int) -> None:
        self._api.pop(user_id, None)
        self._sems.pop(user_id, None)
        c = self._clients.pop(user_id, None)
        if c:
            try:
                await c.disconnect()
            except Exception:  # noqa: BLE001
                pass
            log.info("tenant %s guard stopped", user_id)

    def count(self) -> int:
        return sum(1 for c in self._clients.values() if c.is_connected())
