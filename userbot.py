"""Telegram USERBOT — personal DM protection.

Runs on YOUR OWN Telegram account and auto-deletes dangerous files
(executables, scripts, malware) that arrive in your private chats — even
when a hacked friend's account is used to send them.

Security principle: the SENDER IS NOT TRUSTED. A compromised account looks
exactly like your real friend, so every incoming file is inspected the same
way regardless of who sent it.

Setup:
  1. Get API_ID / API_HASH from https://my.telegram.org
  2. cp .env.userbot.example .env.userbot   (and fill it in)
  3. pip install -r requirements.txt
  4. python userbot.py   (first run asks for the login code Telegram sends you)

WARNING: automating your own account carries a risk of Telegram limiting it.
Use responsibly, on your own account only. Do not spam or auto-message others.
"""

from __future__ import annotations

import logging
import asyncio
import os

from dotenv import load_dotenv
from telethon import TelegramClient, events
from telethon.sessions import StringSession
from telethon.tl.types import (
    DocumentAttributeFilename,
    User,
)

import licensing
import links
import rules
import scanner

load_dotenv(".env.userbot")
load_dotenv()  # fall back to .env if present

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("telethon").setLevel(logging.WARNING)
log = logging.getLogger("userbot")

API_ID = int(os.getenv("API_ID", "0") or "0")
API_HASH = os.getenv("API_HASH", "").strip()
PHONE = os.getenv("PHONE", "").strip()
ON_DETECT = os.getenv("ON_DETECT", "delete_warn").strip().lower()
WATCH_GROUPS = os.getenv("WATCH_GROUPS", "true").strip().lower() in {"1", "true", "yes"}
KEEP_ARCHIVES = os.getenv("KEEP_ARCHIVES", "true").strip().lower() in {"1", "true", "yes"}
GROUP_NO_ADMIN_ACTION = os.getenv("GROUP_NO_ADMIN_ACTION", "both").strip().lower()

if GROUP_NO_ADMIN_ACTION not in {"warn", "notify", "both", "none"}:
    GROUP_NO_ADMIN_ACTION = "both"

CHECK_LINKS = os.getenv("CHECK_LINKS", "true").strip().lower() in {"1", "true", "yes"}
SCAN_CFG = scanner.ScanConfig.from_env()

# Zero Trust: we never trust the sender's identity. Every file is inspected the
# same way, because any account (even a teacher's or friend's) can be hacked.

VALID = {"delete", "delete_warn", "delete_block"}
if ON_DETECT not in VALID:
    log.warning("ON_DETECT=%r invalid, using 'delete_warn'", ON_DETECT)
    ON_DETECT = "delete_warn"

SESSION_NAME = "guard_userbot"
# On a server (e.g. Render) there is no terminal to type the login code, so we
# use a pre-generated session string from the SESSION_STRING env var instead of
# the local .session file. Generate it once locally with: python gen_session.py
SESSION_STRING = os.getenv("SESSION_STRING", "").strip()


def _build_session():
    return StringSession(SESSION_STRING) if SESSION_STRING else SESSION_NAME


def _start_health_server() -> None:
    """Tiny HTTP server so Render's Web Service has a port to bind / health-check.
    Only starts when PORT is set (Render sets it automatically)."""
    port = os.getenv("PORT")
    if not port:
        return
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "25")
            self.end_headers()
            self.wfile.write(b"Guard userbot is running.")

        def do_HEAD(self):
            # UptimeRobot uses HEAD by default — answer it with 200.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()

        def log_message(self, *args):  # silence access logs
            pass

    try:
        srv = HTTPServer(("0.0.0.0", int(port)), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        log.info("Health server listening on port %s", port)
    except Exception as e:  # noqa: BLE001
        log.warning("Health server could not start: %s", e)


def _filename_from_message(message) -> str | None:
    """Pull a filename from a Telethon message's document, if any."""
    if message.file and message.file.name:
        return message.file.name
    doc = getattr(message, "document", None)
    if doc is not None:
        for attr in getattr(doc, "attributes", []) or []:
            if isinstance(attr, DocumentAttributeFilename):
                return attr.file_name
    return None


def _mime_from_message(message) -> str | None:
    if message.file and message.file.mime_type:
        return message.file.mime_type
    doc = getattr(message, "document", None)
    return getattr(doc, "mime_type", None) if doc else None


async def _group_fallback(client, event, safe_name, reason, sender_desc) -> None:
    """When you cannot delete in a group (not an admin), warn instead."""
    if GROUP_NO_ADMIN_ACTION in {"warn", "both"}:
        try:
            await event.reply(
                "⚠️ <b>ឯកសារគ្រោះថ្នាក់ — កុំបើក ឬ download!</b>\n"
                f"ឈ្មោះ៖ <code>{safe_name}</code>\n"
                f"មូលហេតុ៖ {reason}\n"
                "Account អ្នកផ្ញើប្រហែលត្រូវបានគេ hack។ សូម admin លុបវាចេញ។",
                parse_mode="html",
            )
        except Exception as e:
            log.warning("Could not post group warning: %s", e)

    if GROUP_NO_ADMIN_ACTION in {"notify", "both"}:
        try:
            title = getattr(event.chat, "title", None) or str(event.chat_id)
            await client.send_message(
                "me",  # your own Saved Messages
                f"🔔 ឃើញឯកសារគ្រោះថ្នាក់ក្នុងក្រុម៖ {title}\n"
                f"ឈ្មោះ៖ {safe_name}\nមូលហេតុ៖ {reason}\nពី៖ {sender_desc}\n"
                "អ្នកមិនមែន admin ក្នុងក្រុមនោះ ដូច្នេះវាមិនត្រូវបានលុបស្វ័យប្រវត្តិទេ។",
            )
        except Exception as e:
            log.warning("Could not alert Saved Messages: %s", e)


async def _handle(client: TelegramClient, event) -> None:
    message = event.message
    if message is None:
        return

    reason = ""
    detail = ""
    safe_name = "(message)"
    what = "file"

    # Identify the sender for logging only — the decision never depends on it.
    try:
        sender = await event.get_sender()
    except Exception:
        sender = None
    sender_desc = "unknown"
    if isinstance(sender, User):
        uname = f"@{sender.username}" if sender.username else ""
        name = " ".join(filter(None, [sender.first_name, sender.last_name])) or "?"
        sender_desc = f"{name} {uname} (id={sender.id})".strip()

    blocked = False

    # Any arbitrary/dangerous file on Telegram (.exe .apk .zip ...) arrives as a
    # DOCUMENT. We scan documents and skip only stickers (Telegram-validated,
    # cannot carry an executable) and photos (not documents at all). We do NOT
    # skip video/audio-attributed documents, because those attributes are set by
    # the sender's client and could be faked to disguise a real executable.
    if message.document is not None and not message.sticker:
        # ---- File: run the full multi-layer scanner ----
        # Zero Trust: identity is ignored; every file is scanned the same way.
        filename = _filename_from_message(message)
        mime = _mime_from_message(message)
        safe_name = filename or "(no name)"
        size = getattr(message.file, "size", 0) or 0

        async def _loader():
            return await client.download_media(message, file=bytes)

        async def _head_loader():
            # Stream up to 1 MB — used for magic bytes (first 64 B) AND for
            # YARA partial scan on files too large to fully download.
            chunks: list[bytes] = []
            total = 0
            async for chunk in client.iter_download(message, request_size=65536):
                chunks.append(bytes(chunk))
                total += len(chunks[-1])
                if total >= 1024 * 1024:
                    break
            return b"".join(chunks)[:1024 * 1024]

        verdict = await scanner.scan_file(
            filename, mime, size, _loader, SCAN_CFG, head_loader=_head_loader
        )
        if verdict.block:
            reason, detail, what = verdict.reason, verdict.detail, f"file ({verdict.layer})"
            blocked = True
        elif verdict.layer == "archive-warn":
            # RAR/ACE we cannot inspect — warn but keep (block_uninspectable=false).
            try:
                await client.send_message(
                    event.chat_id,
                    f"⚠️ ឯកសារ '{safe_name}' ជា RAR/archive ដែល scan ខាងក្នុងមិនបាន\n"
                    f"(server មិន support RAR inspection)។\n"
                    f"🔐 Download **តែបើអ្នកជឿជាក់** អ្នកផ្ញើ!"
                )
            except Exception:  # noqa: BLE001
                pass
            return

    # ---- Photo scan: check magic bytes of received photos ----
    # Telegram compresses photos server-side, but we still verify they are
    # genuine images and run YARA on the first bytes for steganographic payloads.
    if not blocked and message.photo is not None:
        _PHOTO_MAGIC = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"WEBP")
        try:
            head_bytes = b""
            async for _ch in client.iter_download(message, request_size=65536):
                head_bytes = bytes(_ch)[:1024 * 1024]
                break
            if head_bytes:
                import archives as _arch
                label = _arch.executable_label(head_bytes[:64])
                if label:
                    reason = f"Photo ជា executable លាក់ — {label}"
                    blocked = True
                    safe_name = "(photo)"
                    what = "photo"
                if not blocked:
                    import yara_scan as _ys
                    yb, yr = _ys.check(head_bytes)
                    if yb:
                        reason = f"Photo: {yr}"
                        blocked = True
                        safe_name = "(photo)"
                        what = "photo"
        except Exception:  # noqa: BLE001
            pass

    # ---- Links: also scan message text / caption (even when a file is present,
    #      so a phishing link in a file's caption is still caught) ----
    if not blocked and CHECK_LINKS and message.message:
        lblock, link_reason, _ = await links.scan_text_async(message.message)
        if lblock:
            reason, what = link_reason, "link"
            if not message.file:
                safe_name = "(link in message)"
            blocked = True
        elif link_reason.startswith("suspicious link:") and event.is_private:
            # Score=2: suspicious but not certain — warn without deleting
            try:
                await client.send_message(
                    event.chat_id,
                    f"⚠️ Link គួរសង្ស័យ — កុំ click បើអ្នកមិនស្គាល់!\n{link_reason}"
                )
            except Exception:  # noqa: BLE001
                pass

    if not blocked:
        return

    # 1) Delete the message (revoke=True = remove for both sides when allowed).
    #    - Private DM: always works, removed for both you and the sender.
    #    - Group (you are admin): removed for everyone.
    #    - Group (you are NOT admin): Telegram refuses — we fall back to
    #      warning the group / alerting yourself (see _group_fallback).
    deleted = False
    try:
        await client.delete_messages(event.chat_id, [message.id], revoke=True)
        deleted = True
    except Exception as e:
        if event.is_private:
            log.error("Delete failed in DM: %s", e)
        else:
            log.warning(
                "Not admin in this group — cannot delete others' files "
                "(Telegram rule). Falling back to warn/alert. (%s)", e
            )
            await _group_fallback(client, event, safe_name, reason, sender_desc)

    # 2) Warn / block.
    note = ""
    if deleted and ON_DETECT == "delete_warn" and event.is_private:
        try:
            await client.send_message(
                event.chat_id,
                f"🛡️ ខ្លឹមសារគ្រោះថ្នាក់ត្រូវបានលុបដោយស្វ័យប្រវត្តិ។\n"
                f"ឈ្មោះ៖ {safe_name}\n"
                f"មូលហេតុ៖ {reason}\n"
                f"⚠️ កុំ download ឬចុចវា — account អ្នកផ្ញើប្រហែលត្រូវបានគេ hack។",
            )
        except Exception as e:
            log.warning("Could not send warning: %s", e)

    if deleted and ON_DETECT == "delete_block" and isinstance(sender, User):
        try:
            from telethon.tl.functions.contacts import BlockRequest

            await client(BlockRequest(id=sender.id))
            note = " | sender BLOCKED"
        except Exception as e:
            log.warning("Block failed: %s", e)

    log.warning(
        "🛡️ BLOCKED %s=%r reason=%r from=[%s] chat=%s deleted=%s%s%s",
        what, safe_name, reason, sender_desc, event.chat_id, deleted, note,
        (f" | {detail}" if detail else ""),
    )


async def _amain() -> None:
    # Build the client INSIDE a running event loop (required on Python 3.14,
    # which no longer auto-creates a loop for the main thread).
    client = TelegramClient(_build_session(), API_ID, API_HASH)

    @client.on(events.NewMessage(incoming=True))
    async def on_new_message(event):
        # Private chats always; groups only if WATCH_GROUPS is on.
        if event.is_private or (WATCH_GROUPS and not event.is_private):
            await _handle(client, event)

    log.info(
        "Userbot starting (action=%s, watch_groups=%s, keep_archives=%s)...",
        ON_DETECT, WATCH_GROUPS, KEEP_ARCHIVES,
    )
    log.info("Protecting your personal chats. Press Ctrl+C to stop.")

    # On a server we must already have a valid SESSION_STRING; there is no
    # terminal to type a login code into.
    if os.getenv("PORT") and not SESSION_STRING:
        raise SystemExit(
            "Running on a server but SESSION_STRING is empty. Generate it "
            "locally with 'python gen_session.py' and set it as an env var."
        )

    await client.start(phone=PHONE or None)
    me = await client.get_me()
    log.info("Logged in as %s (id=%s)", getattr(me, "first_name", "?"), getattr(me, "id", "?"))
    await client.run_until_disconnected()


def _resolve_tier() -> bool:
    """Return True for PRO, False for FREE. Never exits — FREE always works.

    FREE  : file-type/MIME blocking, archive inspection, phishing links (DM).
    PRO   : everything in FREE + VirusTotal content scan + group bot + support.
    """
    key = os.getenv("LICENSE_KEY", "").strip()
    if not key:
        log.info("Running in FREE mode — core protection active.")
        log.info("Upgrade to PRO for VirusTotal malware scanning + group bot.")
        return False
    try:
        lic = licensing.verify(key)
    except licensing.LicenseError as e:
        log.warning("License invalid (%s) — running in FREE mode.", e)
        return False
    if "userbot" not in lic.features:
        log.warning("License has no 'userbot' feature — running in FREE mode.")
        return False
    # Online revocation check (fail-open if no server / unreachable).
    if not licensing.check_online(lic.key_id):
        log.warning("License was REVOKED by the server — running in FREE mode.")
        return False
    log.info("PRO mode — %s (expires %s, %d days left).",
             lic.customer, lic.expires, lic.days_left)
    if lic.days_left <= 7:
        log.warning("License expires in %d days — please renew.", lic.days_left)
    return True


def _log_active_layers(is_pro: bool) -> None:
    """Print which protections are active — so the logs confirm the build."""
    tier = "PRO" if is_pro else "FREE"
    log.info("=== FileGuard active protections (%s) ===", tier)
    log.info("  1. File-type / MIME / double-extension ......... ON")
    log.info("  2. Content magic bytes (renamed executables) .. ON")
    log.info("  3. Archive inspection (ZIP/TAR/7z, %d formats) . %s",
             len(rules.ARCHIVE_EXTENSIONS), "ON" if SCAN_CFG.archive_scan else "OFF")
    log.info("     - password-protected archives ............... %s",
             "BLOCK" if SCAN_CFG.block_encrypted else "allow")
    log.info("     - nested archives (zip-in-zip) .............. ON")
    log.info("  4. Document heuristics (PDF/Office macros) ..... %s",
             "ON" if SCAN_CFG.doc_scan else "OFF")
    log.info("  5. VirusTotal content scan .................... %s",
             "ON" if SCAN_CFG.vt_enabled else "OFF (PRO)")
    log.info("     - sandbox unknown (upload) ................. %s",
             "ON" if SCAN_CFG.vt_upload_unknown else "off")
    log.info("  6. Phishing links + shortlink resolve ......... %s",
             "ON" if CHECK_LINKS else "OFF")
    log.info("  7. Zero Trust (sender never trusted) .......... ON")
    log.info("==========================================")


def main() -> None:
    is_pro = _resolve_tier()
    if not is_pro:
        # FREE tier: VirusTotal is a PRO-only feature.
        SCAN_CFG.vt_enabled = False
    _log_active_layers(is_pro)
    if not API_ID or not API_HASH:
        raise SystemExit(
            "API_ID / API_HASH not set. Run 'python setup_wizard.py' to set up."
        )
    _start_health_server()
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        log.info("Stopped by user (Ctrl+C).")


if __name__ == "__main__":
    main()
