"""Telegram Guard Bot (GROUP protection).

Watches a group and automatically removes dangerous files and phishing links,
then optionally warns / mutes / bans the sender.

Detection layers:
  - file name / MIME / disguised double-extension   (rules.py)
  - inside ZIP/TAR archives                          (archives.py)
  - real content scan via VirusTotal                 (virustotal.py, optional)
  - phishing / malicious links in text & captions    (links.py)

Run:  python bot.py   (needs BOT_TOKEN in .env)
The bot must be a group admin with "Delete messages" (and "Ban users" for
mute/ban actions).
"""

from __future__ import annotations

import datetime as dt
import logging
import os

from dotenv import load_dotenv
from telegram import Update, ChatPermissions
from telegram.constants import ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

import links
import rules
import scanner

load_dotenv()

logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("guardbot")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS = {int(x) for x in os.getenv("ADMIN_IDS", "").replace(" ", "").split(",") if x}
LOG_CHAT_ID = os.getenv("LOG_CHAT_ID", "").strip() or None
ON_DETECT = os.getenv("ON_DETECT", "warn").strip().lower()
MUTE_MINUTES = int(os.getenv("MUTE_MINUTES", "60") or "60")
MAX_INSPECT_MB = float(os.getenv("MAX_INSPECT_MB", "0") or "0")
CHECK_LINKS = os.getenv("CHECK_LINKS", "true").strip().lower() in {"1", "true", "yes"}

SCAN_CFG = scanner.ScanConfig.from_env()

if ON_DETECT not in {"none", "warn", "mute", "ban"}:
    log.warning("ON_DETECT=%r invalid, using 'warn'", ON_DETECT)
    ON_DETECT = "warn"


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _is_privileged(user_id: int) -> bool:
    return not ADMIN_IDS or user_id in ADMIN_IDS


def _attachment(msg):
    """Return (filename, mime, size, file_id) for a file-like attachment."""
    doc = msg.document
    if doc is not None:
        return doc.file_name, doc.mime_type, doc.file_size or 0, doc.file_id
    for media in (msg.video, msg.audio, msg.animation):
        if media is not None:
            return (getattr(media, "file_name", None), getattr(media, "mime_type", None),
                    getattr(media, "file_size", 0) or 0, media.file_id)
    return None


async def _notify_log(context, text: str) -> None:
    if not LOG_CHAT_ID:
        return
    try:
        await context.bot.send_message(chat_id=LOG_CHAT_ID, text=text, parse_mode=ParseMode.HTML)
    except TelegramError as e:
        log.warning("log chat write failed: %s", e)


async def _apply_action(context, chat_id: int, user_id: int) -> str:
    try:
        if ON_DETECT == "mute":
            until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=MUTE_MINUTES)
            await context.bot.restrict_chat_member(
                chat_id=chat_id, user_id=user_id,
                permissions=ChatPermissions(can_send_messages=False), until_date=until,
            )
            return f"🔇 Sender muted for {MUTE_MINUTES} min."
        if ON_DETECT == "ban":
            await context.bot.ban_chat_member(chat_id=chat_id, user_id=user_id)
            return "⛔ Sender banned."
    except TelegramError as e:
        log.warning("action %s failed: %s", ON_DETECT, e)
        return "(could not act on sender — is the bot an admin with ban rights?)"
    return ""


async def _enforce(update: Update, context, reason: str, detail: str, what: str) -> None:
    """Delete the offending message, act on sender, warn, and log."""
    msg, chat, user = update.effective_message, update.effective_chat, update.effective_user
    uname = f"@{user.username}" if user and user.username else (user.full_name if user else "unknown")

    deleted = False
    try:
        await context.bot.delete_message(chat_id=chat.id, message_id=msg.message_id)
        deleted = True
    except TelegramError as e:
        log.error("delete failed in chat %s: %s", chat.id, e)

    action_note = ""
    if user and not _is_privileged(user.id):
        action_note = await _apply_action(context, chat.id, user.id)

    if deleted and ON_DETECT != "none":
        try:
            await context.bot.send_message(
                chat_id=chat.id,
                text=(f"🛡️ <b>Blocked a dangerous {what}</b>\n"
                      f"From: {_esc(uname)}\nReason: {_esc(reason)}"
                      + (f"\n{action_note}" if action_note else "")),
                parse_mode=ParseMode.HTML,
            )
        except TelegramError as e:
            log.warning("warning post failed: %s", e)

    log.info("Blocked %s reason=%r from=%s chat=%s deleted=%s",
             what, reason, user.id if user else "?", chat.id, deleted)
    await _notify_log(
        context,
        f"🛡️ Blocked {what} ({_esc(reason)})\nUser: {_esc(uname)} | "
        f"Chat: <code>{chat.id}</code> | deleted={deleted}"
        + (f"\n{_esc(detail)}" if detail else ""),
    )


async def on_media(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if msg is None:
        return

    att = _attachment(msg)
    if att is not None:
        filename, mime, size, file_id = att
        if MAX_INSPECT_MB > 0 and size > MAX_INSPECT_MB * 1024 * 1024:
            log.info("skip large file %s bytes", size)
        else:
            async def _loader():
                tg = await context.bot.get_file(file_id)
                return bytes(await tg.download_as_bytearray())

            verdict = await scanner.scan_file(filename, mime, size, _loader, SCAN_CFG)
            if verdict.block:
                await _enforce(update, context, verdict.reason, verdict.detail,
                               f"file ({verdict.layer})")
                return

    # Also scan a caption for links.
    if CHECK_LINKS and msg.caption:
        block, reason, _ = await links.scan_text_async(msg.caption)
        if block:
            await _enforce(update, context, reason, "", "link in caption")


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not CHECK_LINKS:
        return
    msg = update.effective_message
    if msg is None or not msg.text:
        return
    block, reason, _ = await links.scan_text_async(msg.text)
    if block:
        await _enforce(update, context, reason, "", "link")


# ---- commands ----
async def cmd_start(update: Update, context) -> None:
    await update.effective_message.reply_text(
        "🛡️ File Guard is active.\n"
        "Add me to a group as admin with 'Delete messages'.\n"
        "I remove executable/script/malware files, scan inside archives, "
        "check files on VirusTotal, and block phishing links.\n\n"
        "Commands: /status  /help"
    )


async def cmd_help(update: Update, context) -> None:
    await update.effective_message.reply_text(
        "Protection layers:\n"
        "• file type / disguised names / executable MIME\n"
        "• inside ZIP & TAR archives\n"
        f"• VirusTotal content scan: {'ON' if SCAN_CFG.vt_enabled else 'OFF'}\n"
        f"• phishing links: {'ON' if CHECK_LINKS else 'OFF'}\n\n"
        f"Action on detection: {ON_DETECT}. Configure in .env, then restart."
    )


async def cmd_status(update: Update, context) -> None:
    user = update.effective_user
    if user and not _is_privileged(user.id):
        await update.effective_message.reply_text("Only configured admins can see status.")
        return
    await update.effective_message.reply_text(
        "File Guard status\n"
        f"- action: {ON_DETECT}\n"
        f"- blocked extensions: {len(rules.DANGEROUS_EXTENSIONS)}\n"
        f"- archive scan: {SCAN_CFG.archive_scan}\n"
        f"- VirusTotal: {'on' if SCAN_CFG.vt_enabled else 'off'}\n"
        f"- phishing links: {'on' if CHECK_LINKS else 'off'}\n"
        f"- log chat: {'on' if LOG_CHAT_ID else 'off'}"
    )


async def on_error(update: object, context) -> None:
    log.error("Unhandled error", exc_info=context.error)


def main() -> None:
    if not BOT_TOKEN:
        raise SystemExit("BOT_TOKEN not set. Copy .env.example to .env and add your token.")

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("status", cmd_status))

    media_filter = filters.Document.ALL | filters.VIDEO | filters.AUDIO | filters.ANIMATION
    app.add_handler(MessageHandler(media_filter, on_media))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)

    log.info("File Guard starting (action=%s, VT=%s, links=%s)...",
             ON_DETECT, SCAN_CFG.vt_enabled, CHECK_LINKS)
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
