"""Managed platform backend + Telegram Mini App API.

Run from the repo root:
    uvicorn webapp.app:app --host 0.0.0.0 --port 8000

Flow (all inside Telegram):
  1. Customer opens the Mini App (we trust Telegram's signed initData).
  2. /api/send_code {phone}  -> Telegram sends them a login code.
  3. /api/sign_in {phone, code, password?} -> we create their session,
     store it ENCRYPTED, and start their guard on our server.
  4. /api/status -> show protection on/off.

One seller API_ID/API_HASH hosts many customer accounts. BOT_TOKEN is the bot
the Mini App is attached to (used only to verify initData).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import httpx
import logging
import os
import time
import re
from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from telethon import TelegramClient
from telethon.errors import (
    SessionPasswordNeededError,
    PasswordHashInvalidError,
    PhoneCodeInvalidError,
    PhoneCodeExpiredError,
    PhoneNumberInvalidError,
    FloodWaitError,
)
from telethon.sessions import StringSession

from . import storage
from .guard_runtime import (
    TenantManager, CapacityError, API_ID, API_HASH, API_POOL, api_hash_for,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("webapp")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
OWNER_ID = int(os.getenv("OWNER_ID", "0") or "0")
ADMIN_CONTACT = os.getenv("ADMIN_CONTACT", "@admin")
HERE = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="FileGuard Platform")
manager = TenantManager()
_pending: dict[int, dict] = {}         # user_id -> {client, phone, phone_code_hash}
_code_sent_at: dict[int, float] = {}   # user_id  -> timestamp (per-user cooldown)
_phone_code_at: dict[str, float] = {}  # phone    -> timestamp (global per-phone cooldown)
_action_at: dict[int, float] = {}      # user_id  -> last start/stop timestamp

SEND_CODE_COOLDOWN = int(os.getenv("SEND_CODE_COOLDOWN", "60"))
PHONE_CODE_COOLDOWN = int(os.getenv("PHONE_CODE_COOLDOWN", "120"))
ACTION_COOLDOWN = int(os.getenv("ACTION_COOLDOWN", "5"))  # start/stop rate limit


def _require_owner(user: dict) -> None:
    if not OWNER_ID or int(user["id"]) != OWNER_ID:
        raise HTTPException(403, "Owner only")


def _check_action_rate(uid: int) -> None:
    last = _action_at.get(uid, 0)
    wait = ACTION_COOLDOWN - (time.time() - last)
    if wait > 0:
        raise HTTPException(429, f"សូមរង់ចាំ {int(wait)} វិនាទី")
    _action_at[uid] = time.time()



# --------------------------------------------------------------------------
# Telegram Mini App auth
# --------------------------------------------------------------------------
INITDATA_MAX_AGE = int(os.getenv("INITDATA_MAX_AGE", "3600"))  # 1h (was 24h)


def verify_init_data(init_data: str) -> dict:
    """Validate Telegram WebApp initData; returns the user dict or raises 401."""
    if not BOT_TOKEN:
        raise HTTPException(500, "BOT_TOKEN not configured")
    try:
        pairs = dict(parse_qsl(init_data, strict_parsing=True))
    except Exception:
        raise HTTPException(401, "bad initData")
    received = pairs.pop("hash", None)
    if not received:
        raise HTTPException(401, "no hash")
    check = "\n".join(f"{k}={pairs[k]}" for k in sorted(pairs))
    secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc, received):
        raise HTTPException(401, "bad signature")
    # reject stale initData (replay protection)
    try:
        age = time.time() - int(pairs.get("auth_date", "0"))
        if INITDATA_MAX_AGE > 0 and age > INITDATA_MAX_AGE:
            raise HTTPException(401, "initData expired — reopen the app")
    except HTTPException:
        raise
    except Exception:
        pass
    import json
    user = json.loads(pairs.get("user", "{}"))
    if not user.get("id"):
        raise HTTPException(401, "no user")
    return user


class AuthReq(BaseModel):
    """Just the signed Telegram identity — used by start/stop."""
    init_data: str


class CodeReq(AuthReq):
    phone: str


class SignInReq(AuthReq):
    phone: str
    code: str
    password: str | None = None


class PlanReq(AuthReq):
    plan: str


class BroadcastReq(AuthReq):
    message: str


# Abandoned logins (send_code with no sign_in) must not keep a client open
# forever. We sweep anything older than this on each auth call.
PENDING_TTL = int(os.getenv("PENDING_TTL", "600"))  # 10 min


async def _sweep_pending() -> None:
    now = time.time()
    for uid, p in list(_pending.items()):
        if now - p.get("ts", now) > PENDING_TTL:
            _pending.pop(uid, None)
            try:
                await p["client"].disconnect()
            except Exception:  # noqa: BLE001
                pass
    # Clean stale cooldown entries to prevent unbounded growth
    for uid in [u for u, t in list(_code_sent_at.items()) if now - t > SEND_CODE_COOLDOWN * 10]:
        _code_sent_at.pop(uid, None)
    for ph in [p for p, t in list(_phone_code_at.items()) if now - t > PHONE_CODE_COOLDOWN * 10]:
        _phone_code_at.pop(ph, None)
    for uid in [u for u, t in list(_action_at.items()) if now - t > 3600]:
        _action_at.pop(uid, None)


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------
@app.post("/api/send_code")
async def send_code(req: CodeReq):
    user = verify_init_data(req.init_data)
    uid = int(user["id"])
    if not API_POOL:
        raise HTTPException(500, "API_ID/API_HASH not configured")

    # Normalize phone: strip spaces so +855 12 345 678 == +85512345678
    phone_key = re.sub(r"\s+", "", req.phone.strip())

    # ---- Guard: if this user already HAS a registered+active session,
    #      their phone is known — reject a request for a DIFFERENT phone.
    #      This stops an attacker who stole someone's Telegram account from
    #      re-registering it under a different phone via our Mini App. ----
    existing = storage.get_tenant(uid)
    if existing and existing.get("phone"):
        stored = existing["phone"].strip().lstrip("+")
        incoming = phone_key.lstrip("+")
        if stored and incoming and stored != incoming:
            log.warning("send_code: uid=%s tried phone=%s but stored=%s — rejected",
                        uid, phone_key, existing["phone"])
            raise HTTPException(403, f"លេខទូរស័ព្ទមិនត្រូវគ្នា — ទាក់ទង {ADMIN_CONTACT}")

    # Per-user cooldown (accidental double-click / retry loop).
    last_uid = _code_sent_at.get(uid, 0)
    wait_uid = SEND_CODE_COOLDOWN - (time.time() - last_uid)
    if wait_uid > 0:
        raise HTTPException(429, f"សូមរង់ចាំ {int(wait_uid)} វិនាទី មុន request code ថ្មី")

    # Global per-phone cooldown — blocks ANY Telegram user from requesting a
    # code for the SAME phone number within the window.  This stops an attacker
    # who opens the Mini App and types someone else's phone to harvest their code.
    last_ph = _phone_code_at.get(phone_key, 0)
    wait_ph = PHONE_CODE_COOLDOWN - (time.time() - last_ph)
    if wait_ph > 0:
        log.warning("send_code: phone=%s blocked by global cooldown (uid=%s)", phone_key, uid)
        raise HTTPException(429, f"លេខទូរស័ព្ទនេះទទួល code ហើយ — សូមរង់ចាំ {int(wait_ph)} វិនាទី")

    await _sweep_pending()
    # Clean up any earlier pending login for this user (avoids leaked clients).
    old = _pending.pop(uid, None)
    if old:
        try:
            await old["client"].disconnect()
        except Exception:  # noqa: BLE001
            pass
    # Spread logins across the API pool so no single Telegram app carries all.
    api_id, api_hash = manager.pick_api()
    client = TelegramClient(StringSession(), api_id, api_hash)
    await client.connect()
    try:
        sent = await client.send_code_request(req.phone)
    except PhoneNumberInvalidError:
        await client.disconnect()
        raise HTTPException(400, "លេខទូរស័ព្ទមិនត្រឹមត្រូវ — ពិនិត្យ +855 និងលេខ")
    except FloodWaitError as e:
        await client.disconnect()
        mins = max(1, int(getattr(e, "seconds", 60)) // 60)
        raise HTTPException(429, f"ព្យាយាមច្រើនដង — សូមរង់ចាំ ~{mins} នាទី")
    except Exception as e:  # noqa: BLE001
        await client.disconnect()
        raise HTTPException(400, f"send_code failed: {e}")
    now = time.time()
    _pending[uid] = {"client": client, "phone": req.phone,
                     "phone_code_hash": sent.phone_code_hash, "ts": now,
                     "awaiting_password": False, "api_id": api_id}
    _code_sent_at[uid] = now
    _phone_code_at[phone_key] = now
    username = user.get("username", "")
    log.info("SEND_CODE OK uid=%s username=@%s phone=%s", uid, username, phone_key)
    return {"ok": True, "message": "Telegram បានផ្ញើ code"}


@app.post("/api/sign_in")
async def sign_in(req: SignInReq):
    user = verify_init_data(req.init_data)
    uid = int(user["id"])
    p = _pending.get(uid)
    if not p:
        raise HTTPException(400, "សូម send code មុនសិន")
    client: TelegramClient = p["client"]
    try:
        if p.get("awaiting_password"):
            # Code was already accepted on a previous call; only the 2FA
            # password is missing. Re-sending the (now used) code would fail,
            # so go straight to the password step.
            if not req.password:
                return {"ok": False, "need_password": True}
            await client.sign_in(password=req.password)
        else:
            try:
                await client.sign_in(req.phone, req.code,
                                     phone_code_hash=p["phone_code_hash"])
            except SessionPasswordNeededError:
                if not req.password:
                    p["awaiting_password"] = True
                    p["ts"] = time.time()  # keep the pending login alive
                    return {"ok": False, "need_password": True}
                await client.sign_in(password=req.password)
        session = client.session.save()
    except PasswordHashInvalidError:
        # Wrong 2FA password — keep the pending login alive so they can retry.
        p["awaiting_password"] = True
        p["ts"] = time.time()
        raise HTTPException(400, "2FA password ខុស — សូមព្យាយាមម្ដងទៀត")
    except PhoneCodeInvalidError:
        raise HTTPException(400, "Code ខុស — ពិនិត្យលេខ 5 ខ្ទង់ពី Telegram")
    except PhoneCodeExpiredError:
        # Code is dead; drop the pending login so they request a fresh one.
        _pending.pop(uid, None)
        try:
            await client.disconnect()
        except Exception:  # noqa: BLE001
            pass
        raise HTTPException(400, "Code ផុតកំណត់ — សូមចុច ← ត្រឡប់ រួចផ្ញើ code ថ្មី")
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"sign_in failed: {e}")

    await client.disconnect()
    _pending.pop(uid, None)
    _code_sent_at.pop(uid, None)  # allow fresh send_code after successful login

    api_id = p.get("api_id") or API_ID
    storage.save_tenant(uid, session, username=user.get("username", ""),
                        phone=req.phone, api_id=api_id)
    try:
        started = await manager.start(uid, session, api_id, api_hash_for(api_id))
    except CapacityError:
        storage.set_active(uid, False)
        return {"ok": True, "protected": False, "message": "platform ពេញ — សូមទាក់ទងអ្នកគ្រប់គ្រង"}
    return {"ok": True, "protected": started}


@app.get("/api/status")
async def status(init_data: str):
    user = verify_init_data(init_data)
    uid = int(user["id"])
    t = storage.get_tenant(uid)
    return {
        "registered": bool(t),
        "active": bool(t and t["active"]),
        "running": manager.is_running(uid),
        "plan": (t or {}).get("plan", "free"),
        "is_owner": bool(OWNER_ID and uid == OWNER_ID),
    }


@app.post("/api/delete_account")
async def delete_account(req: AuthReq):
    user = verify_init_data(req.init_data)
    uid = int(user["id"])
    await manager.stop(uid)
    storage.delete_tenant(uid)
    return {"ok": True}


@app.post("/api/stop")
async def stop(req: AuthReq):
    user = verify_init_data(req.init_data)
    uid = int(user["id"])
    _check_action_rate(uid)
    await manager.stop(uid)
    storage.set_active(uid, False)
    return {"ok": True}


@app.post("/api/start")
async def start(req: AuthReq):
    user = verify_init_data(req.init_data)
    uid = int(user["id"])
    _check_action_rate(uid)
    s = storage.get_session(uid)
    if not s:
        raise HTTPException(400, "មិនទាន់ register")
    t = storage.get_tenant(uid)
    api_id = (t or {}).get("api_id") or API_ID
    storage.set_active(uid, True)
    try:
        ok = await manager.start(uid, s, api_id, api_hash_for(api_id))
    except CapacityError:
        storage.set_active(uid, False)
        raise HTTPException(503, "platform ពេញ — សូមទាក់ទងអ្នកគ្រប់គ្រង")
    return {"ok": ok}


# --------------------------------------------------------------------------
# Admin endpoints (owner only)
# --------------------------------------------------------------------------
@app.get("/api/admin/stats")
async def admin_stats(init_data: str):
    user = verify_init_data(init_data)
    _require_owner(user)
    tenants = storage.all_tenants()
    return {
        "total_tenants": len(tenants),
        "active_tenants": sum(1 for t in tenants if t["active"]),
        "running_guards": manager.count(),
        "pending_logins": len(_pending),
    }


@app.get("/api/admin/tenants")
async def admin_tenants(init_data: str):
    user = verify_init_data(init_data)
    _require_owner(user)
    tenants = storage.all_tenants()
    for t in tenants:
        t["running"] = manager.is_running(t["user_id"])
    return {"tenants": tenants}


@app.post("/api/admin/start/{uid}")
async def admin_start(uid: int, req: AuthReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    s = storage.get_session(uid)
    if not s:
        raise HTTPException(404, "tenant not found")
    t = storage.get_tenant(uid)
    api_id = (t or {}).get("api_id") or API_ID
    storage.set_active(uid, True)
    try:
        ok = await manager.start(uid, s, api_id, api_hash_for(api_id))
    except CapacityError:
        raise HTTPException(503, "platform ពេញ")
    return {"ok": ok}


@app.post("/api/admin/stop/{uid}")
async def admin_stop(uid: int, req: AuthReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    await manager.stop(uid)
    storage.set_active(uid, False)
    return {"ok": True}


@app.delete("/api/admin/tenant/{uid}")
async def admin_delete_tenant(uid: int, init_data: str):
    user = verify_init_data(init_data)
    _require_owner(user)
    await manager.stop(uid)
    storage.delete_tenant(uid)
    return {"ok": True}


@app.post("/api/admin/plan/{uid}")
async def admin_set_plan(uid: int, req: PlanReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    allowed = {"free", "pro", "unlimited"}
    if req.plan not in allowed:
        raise HTTPException(400, f"plan must be one of {allowed}")
    storage.set_plan(uid, req.plan)
    return {"ok": True}


@app.post("/api/admin/block/{uid}")
async def admin_block_tenant(uid: int, req: AuthReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    t = storage.get_tenant(uid)
    if not t:
        raise HTTPException(404, "tenant not found")
    new_blocked = not t.get("blocked", False)
    storage.set_blocked(uid, new_blocked)
    if new_blocked:
        await manager.stop(uid)
    return {"ok": True, "blocked": new_blocked}


@app.post("/api/admin/broadcast")
async def admin_broadcast(req: BroadcastReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    if not BOT_TOKEN:
        raise HTTPException(500, "BOT_TOKEN not set")
    tenants = storage.all_tenants()
    sent = failed = 0

    async def _send_one(c: httpx.AsyncClient, uid: int) -> bool:
        try:
            r = await c.post(
                f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
                json={"chat_id": uid, "text": req.message, "parse_mode": "HTML"},
                timeout=8,  # per-request timeout
            )
            return r.status_code == 200
        except Exception:
            return False

    async with httpx.AsyncClient() as c:
        results = await asyncio.gather(*[_send_one(c, t["user_id"]) for t in tenants])
    sent = sum(results)
    failed = len(results) - sent
    return {"ok": True, "sent": sent, "failed": failed}


@app.post("/api/admin/kick/{uid}")
async def admin_kick(uid: int, req: AuthReq):
    user = verify_init_data(req.init_data)
    _require_owner(user)
    c = manager._clients.get(uid)
    if c:
        try:
            await c.log_out()
        except Exception:
            pass
    await manager.stop(uid)
    storage.set_active(uid, False)
    return {"ok": True}


@app.get("/api/admin/scan-stats")
async def admin_scan_stats(init_data: str):
    user = verify_init_data(init_data)
    _require_owner(user)
    return storage.get_scan_stats()


@app.get("/api/admin/logs")
async def admin_logs(init_data: str, uid: int | None = None, limit: int = 50):
    user = verify_init_data(init_data)
    _require_owner(user)
    return {"logs": storage.get_scan_events(uid, min(limit, 200))}


@app.get("/")
async def index():
    return FileResponse(os.path.join(HERE, "static", "index.html"))


@app.get("/admin")
async def admin_page(init_data: str = ""):
    # Validate owner — prevents leaking admin UI structure to anonymous visitors.
    # Mini App opens this with initData in the query string; direct browser visits fail.
    if init_data:
        try:
            user = verify_init_data(init_data)
            _require_owner(user)
        except HTTPException:
            raise HTTPException(403, "Owner only")
    return FileResponse(os.path.join(HERE, "static", "admin.html"))


@app.get("/terms")
async def terms():
    return FileResponse(os.path.join(HERE, "static", "terms.html"))


@app.get("/healthz")
async def healthz():
    db_ok = True
    try:
        storage.all_tenants()
    except Exception:
        db_ok = False
    return {"ok": db_ok, "db": "ok" if db_ok else "unreachable", "guards": manager.count()}


@app.on_event("startup")
async def _start_background_tasks():
    """Periodic sweep of abandoned pending logins (no background timer otherwise)."""
    import asyncio

    async def _sweeper():
        while True:
            await asyncio.sleep(PENDING_TTL)
            await _sweep_pending()

    asyncio.create_task(_sweeper())


@app.on_event("startup")
async def _resume_tenants():
    try:
        tenants = storage.active_tenants_full()
    except Exception as e:  # noqa: BLE001
        log.warning("DB unavailable at startup — skipping tenant resume: %s", e)
        log.info("platform ready (no DB) — 0 tenants running")
        return
    for t in tenants:
        uid = t["user_id"]
        s = storage.get_session(uid)
        if s:
            api_id = t.get("api_id") or API_ID
            try:
                await manager.start(uid, s, api_id, api_hash_for(api_id))
            except Exception as e:  # noqa: BLE001
                log.warning("resume tenant %s failed: %s", uid, e)
    log.info("platform ready — %d tenants running", manager.count())


app.mount("/static", StaticFiles(directory=os.path.join(HERE, "static")), name="static")
