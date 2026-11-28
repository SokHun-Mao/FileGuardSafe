"""Encrypted tenant storage for the managed platform.

Each customer ("tenant") is identified by their Telegram user id. Their Telethon
session string is the keys-to-the-castle, so it is stored ENCRYPTED at rest with
Fernet (AES). The encryption key comes from the FERNET_KEY env var and never
lives in the database.

Generate a key once:
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
and set it as FERNET_KEY on your server.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import time

from cryptography.fernet import Fernet, MultiFernet, InvalidToken

log = logging.getLogger("storage")

DB_PATH = os.getenv("TENANTS_DB", "tenants.db")

# Warn loudly at import time so the operator notices before tenants are lost.
if DB_PATH == "tenants.db":
    log.warning(
        "TENANTS_DB is not set — using 'tenants.db' in the working directory. "
        "On Render this file is wiped on every redeploy. "
        "Set TENANTS_DB=/data/tenants.db and mount a Persistent Disk."
    )


def _fernet() -> MultiFernet:
    """Return a MultiFernet that supports key rotation.

    Set FERNET_KEY to one key, or FERNET_KEYS to a comma-separated list
    (newest first).  Encrypts with the first key; can decrypt with any.
    """
    keys_env = os.getenv("FERNET_KEYS", "").strip()
    single = os.getenv("FERNET_KEY", "").strip()
    raw = keys_env or single
    if not raw:
        raise RuntimeError(
            "FERNET_KEY not set. Generate one with:\n"
            "  python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    return MultiFernet([Fernet(k.encode()) for k in keys])


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "CREATE TABLE IF NOT EXISTS tenants ("
        " user_id INTEGER PRIMARY KEY,"
        " username TEXT,"
        " phone TEXT,"
        " session_enc BLOB,"
        " active INTEGER DEFAULT 1,"
        " plan TEXT DEFAULT 'free',"
        " api_id INTEGER,"          # which API_ID this session was created under
        " created REAL,"
        " updated REAL)"
    )
    # Migrate older DBs that predate the api_id column.
    cols = {r[1] for r in con.execute("PRAGMA table_info(tenants)").fetchall()}
    if "api_id" not in cols:
        con.execute("ALTER TABLE tenants ADD COLUMN api_id INTEGER")
    return con


def save_tenant(user_id: int, session: str, *, username: str = "",
                phone: str = "", plan: str = "free", api_id: int | None = None) -> None:
    enc = _fernet().encrypt(session.encode())
    now = time.time()
    with _db() as con:
        con.execute(
            "INSERT INTO tenants (user_id, username, phone, session_enc, active, plan, api_id, created, updated)"
            " VALUES (?,?,?,?,1,?,?,?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET"
            "   username=excluded.username, phone=excluded.phone,"
            "   session_enc=excluded.session_enc, active=1, api_id=excluded.api_id,"
            "   updated=excluded.updated",
            (user_id, username, phone, enc, plan, api_id, now, now),
        )


def get_session(user_id: int) -> str | None:
    with _db() as con:
        row = con.execute(
            "SELECT session_enc FROM tenants WHERE user_id=?", (user_id,)
        ).fetchone()
    if not row or not row[0]:
        return None
    try:
        return _fernet().decrypt(row[0]).decode()
    except InvalidToken:
        return None


def set_active(user_id: int, active: bool) -> None:
    with _db() as con:
        con.execute("UPDATE tenants SET active=?, updated=? WHERE user_id=?",
                    (1 if active else 0, time.time(), user_id))


def delete_tenant(user_id: int) -> None:
    with _db() as con:
        con.execute("DELETE FROM tenants WHERE user_id=?", (user_id,))


def get_tenant(user_id: int) -> dict | None:
    with _db() as con:
        row = con.execute(
            "SELECT user_id, username, phone, active, plan, created, api_id FROM tenants WHERE user_id=?",
            (user_id,),
        ).fetchone()
    if not row:
        return None
    return {"user_id": row[0], "username": row[1], "phone": row[2],
            "active": bool(row[3]), "plan": row[4], "created": row[5],
            "api_id": row[6]}


def active_tenants() -> list[int]:
    with _db() as con:
        rows = con.execute("SELECT user_id FROM tenants WHERE active=1").fetchall()
    return [r[0] for r in rows]


def active_tenants_full() -> list[dict]:
    """Active tenants with the api_id their session belongs to (for resume)."""
    with _db() as con:
        rows = con.execute(
            "SELECT user_id, api_id FROM tenants WHERE active=1"
        ).fetchall()
    return [{"user_id": r[0], "api_id": r[1]} for r in rows]


def all_tenants() -> list[dict]:
    with _db() as con:
        rows = con.execute(
            "SELECT user_id, username, phone, active, plan, created FROM tenants ORDER BY created DESC"
        ).fetchall()
    return [{"user_id": r[0], "username": r[1], "phone": r[2],
             "active": bool(r[3]), "plan": r[4], "created": r[5]} for r in rows]
