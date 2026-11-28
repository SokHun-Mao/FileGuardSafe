"""Encrypted tenant storage — PostgreSQL backend.

Schema is auto-created on first connection.
Set DATABASE_URL to the Postgres connection string — never hardcode it:
    DATABASE_URL=postgresql://user:pass@host:5432/dbname

Encryption key comes from FERNET_KEY / FERNET_KEYS env vars, never the DB.
"""

from __future__ import annotations

import logging
import os
import threading
import time

import psycopg2
import psycopg2.pool
from cryptography.fernet import Fernet, MultiFernet, InvalidToken

log = logging.getLogger("storage")

_DATABASE_URL = os.getenv("DATABASE_URL", "")
if not _DATABASE_URL:
    log.warning(
        "DATABASE_URL is not set — tenant data will NOT be persisted. "
        "Set DATABASE_URL to a PostgreSQL connection string (e.g. Supabase)."
    )

_pool: "psycopg2.pool.ThreadedConnectionPool | None" = None
_pool_lock = threading.Lock()


def _ensure_ssl(url: str) -> str:
    """Append sslmode=require for any hosted Postgres if not already present."""
    if "sslmode" not in url and url.startswith(("postgres://", "postgresql://")):
        sep = "&" if "?" in url else "?"
        return url + sep + "sslmode=require"
    return url


def _get_pool() -> "psycopg2.pool.ThreadedConnectionPool":
    global _pool
    if _pool is not None:
        return _pool
    with _pool_lock:
        if _pool is None:
            url = _ensure_ssl(_DATABASE_URL)
            p = psycopg2.pool.ThreadedConnectionPool(1, 10, url)
            try:
                _init_schema(p)
            except Exception:
                p.closeall()
                raise
            _pool = p
    return _pool


def _init_schema(pool: "psycopg2.pool.ThreadedConnectionPool") -> None:
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                    user_id     BIGINT PRIMARY KEY,
                    username    TEXT,
                    phone       TEXT,
                    session_enc BYTEA,
                    active      INTEGER DEFAULT 1,
                    plan        TEXT DEFAULT 'free',
                    api_id      INTEGER,
                    blocked     INTEGER DEFAULT 0,
                    created     DOUBLE PRECISION,
                    updated     DOUBLE PRECISION
                )
            """)
            for col, defn in [("api_id", "INTEGER"), ("blocked", "INTEGER DEFAULT 0")]:
                cur.execute("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_name='tenants' AND column_name=%s
                """, (col,))
                if not cur.fetchone():
                    cur.execute(f"ALTER TABLE tenants ADD COLUMN {col} {defn}")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_events (
                    id       BIGSERIAL PRIMARY KEY,
                    user_id  BIGINT,
                    filename TEXT,
                    reason   TEXT,
                    layer    TEXT,
                    ts       DOUBLE PRECISION
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS se_ts  ON scan_events(ts DESC)")
            cur.execute("CREATE INDEX IF NOT EXISTS se_uid ON scan_events(user_id)")
        conn.commit()
    finally:
        pool.putconn(conn)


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


def save_tenant(user_id: int, session: str, *, username: str = "",
                phone: str = "", plan: str = "free", api_id: int | None = None) -> None:
    enc = _fernet().encrypt(session.encode())
    now = time.time()
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO tenants (user_id, username, phone, session_enc, active, plan, api_id, created, updated)
                VALUES (%s, %s, %s, %s, 1, %s, %s, %s, %s)
                ON CONFLICT (user_id) DO UPDATE SET
                    username    = EXCLUDED.username,
                    phone       = EXCLUDED.phone,
                    session_enc = EXCLUDED.session_enc,
                    active      = 1,
                    api_id      = EXCLUDED.api_id,
                    updated     = EXCLUDED.updated
            """, (user_id, username, phone, psycopg2.Binary(enc), plan, api_id, now, now))
        conn.commit()
    finally:
        _get_pool().putconn(conn)


def get_session(user_id: int) -> str | None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT session_enc FROM tenants WHERE user_id = %s", (user_id,))
            row = cur.fetchone()
    finally:
        _get_pool().putconn(conn)
    if not row or not row[0]:
        return None
    try:
        return _fernet().decrypt(bytes(row[0])).decode()
    except InvalidToken:
        return None


def set_active(user_id: int, active: bool) -> None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE tenants SET active = %s, updated = %s WHERE user_id = %s",
                (1 if active else 0, time.time(), user_id),
            )
        conn.commit()
    finally:
        _get_pool().putconn(conn)


def delete_tenant(user_id: int) -> None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM tenants WHERE user_id = %s", (user_id,))
        conn.commit()
    finally:
        _get_pool().putconn(conn)


def get_tenant(user_id: int) -> dict | None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, username, phone, active, plan, created, api_id, blocked "
                "FROM tenants WHERE user_id = %s",
                (user_id,),
            )
            row = cur.fetchone()
    finally:
        _get_pool().putconn(conn)
    if not row:
        return None
    return {"user_id": row[0], "username": row[1], "phone": row[2],
            "active": bool(row[3]), "plan": row[4], "created": row[5],
            "api_id": row[6], "blocked": bool(row[7])}


def active_tenants() -> list[int]:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM tenants WHERE active = 1")
            rows = cur.fetchall()
    finally:
        _get_pool().putconn(conn)
    return [r[0] for r in rows]


def active_tenants_full() -> list[dict]:
    """Active tenants with the api_id their session belongs to (for resume)."""
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id, api_id FROM tenants WHERE active = 1")
            rows = cur.fetchall()
    finally:
        _get_pool().putconn(conn)
    return [{"user_id": r[0], "api_id": r[1]} for r in rows]


def all_tenants() -> list[dict]:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, username, phone, active, plan, created, blocked "
                "FROM tenants ORDER BY created DESC"
            )
            rows = cur.fetchall()
    finally:
        _get_pool().putconn(conn)
    return [{"user_id": r[0], "username": r[1], "phone": r[2],
             "active": bool(r[3]), "plan": r[4], "created": r[5],
             "blocked": bool(r[6])} for r in rows]


def set_plan(user_id: int, plan: str) -> None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE tenants SET plan=%s, updated=%s WHERE user_id=%s",
                        (plan, time.time(), user_id))
        conn.commit()
    finally:
        _get_pool().putconn(conn)


def set_blocked(user_id: int, blocked: bool) -> None:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE tenants SET blocked=%s, updated=%s WHERE user_id=%s",
                        (1 if blocked else 0, time.time(), user_id))
        conn.commit()
    finally:
        _get_pool().putconn(conn)


def log_scan_event(user_id: int, filename: str, reason: str, layer: str) -> None:
    try:
        pool = _get_pool()
    except Exception:
        return
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO scan_events (user_id, filename, reason, layer, ts) "
                "VALUES (%s, %s, %s, %s, %s)",
                (user_id, (filename or "")[:200], (reason or "")[:500], layer, time.time()),
            )
        conn.commit()
    except Exception as e:
        log.warning("log_scan_event failed (event lost): %s", e)
    finally:
        pool.putconn(conn)


def get_scan_events(user_id: int | None = None, limit: int = 50) -> list[dict]:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            if user_id:
                cur.execute(
                    "SELECT user_id,filename,reason,layer,ts FROM scan_events "
                    "WHERE user_id=%s ORDER BY ts DESC LIMIT %s", (user_id, limit))
            else:
                cur.execute(
                    "SELECT user_id,filename,reason,layer,ts FROM scan_events "
                    "ORDER BY ts DESC LIMIT %s", (limit,))
            rows = cur.fetchall()
    finally:
        _get_pool().putconn(conn)
    return [{"user_id": r[0], "filename": r[1], "reason": r[2],
             "layer": r[3], "ts": r[4]} for r in rows]


def get_scan_stats() -> dict:
    conn = _get_pool().getconn()
    try:
        with conn.cursor() as cur:
            day_ago = time.time() - 86400
            cur.execute("SELECT COUNT(*) FROM scan_events WHERE ts>=%s", (day_ago,))
            today = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM scan_events")
            total = cur.fetchone()[0]
            cur.execute("SELECT layer,COUNT(*) FROM scan_events GROUP BY layer ORDER BY COUNT(*) DESC")
            by_layer = {r[0]: r[1] for r in cur.fetchall()}
    finally:
        _get_pool().putconn(conn)
    return {"today": today, "total": total, "by_layer": by_layer}
