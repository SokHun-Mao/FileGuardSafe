"""SHA-256 → scan result cache backed by PostgreSQL.

Uses DATABASE_URL env var (same DB as storage.py).
Falls back gracefully (cache miss) if DB is unavailable.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

import psycopg2
import psycopg2.pool

CACHE_TTL = int(os.getenv("SCAN_CACHE_TTL", str(24 * 3600)))  # 24 h

_DATABASE_URL = os.getenv("DATABASE_URL", "")
_pool: "psycopg2.pool.ThreadedConnectionPool | None" = None
_pool_lock = threading.Lock()


def _ensure_ssl(url: str) -> str:
    if "sslmode" not in url and url.startswith(("postgres://", "postgresql://")):
        sep = "&" if "?" in url else "?"
        return url + sep + "sslmode=require"
    return url


def _get_pool() -> "psycopg2.pool.ThreadedConnectionPool | None":
    global _pool
    if not _DATABASE_URL:
        return None
    if _pool is not None:
        return _pool
    with _pool_lock:
        if _pool is None:
            url = _ensure_ssl(_DATABASE_URL)
            p = psycopg2.pool.ThreadedConnectionPool(1, 5, url)
            try:
                _init_schema(p)
            except Exception:
                p.closeall()
                return None
            _pool = p
    return _pool


def _init_schema(pool: "psycopg2.pool.ThreadedConnectionPool") -> None:
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_cache (
                    sha256 TEXT PRIMARY KEY,
                    result TEXT,
                    ts     DOUBLE PRECISION
                )
            """)
        conn.commit()
    finally:
        pool.putconn(conn)


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get(sha256: str) -> dict | None:
    """Return cached result dict or None (miss / expired / DB unavailable)."""
    try:
        pool = _get_pool()
        if pool is None:
            return None
        conn = pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT result, ts FROM scan_cache WHERE sha256 = %s", (sha256,)
                )
                row = cur.fetchone()
        finally:
            pool.putconn(conn)
        if not row:
            return None
        if time.time() - row[1] > CACHE_TTL:
            return None
        return json.loads(row[0])
    except Exception:
        return None


def put(sha256: str, result: dict) -> None:
    """Store a scan result (block=True/False, reason, layer)."""
    try:
        pool = _get_pool()
        if pool is None:
            return
        conn = pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO scan_cache (sha256, result, ts)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (sha256) DO UPDATE SET
                        result = EXCLUDED.result,
                        ts     = EXCLUDED.ts
                """, (sha256, json.dumps(result), time.time()))
            conn.commit()
        finally:
            pool.putconn(conn)
    except Exception:
        pass


def prune() -> None:
    """Delete expired rows (call periodically to keep DB small)."""
    try:
        pool = _get_pool()
        if pool is None:
            return
        cutoff = time.time() - CACHE_TTL
        conn = pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM scan_cache WHERE ts < %s", (cutoff,))
            conn.commit()
        finally:
            pool.putconn(conn)
    except Exception:
        pass
