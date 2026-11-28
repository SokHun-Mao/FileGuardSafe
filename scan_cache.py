"""SHA-256 → scan result cache backed by SQLite.

Avoids re-scanning the same file bytes within the TTL window.
Same hash = same file content = no need to call VT again.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time

CACHE_DB = os.getenv("SCAN_CACHE_DB", "scan_cache.db")
CACHE_TTL = int(os.getenv("SCAN_CACHE_TTL", str(24 * 3600)))  # 24 h


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(CACHE_DB)
    con.execute(
        "CREATE TABLE IF NOT EXISTS cache ("
        " sha256 TEXT PRIMARY KEY,"
        " result TEXT,"
        " ts REAL)"
    )
    return con


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get(sha256: str) -> dict | None:
    """Return cached result dict or None (miss / expired)."""
    try:
        with _db() as con:
            row = con.execute(
                "SELECT result, ts FROM cache WHERE sha256=?", (sha256,)
            ).fetchone()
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
        with _db() as con:
            con.execute(
                "INSERT INTO cache (sha256, result, ts) VALUES (?,?,?)"
                " ON CONFLICT(sha256) DO UPDATE SET"
                "   result=excluded.result, ts=excluded.ts",
                (sha256, json.dumps(result), time.time()),
            )
    except Exception:
        pass


def prune() -> None:
    """Delete expired rows (call periodically to keep DB small)."""
    try:
        cutoff = time.time() - CACHE_TTL
        with _db() as con:
            con.execute("DELETE FROM cache WHERE ts < ?", (cutoff,))
    except Exception:
        pass
