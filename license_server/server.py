"""FileGuard License Server — revocation + issuing authority (SELLER-hosted).

Runs on your own server (Render/VPS). It:
  • issues signed license keys (same Ed25519 key as keygen.py),
  • stores them in SQLite so you can REVOKE a key (refund, piracy, non-payment),
  • lets the product phone-home to check a key is still valid.

Endpoints:
  POST /admin/create   {customer, days, features}      (header X-Admin-Token)
  POST /admin/revoke   {key_id}                         (header X-Admin-Token)
  POST /admin/unrevoke {key_id}                         (header X-Admin-Token)
  GET  /admin/list                                      (header X-Admin-Token)
  GET  /validate/<key_id>     -> {valid, revoked, expires, customer}
  POST /webhook/payment  {provider stub}  -> auto-issue on paid (wire to Stripe/ABA)

Env:
  ADMIN_TOKEN          : secret for admin endpoints (required)
  PRIVATE_KEY_PEM      : the Ed25519 private key PEM text (or PRIVATE_KEY_FILE path)
  PRIVATE_KEY_FILE     : path to license_private_key.pem (default)
  DB_PATH              : sqlite file (default licenses.db)
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import secrets
import sqlite3

from flask import Flask, jsonify, request
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

app = Flask(__name__)

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "").strip()
DB_PATH = os.getenv("DB_PATH", "licenses.db")


def _load_private() -> Ed25519PrivateKey:
    pem = os.getenv("PRIVATE_KEY_PEM", "").strip()
    if pem:
        return serialization.load_pem_private_key(pem.encode(), password=None)
    path = os.getenv("PRIVATE_KEY_FILE", "license_private_key.pem")
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "CREATE TABLE IF NOT EXISTS licenses ("
        " key_id TEXT PRIMARY KEY, customer TEXT, expires TEXT,"
        " features TEXT, revoked INTEGER DEFAULT 0, created TEXT)"
    )
    return con


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _sign_license(customer: str, days: int, features: list[str]) -> tuple[str, str]:
    priv = _load_private()
    key_id = secrets.token_hex(4)
    exp = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    payload = {"c": customer, "exp": exp, "f": features, "id": key_id}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = priv.sign(raw)
    key = f"FGS.{_b64u(raw)}.{_b64u(sig)}"
    with _db() as con:
        con.execute(
            "INSERT OR REPLACE INTO licenses VALUES (?,?,?,?,0,?)",
            (key_id, customer, exp, ",".join(features), dt.datetime.utcnow().isoformat()),
        )
    return key, key_id


def _require_admin() -> bool:
    return bool(ADMIN_TOKEN) and request.headers.get("X-Admin-Token", "") == ADMIN_TOKEN


@app.post("/admin/create")
def admin_create():
    if not _require_admin():
        return jsonify(error="unauthorized"), 401
    body = request.get_json(force=True, silent=True) or {}
    customer = str(body.get("customer", "")).strip() or "customer"
    days = int(body.get("days", 365))
    features = body.get("features") or ["userbot", "group"]
    if isinstance(features, str):
        features = [x.strip() for x in features.split(",") if x.strip()]
    key, key_id = _sign_license(customer, days, features)
    return jsonify(key=key, key_id=key_id, customer=customer, days=days, features=features)


@app.post("/admin/revoke")
def admin_revoke():
    if not _require_admin():
        return jsonify(error="unauthorized"), 401
    key_id = str((request.get_json(force=True, silent=True) or {}).get("key_id", "")).strip()
    with _db() as con:
        cur = con.execute("UPDATE licenses SET revoked=1 WHERE key_id=?", (key_id,))
    return jsonify(revoked=key_id, updated=cur.rowcount)


@app.post("/admin/unrevoke")
def admin_unrevoke():
    if not _require_admin():
        return jsonify(error="unauthorized"), 401
    key_id = str((request.get_json(force=True, silent=True) or {}).get("key_id", "")).strip()
    with _db() as con:
        cur = con.execute("UPDATE licenses SET revoked=0 WHERE key_id=?", (key_id,))
    return jsonify(unrevoked=key_id, updated=cur.rowcount)


@app.get("/admin/list")
def admin_list():
    if not _require_admin():
        return jsonify(error="unauthorized"), 401
    with _db() as con:
        rows = con.execute(
            "SELECT key_id, customer, expires, features, revoked, created "
            "FROM licenses ORDER BY created DESC"
        ).fetchall()
    return jsonify(licenses=[
        {"key_id": r[0], "customer": r[1], "expires": r[2], "features": r[3],
         "revoked": bool(r[4]), "created": r[5]} for r in rows
    ])


@app.get("/validate/<key_id>")
def validate(key_id: str):
    with _db() as con:
        row = con.execute(
            "SELECT customer, expires, revoked FROM licenses WHERE key_id=?",
            (key_id,),
        ).fetchone()
    if not row:
        # Unknown key_id: offline keys made with keygen.py aren't in the DB.
        # Treat as valid (signature already verified client-side), not revoked.
        return jsonify(valid=True, revoked=False, known=False)
    customer, expires, revoked = row
    expired = dt.date.fromisoformat(expires) < dt.date.today()
    return jsonify(valid=(not revoked and not expired), revoked=bool(revoked),
                   expires=expires, customer=customer, known=True)


@app.post("/webhook/payment")
def webhook_payment():
    """Stub: wire this to Stripe / ABA / Wing. On a verified paid event, issue a
    license automatically and email/return it. Protected by a provider secret."""
    secret = os.getenv("PAYMENT_WEBHOOK_SECRET", "")
    if not secret or request.headers.get("X-Webhook-Secret", "") != secret:
        return jsonify(error="unauthorized"), 401
    body = request.get_json(force=True, silent=True) or {}
    customer = str(body.get("customer", "paid-customer"))
    days = int(body.get("days", 365))
    key, key_id = _sign_license(customer, days, ["userbot", "group"])
    # TODO: email the key to the customer here.
    return jsonify(key=key, key_id=key_id)


@app.get("/")
def health():
    return "FileGuard License Server OK"


if __name__ == "__main__":
    if not ADMIN_TOKEN:
        print("WARNING: ADMIN_TOKEN not set — admin endpoints are disabled.")
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
