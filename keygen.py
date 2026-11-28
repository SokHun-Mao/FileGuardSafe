"""License key generator — SELLER TOOL (keep private, do NOT ship to customers).

Ed25519-signed license keys: you sign with a PRIVATE key that only you have;
the product verifies with the embedded PUBLIC key. Customers cannot forge or
edit a key (change the expiry, etc.) without your private key.

First time:
    python keygen.py init
        -> creates license_private_key.pem (keep secret!) and prints the
           PUBLIC key line to paste into licensing.py

Make a key to sell:
    python keygen.py make --customer "Sok Dara" --days 365 --features group,userbot
        -> prints the license key you give the customer
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRIVATE_KEY_FILE = "license_private_key.pem"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def cmd_init() -> None:
    if os.path.exists(PRIVATE_KEY_FILE):
        print(f"{PRIVATE_KEY_FILE} already exists — not overwriting.")
        priv = _load_private()
    else:
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with open(PRIVATE_KEY_FILE, "wb") as f:
            f.write(pem)
        print(f"[OK] Private key saved to {PRIVATE_KEY_FILE} (KEEP THIS SECRET).")

    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    print("\nPaste this line into licensing.py:\n")
    print(f'PUBLIC_KEY_HEX = "{pub_hex}"')


def _load_private() -> Ed25519PrivateKey:
    with open(PRIVATE_KEY_FILE, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def cmd_make(customer: str, days: int, features: str) -> None:
    priv = _load_private()
    exp = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    feats = [x.strip() for x in features.split(",") if x.strip()]
    payload = {
        "c": customer,
        "exp": exp,
        "f": feats,
        "id": secrets.token_hex(4),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = priv.sign(raw)
    key = f"FGS.{_b64u(raw)}.{_b64u(sig)}"
    print("\n[OK] License key (give this to the customer):\n")
    print(key)
    print(f"\nCustomer: {customer} | Expires: {exp} | Features: {feats}\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="FileGuard license key generator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create keypair + print public key")
    mk = sub.add_parser("make", help="generate a license key")
    mk.add_argument("--customer", required=True)
    mk.add_argument("--days", type=int, default=365)
    mk.add_argument("--features", default="group,userbot")
    args = ap.parse_args()

    if args.cmd == "init":
        cmd_init()
    elif args.cmd == "make":
        cmd_make(args.customer, args.days, args.features)


if __name__ == "__main__":
    main()
