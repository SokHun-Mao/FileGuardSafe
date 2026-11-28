"""License verification (ships with the product).

Verifies Ed25519-signed license keys made by keygen.py. The PUBLIC key below is
safe to distribute; only the holder of the matching PRIVATE key (the seller) can
create valid keys. Customers cannot forge or extend a key.

Offline, no server needed. (Revocation of a leaked key needs an online check —
that is a later add-on; see check_online() stub.)
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

log = logging.getLogger("licensing")

# Public key printed by `python keygen.py init`. Safe to ship.
PUBLIC_KEY_HEX = "75a75e918af7fc5d237f6dfe372c36af6fce996af119e4fc6f0479affb1d206f"


@dataclass
class License:
    customer: str
    expires: dt.date
    features: set[str] = field(default_factory=set)
    key_id: str = ""

    @property
    def days_left(self) -> int:
        return (self.expires - dt.date.today()).days

    def is_valid(self) -> bool:
        return self.days_left >= 0

    def has(self, feature: str) -> bool:
        return feature in self.features


def _b64u_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


class LicenseError(Exception):
    pass


def verify(key: str) -> License:
    """Verify a license key. Raises LicenseError if invalid/forged/expired."""
    key = (key or "").strip()
    parts = key.split(".")
    if len(parts) != 3 or parts[0] != "FGS":
        raise LicenseError("Invalid license format.")

    try:
        raw = _b64u_decode(parts[1])
        sig = _b64u_decode(parts[2])
    except Exception as e:  # noqa: BLE001
        raise LicenseError("Corrupt license key.") from e

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC_KEY_HEX))
    try:
        pub.verify(sig, raw)
    except InvalidSignature as e:
        raise LicenseError("License signature invalid (forged or tampered).") from e

    try:
        payload = json.loads(raw.decode())
        lic = License(
            customer=payload["c"],
            expires=dt.date.fromisoformat(payload["exp"]),
            features=set(payload.get("f", [])),
            key_id=payload.get("id", ""),
        )
    except (KeyError, ValueError) as e:
        raise LicenseError("Malformed license payload.") from e

    if not lic.is_valid():
        raise LicenseError(f"License expired on {lic.expires.isoformat()}.")
    return lic


def check_online(key_id: str, timeout: float = 5.0) -> bool:
    """Ask the license server whether this key_id is still valid (not revoked).

    Fail-OPEN: if LICENSE_SERVER is not set or the server can't be reached, we
    return True so a network blip never disables a paying customer. We return
    False ONLY when the server explicitly says the key is revoked/invalid.
    """
    import os
    import json
    import urllib.request

    base = os.getenv("LICENSE_SERVER", "").strip().rstrip("/")
    if not base or not key_id:
        return True
    try:
        with urllib.request.urlopen(f"{base}/validate/{key_id}", timeout=timeout) as r:
            data = json.loads(r.read().decode())
    except Exception as e:  # noqa: BLE001
        log.warning("online license check failed (allowing): %s", e)
        return True
    if data.get("revoked"):
        return False
    return bool(data.get("valid", True))
