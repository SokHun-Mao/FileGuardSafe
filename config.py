"""Shared config read/write for FileGuard (used by the GUI and the CLI wizard).

Config lives in .env.userbot next to the program. Keeping it in one place means
the GUI, the setup wizard and the guard all read/write the same file.
"""

from __future__ import annotations

import os

try:
    from dotenv import dotenv_values
except Exception:  # noqa: BLE001
    def dotenv_values(_):  # type: ignore
        return {}

ENV_FILE = ".env.userbot"

DEFAULTS = {
    "ON_DETECT": "delete_warn",
    "WATCH_GROUPS": "true",
    "GROUP_NO_ADMIN_ACTION": "both",
    "CHECK_LINKS": "true",
    "ARCHIVE_SCAN": "true",
    "KEEP_ARCHIVES": "true",
    "ARCHIVE_MAX_MB": "50",
    "BLOCK_ENCRYPTED_ARCHIVES": "true",
    "DOC_SCAN": "true",
    "DOC_MAX_MB": "20",
    "VT_SCAN": "false",
    "VT_API_KEY": "",
    "VT_MAX_MB": "32",
    "VT_UPLOAD_UNKNOWN": "false",
}


def load_config(path: str = ENV_FILE) -> dict:
    data = dict(dotenv_values(path)) if os.path.exists(path) else {}
    return {k: v for k, v in data.items() if v is not None}


def save_config(values: dict, path: str = ENV_FILE) -> str:
    existing = load_config(path)
    existing.update(values)
    for k, v in DEFAULTS.items():
        existing.setdefault(k, v)
    with open(path, "w", encoding="utf-8") as f:
        f.write("# FileGuard config — keep this file private (holds your login).\n")
        for k, v in existing.items():
            f.write(f"{k}={v}\n")
    return os.path.abspath(path)


def is_configured(path: str = ENV_FILE) -> bool:
    c = load_config(path)
    return bool(c.get("API_ID") and c.get("API_HASH") and c.get("SESSION_STRING"))
