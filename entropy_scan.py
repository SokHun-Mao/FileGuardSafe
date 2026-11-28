"""Script entropy analysis — catches obfuscated / encoded malware payloads.

High-entropy strings inside .js/.vbs/.ps1/.bat files typically mean:
  - Base64-encoded shellcode or PE drop
  - XOR / RC4 obfuscated payload
  - PowerShell -EncodedCommand (-enc)
  - eval / Execute of encoded blob (JScript/VBScript dropper)

No external dependencies — pure stdlib.
"""
from __future__ import annotations

import math
import re

_SCRIPT_EXTS = {".js", ".jse", ".vbs", ".vbe", ".ps1", ".psm1",
                ".bat", ".cmd", ".hta", ".wsf", ".wsh"}

_HIGH_ENTROPY   = 4.8   # bits/char — base64 of random bytes ≈ 6, English text ≈ 4
_MIN_TOKEN_LEN  = 60    # only analyse strings at least this long
_HIT_THRESHOLD  = 2     # need this many high-entropy tokens to flag


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def check(filename: str | None, data: bytes) -> tuple[bool, str]:
    """Return (block, reason). Never raises."""
    name = (filename or "").lower()
    ext = ("." + name.rsplit(".", 1)[-1]) if "." in name else ""
    if ext not in _SCRIPT_EXTS:
        return False, ""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return False, ""

    text_low = text.lower()

    # PowerShell encoded command (always suspicious)
    if re.search(r"-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{20}", text, re.IGNORECASE):
        return True, "PowerShell -EncodedCommand — obfuscated script"

    # eval / Execute of a large string (JScript / VBScript dropper)
    if re.search(r"(?:eval|execute)\s*\(", text, re.IGNORECASE):
        blobs = re.findall(r'["\'][A-Za-z0-9+/=]{100,}["\']', text)
        if blobs:
            return True, f"Script eval() ជាមួយ encoded blob ({len(blobs)} ដង) — dropper"

    # WScript.Shell / ActiveXObject (common in JScript/VBS malware)
    shell_calls = len(re.findall(r"wscript\.shell|shell\.run|activexobject", text_low))
    dl_calls    = len(re.findall(r"xmlhttp|winhttprequest|downloadfile|urlmon", text_low))
    if shell_calls and dl_calls:
        return True, "Script: WScript.Shell + network download — dropper"

    # High-entropy string blocks (base64 / hex encoded payload)
    tokens = re.findall(r"[A-Za-z0-9+/=]{" + str(_MIN_TOKEN_LEN) + r",}", text)
    high_e = [t for t in tokens if _shannon(t) >= _HIGH_ENTROPY]
    if len(high_e) >= _HIT_THRESHOLD:
        return True, (f"Script មាន encoded payload "
                      f"({len(high_e)} high-entropy strings) — obfuscated malware")

    return False, ""
