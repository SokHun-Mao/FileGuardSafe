"""YARA-based malware scanner — offline, no API key, no rate limits.

Scans file bytes against YARA rules. Falls back gracefully when
yara-python is not installed (skips scan, never crashes).

Rule file: rules/malware.yar  (built-in)
Extra rules: set YARA_RULES_PATH env var to a .yar file or directory.
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("yara_scan")

_HERE = os.path.dirname(os.path.abspath(__file__))
_BUILTIN = os.path.join(_HERE, "rules", "malware.yar")

_compiled = None   # cached compiled rules
_load_tried = False


def _load() -> object | None:
    global _compiled, _load_tried
    if _load_tried:
        return _compiled
    _load_tried = True
    try:
        import yara  # type: ignore
    except ImportError:
        log.debug("yara-python not installed — YARA scan disabled")
        return None
    try:
        sources: dict[str, str] = {}
        if os.path.isfile(_BUILTIN):
            sources["builtin"] = _BUILTIN
        extra = os.getenv("YARA_RULES_PATH", "").strip()
        if extra and os.path.isfile(extra):
            sources["extra"] = extra
        elif extra and os.path.isdir(extra):
            for f in os.listdir(extra):
                if f.endswith(".yar") or f.endswith(".yara"):
                    sources[f] = os.path.join(extra, f)
        if not sources:
            return None
        _compiled = yara.compile(filepaths=sources)
        log.info("YARA rules loaded (%d source(s))", len(sources))
        return _compiled
    except Exception as e:
        log.warning("YARA rules failed to compile: %s", e)
        return None


def check(data: bytes) -> tuple[bool, str]:
    """Scan bytes with YARA. Returns (block, reason). Never raises."""
    rules = _load()
    if rules is None or not data:
        return False, ""
    try:
        matches = rules.match(data=data)
        if not matches:
            return False, ""
        names = [m.rule for m in matches]
        severity = max(
            (m.meta.get("severity", "medium") for m in matches),
            key=lambda s: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, 1),
        )
        reason = f"YARA: {', '.join(names)} [{severity}]"
        return True, reason
    except Exception as e:
        log.debug("YARA scan error: %s", e)
        return False, ""
