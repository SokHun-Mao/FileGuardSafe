"""ClamAV scanner — offline, free forever, no API key, no rate limit.

Connects to the local clamd daemon via Unix socket or TCP.
Falls back gracefully when ClamAV is not installed / not running.

Setup (Linux VPS):
    apt install clamav clamav-daemon
    freshclam          # update signatures
    systemctl enable --now clamav-daemon

Setup (macOS dev):
    brew install clamav && freshclam

Environment:
    CLAMD_SOCKET  — Unix socket path (default: /var/run/clamav/clamd.ctl)
    CLAMD_HOST    — TCP host (default: 127.0.0.1)
    CLAMD_PORT    — TCP port (default: 3310)
    CLAMD_TIMEOUT — seconds (default: 30)
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("clamav")

_SOCKET  = os.getenv("CLAMD_SOCKET",  "/var/run/clamav/clamd.ctl")
_HOST    = os.getenv("CLAMD_HOST",    "127.0.0.1")
_PORT    = int(os.getenv("CLAMD_PORT",    "3310"))
_TIMEOUT = int(os.getenv("CLAMD_TIMEOUT", "30"))

_cd = None          # cached pyclamd instance
_unavailable = False  # set True after first failed connect so we stop retrying


def _client():
    global _cd, _unavailable
    if _unavailable:
        return None
    if _cd is not None:
        return _cd
    try:
        import pyclamd  # type: ignore
    except ImportError:
        log.debug("pyclamd not installed — ClamAV scan disabled")
        _unavailable = True
        return None
    # Try Unix socket first (faster, same host), then TCP.
    for attempt in ("socket", "tcp"):
        try:
            if attempt == "socket" and os.path.exists(_SOCKET):
                cd = pyclamd.ClamdUnixSocket(filename=_SOCKET, timeout=_TIMEOUT)
            else:
                cd = pyclamd.ClamdNetworkSocket(host=_HOST, port=_PORT, timeout=_TIMEOUT)
            cd.ping()
            _cd = cd
            version = cd.version()
            log.info("ClamAV connected (%s): %s", attempt, version)
            return _cd
        except Exception:
            continue
    log.debug("ClamAV daemon not reachable — scan disabled")
    _unavailable = True
    return None


def check(data: bytes) -> tuple[bool, str]:
    """Scan bytes with ClamAV. Returns (block, reason). Never raises."""
    cd = _client()
    if cd is None or not data:
        return False, ""
    try:
        result = cd.scan_stream(data)
        if result is None:
            return False, ""   # clean
        # result = {'stream': ('FOUND', 'Virus.Name')} or ('ERROR', msg)
        status, name = next(iter(result.values()))
        if status == "FOUND":
            return True, f"ClamAV: {name}"
        return False, ""
    except Exception as e:
        log.debug("ClamAV scan error: %s", e)
        # Reset so we reconnect on next call (daemon may have restarted).
        global _cd
        _cd = None
        return False, ""
