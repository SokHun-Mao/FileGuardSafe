"""Central multi-layer scanner shared by bot.py and userbot.py.

Layers (fast -> slow):
  1. rules.check_file   — extension / MIME / double-extension  (no download)
  2. archives           — look inside ZIP/TAR for dangerous files
  3. VirusTotal         — real content scan by 70+ AV engines (catches
                          renamed / unknown / new malware regardless of type)

Links in message text are scanned separately via links.scan_text().
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

import rules

log = logging.getLogger("scanner")


@dataclass
class ScanConfig:
    keep_archives: bool = True
    archive_scan: bool = True
    vt_enabled: bool = False
    vt_api_key: str = ""
    vt_max_mb: float = 32.0
    vt_upload_unknown: bool = False

    @classmethod
    def from_env(cls) -> "ScanConfig":
        def flag(name, default):
            return os.getenv(name, default).strip().lower() in {"1", "true", "yes"}

        api = os.getenv("VT_API_KEY", "").strip()
        return cls(
            keep_archives=flag("KEEP_ARCHIVES", "true"),
            archive_scan=flag("ARCHIVE_SCAN", "true"),
            vt_enabled=flag("VT_SCAN", "false") and bool(api),
            vt_api_key=api,
            vt_max_mb=float(os.getenv("VT_MAX_MB", "32") or "32"),
            vt_upload_unknown=flag("VT_UPLOAD_UNKNOWN", "false"),
        )


@dataclass
class Verdict:
    block: bool
    reason: str
    detail: str = ""     # e.g. a VirusTotal permalink
    layer: str = ""      # which layer decided


# data_loader: async callable that downloads the file bytes on demand,
# returning bytes or None (too big / failed). Called at most once.
DataLoader = Callable[[], Awaitable[Optional[bytes]]]


async def scan_file(
    filename: Optional[str],
    mime: Optional[str],
    size_bytes: int,
    data_loader: DataLoader,
    cfg: ScanConfig,
    *,
    skip_name_rules: bool = False,
) -> Verdict:
    """Scan a file through all layers.

    skip_name_rules=True is used for TRUSTED senders: we do NOT block on file
    type / archive contents, but we STILL run VirusTotal on the real content —
    so a hacked trusted account that sends actual malware is still caught.
    """
    # ---- Layer 1: name / MIME rules (instant, no download) ----
    if not skip_name_rules:
        block, reason = rules.check_file(filename, mime)
        if block:
            return Verdict(True, reason, layer="rules")

    is_archive = rules.is_archive(filename)
    need_bytes = (
        (is_archive and cfg.archive_scan and not skip_name_rules)
        or (cfg.vt_enabled and size_bytes <= cfg.vt_max_mb * 1024 * 1024)
    )

    data: Optional[bytes] = None
    if need_bytes:
        try:
            data = await data_loader()
        except Exception as e:  # noqa: BLE001
            log.warning("download for deep scan failed: %s", e)
            data = None

    # ---- Layer 2: look inside archives ----
    if is_archive and cfg.archive_scan and not skip_name_rules and data is not None:
        import archives
        a_block, a_reason = archives.inspect_archive(filename, data)
        if a_block:
            return Verdict(True, a_reason, layer="archive")
        # If we can't look inside (rar/7z) and policy says don't keep archives:
        if not cfg.keep_archives and "cannot inspect" in a_reason:
            return Verdict(True, f"un-inspectable archive — {a_reason}", layer="archive")

    # ---- Layer 3: VirusTotal content scan ----
    if cfg.vt_enabled and data is not None:
        import virustotal
        res = await virustotal.scan_bytes(
            data, cfg.vt_api_key, upload_unknown=cfg.vt_upload_unknown
        )
        if res.found and res.is_dangerous:
            return Verdict(True, res.summary(), detail=res.permalink, layer="virustotal")
        if res.found:
            log.info("VirusTotal clean: %s", res.summary())

    # Archive that we chose to keep but couldn't deep-scan -> allow, but note it.
    if is_archive and cfg.keep_archives:
        return Verdict(False, "archive kept (not blocked)", layer="archive")

    return Verdict(False, "clean", layer="rules")
