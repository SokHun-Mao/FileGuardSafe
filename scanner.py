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
    archive_max_mb: float = 50.0   # never pull a bigger archive into memory
    block_encrypted: bool = True   # block password-protected archives
    block_uninspectable: bool = True   # block (delete) archives we can't inspect
    doc_scan: bool = True          # PDF/Office structural heuristics
    doc_max_mb: float = 20.0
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
            archive_max_mb=float(os.getenv("ARCHIVE_MAX_MB", "15") or "15"),
            block_encrypted=flag("BLOCK_ENCRYPTED_ARCHIVES", "true"),
            block_uninspectable=flag("BLOCK_UNINSPECTABLE", "false"),
            doc_scan=flag("DOC_SCAN", "true"),
            doc_max_mb=float(os.getenv("DOC_MAX_MB", "10") or "10"),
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

_YARA_MAX_BYTES = int(os.getenv("YARA_MAX_MB", "20")) * 1024 * 1024

_DOC_EXTS = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
    ".doc", ".xls", ".ppt", ".ppsx", ".dotx", ".rtf",
}


def _is_document(filename: Optional[str]) -> bool:
    name = (filename or "").lower()
    return any(name.endswith(e) for e in _DOC_EXTS)


async def scan_file(
    filename: Optional[str],
    mime: Optional[str],
    size_bytes: int,
    data_loader: DataLoader,
    cfg: ScanConfig,
    *,
    skip_name_rules: bool = False,
    head_loader: Optional[DataLoader] = None,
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

    # ---- Fast path: uninspectable archive → block/warn BEFORE any download ----
    # e.g. .rar on Render (no unrar binary), .z, .ace, .arj ...
    # Downloading 18MB only to discover we can't open it wastes seconds and RAM.
    if is_archive and cfg.archive_scan and not skip_name_rules:
        import archives as _arch
        if not _arch.can_inspect(filename):
            ext = (filename or "").rsplit(".", 1)[-1].upper() if "." in (filename or "") else "archive"
            uninsp_msg = f"archive ប្រភេទ {ext} — scan ខាងក្នុងមិនបាន (Zero Trust: block)"
            if cfg.block_uninspectable:
                return Verdict(True, uninsp_msg, layer="archive")
            else:
                return Verdict(False, uninsp_msg, layer="archive-warn")

    # Decide whether to download the content for a deep scan. Guard against
    # pulling a huge file into memory (would OOM-crash the process, e.g. on a
    # 512MB host). A size of 0 means "unknown" — treat as too big to be safe.
    archive_cap = cfg.archive_max_mb * 1024 * 1024
    vt_cap      = cfg.vt_max_mb * 1024 * 1024
    doc_cap     = cfg.doc_max_mb * 1024 * 1024
    yara_cap    = _YARA_MAX_BYTES
    pe_cap      = 20 * 1024 * 1024  # 20 MB
    # size_bytes==0 means Telegram didn't report a size (unknown).
    # Treat unknown size as scannable for head-based checks (safe: head_loader caps at 1MB).
    # Only skip full download for unknown-size files (could be huge).
    size_known = size_bytes > 0
    want_archive = (
        is_archive and cfg.archive_scan and not skip_name_rules
        and size_known and size_bytes <= archive_cap
    )
    is_doc = _is_document(filename)
    want_doc = (
        cfg.doc_scan and is_doc and not skip_name_rules
        and size_known and size_bytes <= doc_cap
    )
    want_vt   = cfg.vt_enabled and size_known and size_bytes <= vt_cap
    # YARA: scan if size known-small OR size unknown (head_loader caps at 1MB so safe)
    want_yara = not skip_name_rules and (not size_known or size_bytes <= yara_cap)
    # PE analysis only on files that look like Windows executables
    _pe_exts = {".exe", ".dll", ".sys", ".scr", ".drv", ".cpl", ".ocx", ".com"}
    want_pe = (not skip_name_rules
               and size_known and size_bytes <= pe_cap
               and any((filename or "").lower().endswith(e) for e in _pe_exts))
    # Full download needed only for archive/doc/PE/VT — YARA uses head bytes only
    need_full  = want_archive or want_vt or want_doc or want_pe
    need_bytes = need_full or want_yara

    # Large archive: too big for full download — try header-only peek instead.
    # ZIP/RAR store file headers at the START, so 300KB is enough to list contents.
    # 7z / tar+compress store headers elsewhere — fall back to warn-only for those.
    if is_archive and cfg.archive_scan and not skip_name_rules and not want_archive and size_known:
        mb = round(size_bytes / 1024 / 1024, 1)
        # Filename-level check first (catches payload.exe.zip instantly, no download)
        name_block, name_reason = rules.check_file(filename, mime)
        if name_block:
            log.info("large archive but dangerous name (%sMB) — block by name", mb)
            return Verdict(True, name_reason, layer="rules")
        # Try header peek: download 300KB, list inner filenames, check extensions
        if head_loader is not None:
            try:
                import archives as _arch_peek
                peek_bytes = await head_loader()  # already capped at 1MB
                inner_names = _arch_peek.peek_archive_names(filename, peek_bytes or b"")
                if inner_names is not None:
                    peek_block, peek_reason = _arch_peek.check_peeked_names(inner_names)
                    if peek_block:
                        log.info("large archive header peek → dangerous inner file — block")
                        return Verdict(True, peek_reason, layer="archive-peek")
                    log.info("large archive header peek → %d inner files, all safe names — warn", len(inner_names))
                    return Verdict(
                        False,
                        f"archive ធំ {mb}MB · ស្គេន {len(inner_names)} files ខាងក្នុង — ឈ្មោះទាំងអស់ safe",
                        layer="archive-warn",
                    )
            except Exception as _e:
                log.debug("archive peek failed: %s", _e)
        log.info("archive too large (%sMB) and unpeekable — warn only", mb)
        return Verdict(
            False,
            f"archive ធំ {mb}MB — មិនអាច scan ខាងក្នុងបាន · download តែបើជឿជាក់អ្នកផ្ញើ",
            layer="archive-warn",
        )

    data: Optional[bytes] = None
    if need_full:
        # Full file download (archive inspect / doc / PE / VT)
        try:
            data = await data_loader()
        except Exception as e:  # noqa: BLE001
            log.warning("download for deep scan failed: %s", e)
            data = None
    elif want_yara and head_loader is not None:
        # Head-only: 1 MB is enough for YARA + magic bytes — much faster
        try:
            data = await head_loader()
        except Exception as e:  # noqa: BLE001
            log.warning("head download failed: %s", e)
            data = None

    # ---- Layer 1.5: content magic bytes (catches a renamed/disguised
    #      executable, e.g. malware.exe sent as "photo.jpg"). Cheap: uses the
    #      already-downloaded data, or fetches just the first bytes. ----
    _fetched_head: Optional[bytes] = None  # cached so Layer 2.9 can reuse it
    if not skip_name_rules:
        import archives
        head = (data[:64] if data else None)
        if head is None and head_loader is not None:
            try:
                _fetched_head = await head_loader()
                head = _fetched_head
            except Exception as e:  # noqa: BLE001
                log.warning("head fetch failed: %s", e)
                head = None
        if head:
            label = archives.executable_label(head)
            if label:
                return Verdict(True, f"ឯកសារលាក់ខ្លួន — {label} (rename extension)",
                               layer="content")

    # ---- Layer 2: look inside archives ----
    if want_archive and data is not None:
        import archives
        a_block, a_reason = archives.inspect_archive(filename, data, cfg.block_encrypted)
        if a_block:
            # "Zero Trust" block from uninspectable archive (RAR/ACE/etc.)
            # Check if seller wants warn-only instead of delete.
            is_uninspectable = ("Zero Trust: block" in a_reason
                                or "unrar binary" in a_reason
                                or "rarfile library" in a_reason)
            if is_uninspectable and not cfg.block_uninspectable:
                # Warn the customer but do NOT delete — file may be legitimate.
                return Verdict(False, a_reason, layer="archive-warn")
            return Verdict(True, a_reason, layer="archive")
        # If we can't look inside and policy says don't keep archives:
        if not cfg.keep_archives and "cannot inspect" in a_reason:
            return Verdict(True, f"un-inspectable archive — {a_reason}", layer="archive")

    # ---- Layer 2.5: document heuristics (malicious PDF / Office macros) ----
    if want_doc and data is not None:
        import docscan
        d_block, d_reason = docscan.scan_document(filename, data)
        if d_block:
            return Verdict(True, d_reason, layer="document")

    # ---- Layer 2.6: Script entropy (obfuscated JS/VBS/PS1 dropper) ----
    if data is not None and not skip_name_rules:
        import entropy_scan
        ent_block, ent_reason = entropy_scan.check(filename, data)
        if ent_block:
            return Verdict(True, ent_reason, layer="entropy")

    # ---- Layer 2.7: PE deep analysis (packed exe, dangerous imports) ----
    if want_pe and data is not None:
        import pe_scan
        pe_block, pe_reason = pe_scan.check(filename, data)
        if pe_block:
            return Verdict(True, pe_reason, layer="pe-analysis")

    # ---- Layer 2.8: ClamAV (offline, traditional AV — VPS only) ----
    if data is not None:
        import clamav_scan
        clam_block, clam_reason = clamav_scan.check(data)
        if clam_block:
            return Verdict(True, clam_reason, layer="clamav")

    # ---- Layer 2.9: YARA rules (offline, no API, no limit) ----
    if want_yara and data is not None:
        import yara_scan
        yara_block, yara_reason = yara_scan.check(data)
        if yara_block:
            return Verdict(True, yara_reason, layer="yara")
    elif not want_yara and not skip_name_rules:
        # File too large for full YARA — run on first 1 MB only.
        # Prefer data already in memory; fall back to cached head; last resort: re-fetch.
        try:
            if data is not None:
                large_head = data[:1024 * 1024]
            elif _fetched_head is not None:
                large_head = _fetched_head
            elif head_loader is not None:
                large_head = await head_loader()
            else:
                large_head = None
            if large_head and len(large_head) > 64:
                import yara_scan
                yara_block, yara_reason = yara_scan.check(large_head)
                if yara_block:
                    return Verdict(True, yara_reason + " (partial scan)", layer="yara")
        except Exception as _e:  # noqa: BLE001
            log.debug("large-file YARA head scan failed: %s", _e)

    # ---- Layer 3: Hash lookup + VirusTotal content scan ----
    # Order: SHA-256 cache → MalwareBazaar (free/unlimited) → VirusTotal (quota).
    # MB catches known malware for free; VT only runs for new/unknown files.
    # Skip MB for head-only data (hash of 1MB != hash of full file — unreliable).
    run_mb = data is not None and need_full
    if run_mb:
        import scan_cache, malwarebazaar
        digest = scan_cache.sha256_of(data)

        cached = scan_cache.get(digest)
        if cached is not None:
            if cached.get("block"):
                return Verdict(True, cached["reason"], layer=cached.get("layer", "cache"))
            log.info("cache hit (clean): %s…", digest[:16])
        else:
            # MalwareBazaar: free hash lookup, no quota consumed
            mb_block, mb_reason = await malwarebazaar.lookup(digest)
            if mb_block:
                scan_cache.put(digest, {"block": True, "reason": mb_reason, "layer": "malwarebazaar"})
                return Verdict(True, mb_reason, layer="malwarebazaar")

            # VirusTotal: only when enabled + quota available
            if want_vt and run_mb:
                import virustotal
                res = await virustotal.scan_bytes(
                    data, cfg.vt_api_key, upload_unknown=cfg.vt_upload_unknown
                )
                if res.found and res.is_dangerous:
                    reason = res.summary()
                    scan_cache.put(digest, {"block": True, "reason": reason, "layer": "virustotal"})
                    return Verdict(True, reason, detail=res.permalink, layer="virustotal")
                if res.found:
                    log.info("VirusTotal clean: %s", res.summary())
                    scan_cache.put(digest, {"block": False, "reason": "clean", "layer": "virustotal"})

    # Archive that we chose to keep but couldn't deep-scan -> allow, but note it.
    if is_archive and cfg.keep_archives:
        return Verdict(False, "archive kept (not blocked)", layer="archive")

    return Verdict(False, "clean", layer="rules")
