"""PE (Windows executable) deep analysis — offline, no API.

Uses pefile to inspect:
  1. Section entropy > 7.2  → packed / encrypted (UPX, custom packer)
  2. Dangerous API imports   → RAT / injector / credential stealer behaviour
  3. Anomalous PE structure  → hollowed / tampered executable

Falls back gracefully when pefile is not installed.
"""
from __future__ import annotations

import logging

log = logging.getLogger("pe_scan")

# APIs that have no legitimate use in normal apps but are common in malware.
_DANGEROUS: set[str] = {
    # Process injection
    "CreateRemoteThread", "CreateRemoteThreadEx", "RtlCreateUserThread",
    "NtCreateThreadEx", "ZwCreateThreadEx", "NtSetContextThread",
    "ZwUnmapViewOfSection", "NtUnmapViewOfSection",
    # Memory manipulation
    "VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory",
    # Keylogging / hooking
    "SetWindowsHookEx", "GetAsyncKeyState", "GetRawInputData",
    # Credential access
    "LsaRetrievePrivateData", "SAMQueryInformation",
    # Clipboard
    "GetClipboardData", "SetClipboardData",
}

_SUSPICIOUS_SECTION_NAMES: set[str] = {
    # UPX packer sections
    "upx0", "upx1", "upx2",
    # Other known packers
    ".aspack", ".adata", "pebundle", "petite", ".nsp0", ".nsp1",
    "themida", ".vmp0", ".vmp1",
}

_HIGH_ENTROPY = 7.2   # above this → almost certainly packed / encrypted
_DANGER_THRESHOLD = 3  # block when ≥ this many dangerous imports found


def check(filename: str | None, data: bytes) -> tuple[bool, str]:
    """Analyse a PE file. Returns (block, reason). Never raises."""
    if not data or data[:2] != b"MZ":
        return False, ""
    try:
        import pefile  # type: ignore
    except ImportError:
        log.debug("pefile not installed — PE deep scan disabled")
        return False, ""
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:
        log.debug("pefile parse error: %s", e)
        return False, ""

    reasons: list[str] = []

    # --- 1. Section entropy ---
    for section in getattr(pe, "sections", []):
        try:
            entropy = section.get_entropy()
        except Exception:
            continue
        if entropy >= _HIGH_ENTROPY:
            sname = section.Name.decode("utf-8", errors="replace").strip("\x00").strip()
            reasons.append(f"section '{sname}' entropy={entropy:.1f} (packed)")
            break  # one is enough to flag

    # --- 2. Known packer section names ---
    for section in getattr(pe, "sections", []):
        try:
            sname = section.Name.decode("utf-8", errors="replace").strip("\x00").lower()
        except Exception:
            continue
        if sname in _SUSPICIOUS_SECTION_NAMES:
            reasons.append(f"packer section '{sname}'")
            break

    # --- 3. Dangerous API imports ---
    danger_found: list[str] = []
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode("utf-8", errors="replace")
                    if name in _DANGEROUS:
                        danger_found.append(name)
    except Exception:
        pass
    if len(danger_found) >= _DANGER_THRESHOLD:
        reasons.append(f"dangerous imports: {', '.join(danger_found[:5])}")

    # --- 4. Overlay / appended data (common in droppers) ---
    try:
        overlay = pe.get_overlay()
        if overlay and len(overlay) > 50_000:  # > 50KB overlay is suspicious
            # Only flag if combined with other indicators
            if reasons:
                reasons.append(f"overlay {len(overlay)//1024}KB (appended payload?)")
    except Exception:
        pass

    if reasons:
        fname = filename or "PE file"
        return True, f"PE គ្រោះថ្នាក់ ({fname}): {'; '.join(reasons)}"
    return False, ""
