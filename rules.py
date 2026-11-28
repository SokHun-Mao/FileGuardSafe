"""Detection rules for dangerous / malware-style files.

The bot deletes a message when a document it carries matches any rule here.
Rules are intentionally conservative-by-category: anything executable,
script-like, or a known malware-delivery container is removed.
"""

from __future__ import annotations

import os

# File extensions that can run code or are common malware carriers.
# Lower-case, including the leading dot.
DANGEROUS_EXTENSIONS: set[str] = {
    # Windows executables / installers
    ".exe", ".msi", ".msix", ".com", ".scr", ".pif", ".cpl", ".dll",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".wsf", ".wsh",
    ".hta", ".reg", ".lnk", ".inf", ".gadget",
    # Cross-platform scripts / bytecode
    ".js", ".jse", ".jar", ".py", ".pyc", ".pyo", ".pyz", ".rb", ".pl",
    ".sh", ".bash", ".run", ".bin", ".elf",
    # Mobile packages
    ".apk", ".xapk", ".ipa",
    # macOS
    ".app", ".dmg", ".pkg", ".command", ".osascript",
    # Office with macro capability (common phishing vector)
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xltm",
    # Disk images / shortcuts often used to smuggle payloads
    ".iso", ".img", ".vhd", ".vhdx",
}

# Archive / compressed extensions: payloads are often hidden inside.
# Flagged as archives (see is_archive); ZIP- and TAR-family ones can be opened
# and inspected, the rest rely on VirusTotal (content-based, extension-agnostic).
# NOTE: VirusTotal scans by file content, so it catches malware in ANY of these
# — and any NOT listed here — regardless of the extension or a renamed one.
ARCHIVE_EXTENSIONS: set[str] = {
    # --- ZIP family (openable; also detected by PK magic bytes) ---
    ".zip", ".zipx", ".war", ".ear", ".xpi", ".crx", ".nupkg", ".whl",
    ".egg", ".epub", ".odt", ".ods", ".odp", ".odg", ".otp", ".kmz",
    ".vsix", ".appx", ".appxbundle", ".cbz", ".apkm", ".apks", ".aab",
    ".maff", ".wgt", ".usdz", ".oxps", ".xps",
    # --- 7-Zip / RAR ---
    ".7z", ".s7z", ".rar", ".rev", ".cb7", ".cbr",
    # --- TAR + compression (openable) ---
    ".tar", ".gz", ".tgz", ".taz", ".bz2", ".tbz", ".tbz2", ".tb2",
    ".xz", ".txz", ".lz", ".tlz", ".lzma", ".lz4", ".zst", ".zstd",
    ".tzst", ".br", ".lzo", ".tzo", ".sz", ".z", ".cpgz", ".lrz",
    ".lzip", ".plzip", ".rz",
    # --- Classic / Unix / proprietary ---
    ".cab", ".ace", ".lzh", ".lha", ".arj", ".arc", ".alz", ".zoo",
    ".cpio", ".xar", ".pea", ".sit", ".sitx", ".sea", ".hqx", ".uue",
    ".uu", ".b64", ".yenc", ".sqx", ".dgc", ".ha", ".hki", ".ice",
    ".paq", ".zpaq", ".lrzip", ".afa", ".bh", ".kgb", ".lqr", ".lzx",
    ".pim", ".qda", ".sen", ".shk", ".yz1", ".zap", ".zz", ".freearc",
    ".gca", ".pit", ".sqz", ".ba", ".dz", ".jic", ".lbr", ".rnc", ".wrp",
    # --- Disk images (file containers) ---
    ".wim", ".swm", ".esd", ".dwm", ".nrg", ".mdf", ".mds", ".cue",
    ".toast", ".vmdk", ".vdi", ".qcow", ".qcow2", ".cdi", ".ccd",
    ".dar", ".cif", ".fcd", ".gi", ".pdi", ".b5t", ".b6t", ".bwt",
    # --- Linux / app packages (containers of files) ---
    ".deb", ".rpm", ".snap", ".flatpak", ".pkgtar",
    # --- Android / mobile extras (.apk/.xapk/.ipa are dangerous installers) ---
    ".obb",
    # --- eBook / comic containers ---
    ".cbt", ".cba",
    # --- Split / multi-volume part files (plus regex in is_archive) ---
    ".001", ".002", ".003", ".z01", ".z02", ".part1", ".part01",
}

# MIME types that indicate executable / script content regardless of name.
DANGEROUS_MIME_TYPES: set[str] = {
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-elf",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-bat",
    "application/x-msi",
    "application/vnd.android.package-archive",
    "application/java-archive",
    "application/x-apple-diskimage",
    "application/x-ms-shortcut",
}


def _split_ext(filename: str) -> str:
    """Return the final lower-case extension, handling double extensions."""
    name = (filename or "").strip().lower()
    _, ext = os.path.splitext(name)
    return ext


import re

# Split / multi-volume archive part files: file.part2.rar, file.r01, file.z02,
# file.001, file.7z.002, etc.
_SPLIT_PART_RE = re.compile(
    r"\.(?:r\d{1,3}|z\d{1,3}|\d{3}|part\d{1,3}(?:\.(?:rar|zip|7z))?)$",
    re.IGNORECASE,
)


def is_archive(filename: str | None) -> bool:
    name = (filename or "").lower()
    if _split_ext(name) in ARCHIVE_EXTENSIONS:
        return True
    # multi-volume split archives (…​.r01, .z02, .001, .part3.rar)
    return bool(_SPLIT_PART_RE.search(name))


def check_file(filename: str | None, mime_type: str | None) -> tuple[bool, str]:
    """Decide whether a file should be blocked.

    Returns (block, reason). `reason` is a short human-readable string.
    """
    name = filename or ""
    ext = _split_ext(name)
    mime = (mime_type or "").strip().lower()

    # 1) Dangerous extension.
    if ext in DANGEROUS_EXTENSIONS:
        return True, f"ប្រភេទឯកសារគ្រោះថ្នាក់ ({ext})"

    # 2) Dangerous MIME type even if the name looks harmless.
    if mime in DANGEROUS_MIME_TYPES:
        return True, f"ខ្លឹមសារ executable ({mime})"

    # 3) Double-extension trick, e.g. "invoice.pdf.exe" or "photo.jpg.scr".
    #    If any non-final segment is a known-safe doc but the final is risky,
    #    _split_ext already caught the final one. Here we catch names that
    #    bury a dangerous extension before a trailing dot/space padding.
    stripped = name.strip().rstrip(". ").lower()
    if stripped != name.lower():
        inner_ext = _split_ext(stripped)
        if inner_ext in DANGEROUS_EXTENSIONS:
            return True, f"ឯកសារក្លែងឈ្មោះ ({inner_ext})"

    # 4) Archives: flagged but not auto-blocked by default. The bot caller
    #    decides. We report it so the caller can log / warn.
    if ext in ARCHIVE_EXTENSIONS:
        return False, f"archive ({ext}) — not blocked, inspect manually"

    return False, "clean"
