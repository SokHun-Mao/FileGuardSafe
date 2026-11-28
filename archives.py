"""Inspect inside archives for dangerous files, WITHOUT extracting or executing.

Two checks per inner file:
  1. NAME  — the inner file's extension (setup.exe, x.scr, app.apk, ...).
  2. CONTENT — the inner file's first bytes (magic number). This catches
     malware that was RENAMED to look safe, e.g. an .exe renamed "invoice.pdf"
     inside the zip is still detected because it starts with "MZ".

Supported for opening:
  - ZIP family (.zip .jar .apk .docx ... and anything with the PK magic)
  - TAR family (.tar .gz .bz2 .xz ...)
  - 7-Zip (.7z) when the optional 'py7zr' package is installed.
RAR and other formats that stdlib cannot open rely on VirusTotal (content scan).

Guards against zip bombs: entry count and uncompressed size are capped, and we
read only the first few bytes of each inner file.
"""

from __future__ import annotations

import io
import logging
import os
import tarfile
import zipfile

import rules

log = logging.getLogger("archives")

MAX_ENTRIES = 2000
MAX_TOTAL_UNCOMPRESSED = 500 * 1024 * 1024  # 500 MB safety cap
HEAD_BYTES = 18  # how many leading bytes of each inner file we read
MAX_DEPTH = 4                         # how deep we recurse into nested archives
NESTED_MAX = 50 * 1024 * 1024         # don't unpack a nested archive bigger than this

# Magic bytes that mark a file as itself being an archive (for nesting).
_ARCHIVE_MAGIC = (
    b"PK",                 # zip
    b"7z\xbc\xaf\x27\x1c",  # 7z
    b"\x1f\x8b",           # gzip
    b"BZh",                # bzip2
    b"\xfd7zXZ\x00",       # xz
    b"Rar!",               # rar
    b"ustar",              # tar (offset 257, approximated)
    b"\x1f\x9d",           # Unix compress (.Z / LZW)
)


def _looks_nested_archive(name: str, head: bytes) -> bool:
    if rules.is_archive(name):
        return True
    return any(head.startswith(m) for m in _ARCHIVE_MAGIC)

# ZIP-family (all are ZIP containers; also caught by the PK magic bytes).
ZIP_EXTS = {
    ".zip", ".zipx", ".jar", ".war", ".ear", ".apk", ".xpi", ".crx",
    ".nupkg", ".whl", ".egg", ".epub", ".odt", ".ods", ".odp", ".kmz",
    ".docx", ".xlsx", ".pptx", ".vsix", ".appx", ".msix", ".cbz",
}
TAR_EXTS = {
    ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz",
    ".lz", ".tlz", ".lzma", ".taz", ".tzst",
}

# Executable / code magic numbers (prefix of the inner file's content).
EXECUTABLE_MAGIC: list[tuple[bytes, str]] = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"\xca\xfe\xba\xbe", "Java/Mach-O executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"dex\n", "Android executable (DEX)"),
    (b"#!/", "script (shebang)"),
]


def _ext(name: str) -> str:
    return os.path.splitext((name or "").lower())[1]


def can_inspect(filename: str | None) -> bool:
    """Return True if we can peek INSIDE this archive WITHOUT downloading first.

    ZIP/TAR/7z → yes (stdlib / py7zr).
    RAR         → only if the unrar binary is on PATH.
    Everything else → no (block without wasting bandwidth on a download).
    """
    import shutil
    ext = _ext(filename or "")
    if ext in ZIP_EXTS:
        return True
    if ext in TAR_EXTS or (filename or "").lower().endswith(
        (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz")
    ):
        return True
    if ext == ".7z":
        try:
            import py7zr  # noqa: F401
            return True
        except ImportError:
            return False
    if ext == ".rar":
        return bool(shutil.which("unrar") or shutil.which("unrar-nonfree")
                    or shutil.which("bsdtar"))
    if ext == ".z":
        try:
            import unlzw3  # noqa: F401
            return True
        except ImportError:
            return False
    # .ace .arj .lzh and everything else — no library available
    return False


def executable_label(head: bytes) -> str | None:
    """If the leading bytes are an executable/code signature, return its label."""
    for sig, label in EXECUTABLE_MAGIC:
        if head.startswith(sig):
            return label
    return None


# backward-compatible alias
_content_is_executable = executable_label


def peek_archive_names(filename: str | None, head: bytes) -> list[str] | None:
    """Extract filenames from the first N bytes of an archive — no full download needed.

    Returns a list of inner filenames if the format supports header-first parsing,
    or None if the format is opaque (compressed headers, unknown format, etc.).

    Supports: ZIP (local file headers at start), RAR (file headers at start).
    Does NOT support: 7z (headers at end), .tar.gz/bz2/xz (compressed stream).
    """
    if not head:
        return None

    # ---- ZIP: local file headers begin at byte 0 (signature PK\x03\x04) ----
    if head[:2] == b"PK":
        names: list[str] = []
        i = 0
        while i <= len(head) - 30:
            if head[i:i+4] != b"PK\x03\x04":
                i += 1
                continue
            # local file header layout:
            #   offset 26: filename length (2 bytes LE)
            #   offset 28: extra field length (2 bytes LE)
            #   offset 30: filename bytes
            fname_len  = int.from_bytes(head[i+26:i+28], "little")
            extra_len  = int.from_bytes(head[i+28:i+30], "little")
            fname_end  = i + 30 + fname_len
            if fname_end > len(head):
                break
            try:
                fname = head[i+30:fname_end].decode("utf-8", errors="replace")
            except Exception:
                i += 1
                continue
            if fname and not fname.endswith("/"):
                names.append(fname)
            i = fname_end + extra_len
            if len(names) >= 200:
                break
        return names if names else None

    # ---- RAR v4 (signature Rar!\x1a\x07\x00) ----
    if head[:7] == b"Rar!\x1a\x07\x00":
        try:
            import rarfile
            import io
            with rarfile.RarFile(io.BytesIO(head)) as rf:
                return rf.namelist()
        except Exception:
            return None

    # ---- RAR v5 (signature Rar!\x1a\x07\x01\x00) ----
    if head[:8] == b"Rar!\x1a\x07\x01\x00":
        try:
            import rarfile
            import io
            with rarfile.RarFile(io.BytesIO(head)) as rf:
                return rf.namelist()
        except Exception:
            return None

    return None


def check_peeked_names(inner_names: list[str]) -> tuple[bool, str]:
    """Check a list of inner filenames (from peek_archive_names) for dangerous entries."""
    for name in inner_names:
        block, reason = _check_entry(name, b"")
        if block:
            return True, reason
    return False, ""


def _check_entry(inner_name: str, head: bytes) -> tuple[bool, str]:
    """Check one inner file by name AND by content magic bytes."""
    if inner_name.endswith("/") or inner_name.endswith("\\"):
        return False, ""
    base = os.path.basename(inner_name)

    # 1) by extension/name
    block, reason = rules.check_file(base, None)
    if block:
        return True, f"ក្នុង archive មានឯកសារគ្រោះថ្នាក់ '{inner_name}' — {reason}"

    # 2) by content (catches renamed/disguised executables)
    label = _content_is_executable(head or b"")
    if label:
        return True, f"ក្នុង archive មានឯកសារលាក់ '{inner_name}' — {label} (rename extension)"

    return False, ""


def inspect_archive(filename: str | None, data: bytes,
                    block_encrypted: bool = True, depth: int = 0) -> tuple[bool, str]:
    ext = _ext(filename or "")

    # ---- ZIP family ----
    if ext in ZIP_EXTS or data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                # Password-protected entry (flag bit 0x1): content can't be
                # inspected — a very common way to smuggle malware past scanners.
                if block_encrypted and any(i.flag_bits & 0x1 for i in infos):
                    return True, "archive ដាក់ password — scan ខាងក្នុងមិនបាន (គ្រោះថ្នាក់)"
                if len(infos) > MAX_ENTRIES:
                    return True, f"archive has too many entries ({len(infos)})"
                if sum(i.file_size for i in infos) > MAX_TOTAL_UNCOMPRESSED:
                    return True, "archive too large when unpacked (possible zip bomb)"
                for info in infos:
                    head = b""
                    try:
                        with zf.open(info) as f:
                            head = f.read(HEAD_BYTES)
                    except Exception:  # noqa: BLE001
                        pass
                    block, reason = _check_entry(info.filename, head)
                    if block:
                        return True, reason
                    # Nested archive (zip in zip ...) — recurse with a depth cap.
                    if (depth < MAX_DEPTH and _looks_nested_archive(info.filename, head)
                            and 0 < info.file_size <= NESTED_MAX):
                        try:
                            inner = zf.read(info)
                        except Exception:  # noqa: BLE001
                            inner = None
                        if inner:
                            nb, nr = inspect_archive(info.filename, inner,
                                                     block_encrypted, depth + 1)
                            if nb:
                                return True, f"nested → {nr}"
                return False, "archive contents look clean"
        except zipfile.BadZipFile:
            return False, "not a valid zip / cannot inspect"
        except Exception as e:  # noqa: BLE001
            log.warning("zip inspect error: %s", e)
            return False, f"zip inspect error: {e}"

    # ---- TAR family ----
    if ext in TAR_EXTS or (filename or "").lower().endswith(
        (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz")
    ):
        try:
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                if len(members) > MAX_ENTRIES:
                    return True, f"archive has too many entries ({len(members)})"
                if sum(m.size for m in members) > MAX_TOTAL_UNCOMPRESSED:
                    return True, "archive too large when unpacked (possible bomb)"
                for m in members:
                    head = b""
                    inner = None
                    try:
                        fp = tf.extractfile(m)
                        if fp is not None:
                            if (depth < MAX_DEPTH and 0 < m.size <= NESTED_MAX):
                                inner = fp.read(NESTED_MAX + 1)
                                head = inner[:HEAD_BYTES]
                            else:
                                head = fp.read(HEAD_BYTES)
                    except Exception:  # noqa: BLE001
                        pass
                    block, reason = _check_entry(m.name, head)
                    if block:
                        return True, reason
                    if (inner is not None and depth < MAX_DEPTH
                            and _looks_nested_archive(m.name, head)):
                        nb, nr = inspect_archive(m.name, inner, block_encrypted, depth + 1)
                        if nb:
                            return True, f"nested → {nr}"
                return False, "archive contents look clean"
        except tarfile.TarError:
            return False, "not a valid tar / cannot inspect"
        except Exception as e:  # noqa: BLE001
            log.warning("tar inspect error: %s", e)
            return False, f"tar inspect error: {e}"

    # ---- 7-Zip (optional, needs py7zr) ----
    if ext == ".7z" or data[:6] == b"7z\xbc\xaf\x27\x1c":
        return _inspect_7z(data, block_encrypted)

    # ---- RAR (optional, needs rarfile + unrar binary) ----
    # RAR 4.x magic: "Rar!\x1a\x07\x00"
    # RAR 5.x magic: "Rar!\x1a\x07\x01\x00"
    if ext == ".rar" or data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00":
        return _inspect_rar(data, block_encrypted)

    # ---- Unix Compress .Z (needs unlzw3) ----
    if ext == ".z" or data[:2] == b"\x1f\x9d":
        return _inspect_z(filename, data, block_encrypted, depth)

    # ---- ACE / others: cannot open with any available library ----
    fmt = ext.lstrip(".").upper() if ext else "archive"
    return True, f"archive ប្រភេទ {fmt} — scan ខាងក្នុងមិនបាន (Zero Trust: block)"


def _inspect_z(filename: str | None, data: bytes,
               block_encrypted: bool = True, depth: int = 0) -> tuple[bool, str]:
    """Inspect a Unix Compress (.Z / LZW) archive using unlzw3."""
    try:
        import unlzw3
    except ImportError:
        return False, "unlzw3 not installed — cannot inspect .Z (uses VirusTotal)"
    try:
        decompressed = unlzw3.unlzw(data)
    except Exception as e:  # noqa: BLE001
        return False, f"cannot decompress .Z: {e}"

    if not decompressed:
        return False, "empty .Z archive"

    # Check if decompressed content is executable (e.g. .Z wrapping a PE/ELF).
    label = executable_label(decompressed[:64])
    if label:
        return True, f"ខាងក្នុង .Z ជា executable — {label}"

    # .tar.Z → decompressed bytes are a tar archive.
    inner_name = (filename or "").lower()
    if inner_name.endswith(".tar.z"):
        inner_name = inner_name[:-2]  # "foo.tar.z" → "foo.tar"
    elif inner_name.endswith(".z"):
        inner_name = inner_name[:-2]  # strip .z

    if inner_name.endswith(".tar") or decompressed[:5] == b"ustar":
        return inspect_archive(inner_name or "inner.tar", decompressed,
                               block_encrypted, depth + 1)

    # Plain file inside .Z — check by name + magic bytes.
    block, reason = _check_entry(os.path.basename(inner_name) or "inner", decompressed[:HEAD_BYTES])
    if block:
        return True, reason

    return False, "archive .Z contents look clean"


def _inspect_rar(data: bytes, block_encrypted: bool = True) -> tuple[bool, str]:
    """Inspect a RAR archive using the rarfile library + unrar/bsdtar binary.

    Requires:
      pip install rarfile
      apt install unrar   (Linux VPS)   OR   brew install rar   (macOS)

    If the binary is missing, falls back to Zero-Trust block so Render (no
    unrar) stays safe while the VPS (has unrar) gets full inspection.
    """
    try:
        import rarfile  # optional; installed via requirements.txt
    except ImportError:
        return True, ("archive RAR — rarfile library មិនបាន install "
                      "(Zero Trust: block)")

    # Point rarfile at the unrar binary; try common install paths.
    import shutil
    for candidate in ("unrar", "unrar-nonfree", "bsdtar"):
        path = shutil.which(candidate)
        if path:
            rarfile.UNRAR_TOOL = path
            break
    else:
        return True, "archive RAR — unrar binary មិន install លើ server (Zero Trust: block)"

    try:
        with rarfile.RarFile(io.BytesIO(data)) as rf:
            # Password-protected → cannot inspect content.
            if block_encrypted and rf.needs_password():
                return True, "archive RAR ដាក់ password — scan ខាងក្នុងមិនបាន (គ្រោះថ្នាក់)"

            infos = rf.infolist()
            if len(infos) > MAX_ENTRIES:
                return True, f"archive RAR has too many entries ({len(infos)})"
            if sum(getattr(i, "file_size", 0) for i in infos) > MAX_TOTAL_UNCOMPRESSED:
                return True, "archive RAR too large when unpacked (possible bomb)"

            for info in infos:
                name = info.filename
                # Skip directories.
                if name.endswith("/") or name.endswith("\\"):
                    continue
                head = b""
                try:
                    with rf.open(info) as f:
                        head = f.read(HEAD_BYTES)
                except Exception:  # noqa: BLE001
                    pass
                block, reason = _check_entry(name, head)
                if block:
                    return True, reason
                # Nested archive inside RAR — recurse.
                if (depth_ok := True) and depth_ok and _looks_nested_archive(name, head):
                    try:
                        with rf.open(info) as f:
                            inner = f.read(NESTED_MAX + 1)
                        if inner and len(inner) <= NESTED_MAX:
                            nb, nr = inspect_archive(name, inner, block_encrypted, 1)
                            if nb:
                                return True, f"nested → {nr}"
                    except Exception:  # noqa: BLE001
                        pass

            return False, "archive RAR contents look clean"

    except rarfile.BadRarFile:
        return False, "not a valid RAR / cannot inspect"
    except rarfile.NeedFirstVolume:
        return True, "archive RAR multi-part — scan ខាងក្នុងមិនបាន (Zero Trust: block)"
    except Exception as e:  # noqa: BLE001
        log.warning("rar inspect error: %s", e)
        return True, f"archive RAR inspect error — block (Zero Trust): {e}"


def _inspect_7z(data: bytes, block_encrypted: bool = True) -> tuple[bool, str]:
    try:
        import py7zr  # optional dependency
    except Exception:  # noqa: BLE001
        return False, "cannot inspect .7z locally (install py7zr; uses VirusTotal)"
    try:
        with py7zr.SevenZipFile(io.BytesIO(data)) as z:
            try:
                if block_encrypted and z.needs_password():
                    return True, "archive .7z ដាក់ password — scan ខាងក្នុងមិនបាន (គ្រោះថ្នាក់)"
            except Exception:  # noqa: BLE001
                pass
            names = z.getnames()
            if len(names) > MAX_ENTRIES:
                return True, f"archive has too many entries ({len(names)})"
            # Name check first (cheap). Content check for 7z requires full
            # extraction, so we rely on names + VirusTotal for 7z content.
            for n in names:
                block, reason = _check_entry(n, b"")
                if block:
                    return True, reason
            return False, "archive contents look clean"
    except Exception as e:  # noqa: BLE001
        log.warning("7z inspect error: %s", e)
        return False, f"cannot inspect .7z ({e}); uses VirusTotal"
