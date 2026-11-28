"""Inspect inside archives (ZIP / TAR) for dangerous files, WITHOUT extracting
or executing anything. We only read the list of entry names and run them
through the same rules used for normal files.

inspect_archive(filename, data) -> (block, reason)

Notes:
- ZIP and TAR (.tar/.tar.gz/.tgz/.tar.bz2/.tar.xz) are read natively.
- RAR / 7z cannot be read by the standard library. By default an
  un-inspectable archive is reported as "cannot inspect" so the caller can
  decide (treat as suspicious or let VirusTotal handle it).
- We guard against zip bombs: entry count and uncompressed size are capped.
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
# ZIP-family (all are really ZIP containers — also detected by the PK magic
# bytes below, so even an unknown/renamed extension is inspected).
ZIP_EXTS = {
    ".zip", ".zipx", ".jar", ".war", ".ear", ".apk", ".xpi", ".crx",
    ".nupkg", ".whl", ".egg", ".epub", ".odt", ".ods", ".odp", ".kmz",
    ".docx", ".xlsx", ".pptx",
}
TAR_EXTS = {
    ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz",
    ".lz", ".tlz", ".lzma", ".taz", ".tzst",
}


def _ext(name: str) -> str:
    return os.path.splitext((name or "").lower())[1]


def _check_names(names: list[str]) -> tuple[bool, str]:
    for inner in names:
        # Skip directory entries.
        if inner.endswith("/") or inner.endswith("\\"):
            continue
        block, reason = rules.check_file(os.path.basename(inner), None)
        if block:
            return True, f"ក្នុង archive មានឯកសារគ្រោះថ្នាក់ '{inner}' — {reason}"
    return False, "archive contents look clean"


def inspect_archive(filename: str | None, data: bytes) -> tuple[bool, str]:
    ext = _ext(filename or "")

    # ---- ZIP ----
    if ext in ZIP_EXTS or (data[:2] == b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ENTRIES:
                    return True, f"archive has too many entries ({len(infos)})"
                total = sum(i.file_size for i in infos)
                if total > MAX_TOTAL_UNCOMPRESSED:
                    return True, "archive too large when unpacked (possible zip bomb)"
                return _check_names([i.filename for i in infos])
        except zipfile.BadZipFile:
            return False, "not a valid zip / cannot inspect"
        except Exception as e:  # noqa: BLE001
            log.warning("zip inspect error: %s", e)
            return False, f"zip inspect error: {e}"

    # ---- TAR family ----
    if ext in TAR_EXTS or (filename or "").lower().endswith(
        (".tar.gz", ".tar.bz2", ".tar.xz")
    ):
        try:
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                members = tf.getmembers()
                if len(members) > MAX_ENTRIES:
                    return True, f"archive has too many entries ({len(members)})"
                total = sum(m.size for m in members)
                if total > MAX_TOTAL_UNCOMPRESSED:
                    return True, "archive too large when unpacked (possible bomb)"
                return _check_names([m.name for m in members if m.isfile()])
        except tarfile.TarError:
            return False, "not a valid tar / cannot inspect"
        except Exception as e:  # noqa: BLE001
            log.warning("tar inspect error: %s", e)
            return False, f"tar inspect error: {e}"

    # ---- RAR / 7z / others: cannot inspect with stdlib ----
    if ext in {".rar", ".7z", ".ace", ".cab", ".lzh", ".z"}:
        return False, f"cannot inspect {ext} with standard tools"

    return False, "not an archive"
