"""Document heuristics — catch malicious PDFs and Office files by STRUCTURE,
not by signature. This flags unknown / zero-day document malware that
VirusTotal may not know yet.

scan_document(filename, data) -> (block, reason)

Heuristics (low false-positive by design):
  PDF    : /Launch (runs a program), or JavaScript that auto-runs on open,
           or an embedded file combined with JavaScript.
  Office : a VBA macro project inside a .docx/.xlsx/.pptx (which normally have
           NO macros — the macro-enabled .docm/.xlsm are already blocked by
           extension), or a macro stream inside an old OLE .doc/.xls.
"""

from __future__ import annotations

import io
import logging
import zipfile

log = logging.getLogger("docscan")

PDF_MAGIC = b"%PDF"
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # old .doc/.xls/.ppt
PDF_SCAN_LIMIT = 8 * 1024 * 1024  # scan up to 8 MB of a PDF


def _scan_pdf(data: bytes) -> tuple[bool, str]:
    sample = data[:PDF_SCAN_LIMIT]
    has_js = (b"/JavaScript" in sample) or (b"/JS" in sample)
    auto_run = (b"/OpenAction" in sample) or (b"/AA" in sample)
    has_launch = b"/Launch" in sample
    has_embed = b"/EmbeddedFile" in sample
    # extra known exploit / abuse vectors
    has_richmedia = b"/RichMedia" in sample            # embedded Flash/media
    has_gotoe = (b"/GoToE" in sample) or (b"/GoToR" in sample)  # launch external
    has_xfa = b"/XFA" in sample                        # XFA form (exploit vector)
    has_submitform = b"/SubmitForm" in sample          # exfiltration
    has_uri = b"/URI" in sample

    if has_launch:
        return True, "PDF ដែលបើកកម្មវិធីខាងក្រៅ (/Launch) — គ្រោះថ្នាក់"
    if has_js and auto_run:
        return True, "PDF ដែល run JavaScript ស្វ័យប្រវត្តិ (/OpenAction) — គ្រោះថ្នាក់"
    if has_embed and has_js:
        return True, "PDF មាន embedded file + JavaScript — គ្រោះថ្នាក់"
    if has_richmedia:
        return True, "PDF មាន embedded media (/RichMedia) — គ្រោះថ្នាក់"
    if has_gotoe and (has_js or has_embed):
        return True, "PDF ដែលបើក file ខាងក្រៅ (/GoToE) — គ្រោះថ្នាក់"
    if has_xfa and has_js:
        return True, "PDF XFA form + JavaScript — គ្រោះថ្នាក់"
    if has_js and has_submitform and has_uri:
        return True, "PDF ដែលផ្ញើទិន្នន័យចេញ (/SubmitForm) — គ្រោះថ្នាក់"
    return False, "pdf looks clean"


def _scan_office_zip(data: bytes) -> tuple[bool, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = [n.lower() for n in zf.namelist()]
    except Exception:  # noqa: BLE001
        return False, "not a valid office file"
    for n in names:
        base = n.rsplit("/", 1)[-1]
        if base == "vbaproject.bin" or base.startswith("vbaproject"):
            return True, "Office document មាន macro (VBA) លាក់ — គ្រោះថ្នាក់"
        if n.startswith("xl/macrosheets/") or "vbadata" in base:
            return True, "Office spreadsheet មាន macro — គ្រោះថ្នាក់"
    # DDE / external-link auto-exec is rarer; leave to VirusTotal.
    return False, "office looks clean"


def _scan_ole(data: bytes) -> tuple[bool, str]:
    """Old binary Office (.doc/.xls/.ppt) — use oletools when available."""
    # Try oletools first (deep VBA analysis: auto-exec, shell, network calls).
    try:
        from oletools.olevba import VBA_Parser, TYPE_OLE  # type: ignore
        import io as _io
        vba = VBA_Parser("file.bin", data=data)
        if vba.detect_vba_macros():
            # Collect IOCs from all macro code
            iocs: list[str] = []
            for _, _, _, code in vba.extract_macros():
                code_low = (code or "").lower()
                for kw in ("shell", "createobject", "wscript", "powershell",
                           "cmd.exe", "auto_open", "autoopen", "document_open",
                           "workbook_open", "urldownloadtofile", "winhttp",
                           "xmlhttp", "environ", "strreverse"):
                    if kw in code_low:
                        iocs.append(kw)
            if iocs:
                return True, (f"ឯកសារ Office មាន macro គ្រោះថ្នាក់"
                              f" ({', '.join(sorted(set(iocs[:5])))})")
            # Macro exists but no dangerous keyword — still warn
            return True, "ឯកសារ Office មាន VBA macro — គ្រោះថ្នាក់"
        return False, "ole looks clean"
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        log.debug("oletools error: %s", e)

    # Fallback: basic byte scan when oletools not installed.
    sample = data[:8 * 1024 * 1024]
    if (b"_VBA_PROJECT" in sample or b"VBA\x00" in sample
            or b"\x00M\x00a\x00c\x00r\x00o\x00s\x00" in sample):
        return True, "ឯកសារ Office ចាស់មាន macro (VBA) — គ្រោះថ្នាក់"
    return False, "ole looks clean"


def scan_document(filename: str | None, data: bytes) -> tuple[bool, str]:
    if not data:
        return False, "no data"
    head = data[:8]

    # PDF (by magic or extension), even if renamed.
    if head.startswith(PDF_MAGIC) or (filename or "").lower().endswith(".pdf"):
        return _scan_pdf(data)

    # Modern Office (zip-based): .docx .xlsx .pptx and friends.
    if head[:2] == b"PK" and (filename or "").lower().endswith(
        (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".ppsx", ".dotx")
    ):
        return _scan_office_zip(data)

    # Old OLE Office.
    if head == OLE_MAGIC:
        return _scan_ole(data)

    return False, "not a scannable document"
