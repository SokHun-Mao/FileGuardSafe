"""Offline checks for detection rules, archive inspection, and link scanning.
No Telegram / network needed."""

import io
import zipfile

import io
import zipfile

import archives
import docscan
import links
import rules

FILE_CASES = [
    ("setup.exe", "application/x-msdownload", True),
    ("game.apk", "application/vnd.android.package-archive", True),
    ("script.vbs", None, True),
    ("payload.ps1", None, True),
    ("invoice.pdf.exe", None, True),
    ("photo.jpg.scr", None, True),
    ("report.docm", None, True),
    ("notes.txt", "text/plain", False),
    ("photo.jpg", "image/jpeg", False),
    ("movie.mp4", "video/mp4", False),
    ("resume.pdf", "application/pdf", False),
    ("archive.zip", "application/zip", False),
    ("innocent.png", "application/x-dosexec", True),
]

LINK_CASES = [
    ("hey check http://bit.ly/abc", False),            # shortener: medium, not block
    ("login here http://telegram-verify.xyz/login", True),
    ("http://192.168.0.1/update account", True),       # raw IP + bait
    ("visit http://paypal.secure-login.top", True),    # brand impersonation
    ("normal site https://github.com/user/repo", False),
    ("http://user:pass@evil.com/", True),              # embedded creds
    ("free bonus at http://claim-reward.tk", True),    # bad TLD + bait
    ("no links here at all", False),
    ("here is setup.zip for you", False),              # filename, not a link
    ("check clip.mov please", False),                  # filename, not a link
    ("free_login_account.zip download", False),        # bare .zip filename stays safe
    ("http://evil.zip/login verify account", True),    # explicit http .zip link = bad
]


def _make_zip(names) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(n, b"x")
    return buf.getvalue()


ARCHIVE_CASES = [
    (["readme.txt", "photo.jpg"], False),
    (["invoice.pdf", "malware.exe"], True),
    (["a/b/script.vbs"], True),
    (["docs/notes.md", "docs/data.csv"], False),
]


def main() -> int:
    fails = 0

    print("== file rules ==")
    for name, mime, expect in FILE_CASES:
        block, reason = rules.check_file(name, mime)
        ok = block == expect
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name!r:22} block={block!s:5} ({reason})")

    print("\n== links ==")
    for text, expect in LINK_CASES:
        block, reason, _ = links.scan_text(text)
        ok = block == expect
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] block={block!s:5} :: {reason}")

    print("\n== archives (zip) ==")
    for names, expect in ARCHIVE_CASES:
        block, reason = archives.inspect_archive("test.zip", _make_zip(names))
        ok = block == expect
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {names} block={block!s:5} ({reason})")

    print("\n== documents (PDF / Office) ==")
    def mkzip(files):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for n, c in files.items():
                z.writestr(n, c)
        return b.getvalue()
    doc_cases = [
        ("evil.pdf", b"%PDF-1.5\n<< /OpenAction << /S /Launch /F (calc) >> >>", True),
        ("js.pdf", b"%PDF-1.5\n<< /OpenAction << /S /JavaScript /JS (x) >> >>", True),
        ("rich.pdf", b"%PDF-1.5\n<< /RichMedia 1 0 R >>", True),
        ("clean.pdf", b"%PDF-1.5\n<< /Type /Catalog >>\n%%EOF", False),
        ("macro.docx", mkzip({"word/vbaProject.bin": b"x", "word/document.xml": b"<x/>"}), True),
        ("clean.docx", mkzip({"word/document.xml": b"<x/>", "[Content_Types].xml": b"<x/>"}), False),
    ]
    for name, data, expect in doc_cases:
        block, reason = docscan.scan_document(name, data)
        ok = block == expect
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name:12} block={block!s:5} ({reason[:40]})")

    total = len(FILE_CASES) + len(LINK_CASES) + len(ARCHIVE_CASES) + len(doc_cases)
    print(f"\n{total - fails}/{total} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
