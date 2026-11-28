"""Build FileGuard.exe (seller tool).

Produces a single Windows executable customers can double-click — no Python
needed on their machine.

Usage:
    pip install pyinstaller
    python build_exe.py

Output: dist/FileGuard.exe

Notes:
  - The same exe runs the GUI, and (with --run-guard) the protection child
    process, so only one file is needed.
  - Do NOT ship license_private_key.pem, keygen.py, or your .env files.
"""

from __future__ import annotations

import subprocess
import sys

OUR_MODULES = [
    "userbot", "scanner", "rules", "archives", "links",
    "virustotal", "docscan", "licensing", "config",
]

COLLECT = ["telethon", "py7zr", "cryptography"]


def main() -> None:
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--name", "FileGuard",
        "--onefile",
        "--windowed",            # no console window for the GUI
        "--icon", "NONE",
    ]
    for m in OUR_MODULES:
        cmd += ["--hidden-import", m]
    for pkg in COLLECT:
        cmd += ["--collect-all", pkg]
    cmd += ["gui.py"]

    print("Running:", " ".join(cmd))
    raise SystemExit(subprocess.call(cmd))


if __name__ == "__main__":
    main()
