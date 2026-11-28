#!/bin/bash
# ============================================================
# FileGuard VPS Setup Script
# Run once on a fresh Ubuntu/Debian VPS:
#   chmod +x setup_vps.sh && sudo ./setup_vps.sh
# ============================================================

set -e
echo "=== FileGuard VPS Setup ==="

# 1) System packages
echo "[1/5] Installing system packages..."
apt-get update -q
apt-get install -y -q \
    python3 python3-pip python3-venv \
    unrar \
    git curl

# Verify unrar works
if command -v unrar &>/dev/null; then
    echo "    ✅ unrar $(unrar | head -1 | awk '{print $2}')"
else
    echo "    ⚠️  unrar not found — trying unrar-free"
    apt-get install -y -q unrar-free || true
fi

# 2) Python dependencies
echo "[2/5] Installing Python packages..."
pip3 install -q -r requirements.txt

# 3) Verify RAR support
echo "[3/5] Verifying RAR inspection..."
python3 - <<'PY'
import shutil, sys
tool = shutil.which("unrar") or shutil.which("bsdtar")
if tool:
    print(f"    ✅ RAR binary found: {tool}")
else:
    print("    ❌ unrar binary NOT found — RAR files will be blocked (Zero Trust)")
    sys.exit(0)
try:
    import rarfile
    rarfile.UNRAR_TOOL = tool
    print(f"    ✅ rarfile library OK")
except ImportError:
    print("    ❌ rarfile library missing — run: pip3 install rarfile")
PY

# 4) Create .env if missing
echo "[4/5] Checking .env..."
if [ ! -f .env ]; then
    echo "    ⚠️  .env not found — copy from .env.example and fill values"
else
    echo "    ✅ .env found"
fi

# 5) Summary
echo ""
echo "=== Setup complete! ==="
echo ""
echo "Next steps:"
echo "  1. Fill in .env (API_ID, API_HASH, BOT_TOKEN, FERNET_KEY, ADMIN_TOKEN)"
echo "  2. Set MAX_TENANTS=300 in .env (8GB VPS) or MAX_TENANTS=1000 (32GB VPS)"
echo "  3. Run:  python3 -m uvicorn webapp.app:app --host 0.0.0.0 --port 8000"
echo ""
echo "  For 24/7 auto-restart, run:  sudo ./setup_systemd.sh"
