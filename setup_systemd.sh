#!/bin/bash
# ============================================================
# FileGuard systemd service — run 24/7, auto-restart on crash
# Run after setup_vps.sh:
#   chmod +x setup_systemd.sh && sudo ./setup_systemd.sh
# ============================================================

set -e
WORKDIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON="$(which python3)"

echo "=== Installing FileGuard systemd service ==="
echo "    WorkDir: $WORKDIR"
echo "    Python:  $PYTHON"

cat > /etc/systemd/system/fileguard.service <<EOF
[Unit]
Description=FileGuard Managed Platform
After=network.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$WORKDIR
ExecStart=$PYTHON -m uvicorn webapp.app:app --host 0.0.0.0 --port 8000
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=fileguard

# Memory guard — ប្ដូរតាម VPS size:
#   8GB VPS  → MemoryMax=5G
#   32GB VPS → MemoryMax=20G
MemoryMax=20G
MemorySwapMax=0

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable fileguard
systemctl restart fileguard

echo ""
echo "=== Service installed! ==="
echo ""
echo "Commands:"
echo "  sudo systemctl status fileguard   # ពិនិត្យ status"
echo "  sudo journalctl -u fileguard -f   # មើល logs live"
echo "  sudo systemctl restart fileguard  # restart"
echo "  sudo systemctl stop fileguard     # stop"
echo ""
systemctl status fileguard --no-pager || true
