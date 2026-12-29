#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
DESKTOP_DIR="$HOME/.local/share/applications"
mkdir -p "$DESKTOP_DIR"

cat > "$DESKTOP_DIR/ne-scan.desktop" <<EOF
[Desktop Entry]
Name=NE_Scan
Comment=All-OS Network Security Toolkit
Exec=python3 "$DIR/app_launcher.py"
Path=$DIR
Terminal=false
Type=Application
Categories=Network;Security;Utility;
EOF

chmod +x "$DIR/launchers/launch_linux.sh"
echo "✅ สร้าง shortcut แล้ว: $DESKTOP_DIR/ne-scan.desktop"
