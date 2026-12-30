#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_DIR="$(cd "$DIR/.." && pwd)"
DESKTOP_DIR="$HOME/.local/share/applications"
mkdir -p "$DESKTOP_DIR"

PYTHON=""
for cand in "$REPO_DIR/.venv/bin/python" "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -n "$PYTHON" ] && ! "$PYTHON" -c "import PySide6, certifi" >/dev/null 2>&1; then
  echo "📦 กำลังติดตั้ง PySide6 และ certifi..."
  "$PYTHON" -m pip install --upgrade "PySide6>=6.7" "certifi>=2024.8.30" || true
fi

chmod +x "$DIR/launchers/launch_linux.sh"

ICON_DIR="$HOME/.local/share/ne-scan"
ICON_PATH="$ICON_DIR/AppIcon.png"
mkdir -p "$ICON_DIR"
if [ -n "$PYTHON" ] && [ -f "$REPO_DIR/packaging/macos/build_mac_app.py" ]; then
  "$PYTHON" - "$REPO_DIR/packaging/macos/build_mac_app.py" "$ICON_PATH" <<'PY' >/dev/null 2>&1 || true
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("bma", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.generate_icon_png(sys.argv[2], size=256)
PY
elif [ -f "$DIR/AppIcon.png" ]; then
  cp "$DIR/AppIcon.png" "$ICON_PATH"
elif [ -f "$DIR/launchers/AppIcon.png" ]; then
  cp "$DIR/launchers/AppIcon.png" "$ICON_PATH"
fi

cat > "$DESKTOP_DIR/ne-scan.desktop" <<EOF
[Desktop Entry]
Name=NE_Scan
Comment=All-OS Network Security Toolkit
Exec="$DIR/launchers/launch_linux.sh"
Icon=$ICON_PATH
Terminal=false
Type=Application
Categories=Network;Security;Utility;
EOF

echo "✅ สร้าง shortcut แล้ว: $DESKTOP_DIR/ne-scan.desktop"
