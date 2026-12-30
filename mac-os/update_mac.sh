#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$DIR/.." && pwd)"
CORE_DIR="$(cd "$DIR/../main-all-os" && pwd)"
BUILD_SCRIPT="$REPO_DIR/packaging/macos/build_mac_app.py"

PYTHON=""
for cand in "$REPO_DIR/.venv/bin/python" /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  echo "❌ ไม่พบ Python 3"
  exit 1
fi

echo "🔄 กำลังตรวจสอบและอัปเดต NE_Scan จาก GitHub..."
"$PYTHON" "$CORE_DIR/updater.py" --apply

if ! "$PYTHON" -c "import certifi" >/dev/null 2>&1; then
  echo "📦 กำลังติดตั้ง certifi สำหรับ Strict TLS..."
  "$PYTHON" -m pip install --upgrade "certifi>=2024.8.30" || true
fi

if [ -f "$BUILD_SCRIPT" ] && { [ -d "$DIR/NE_Scan.app" ] || [ -d "/Applications/NE_Scan.app" ] || [ -d "$HOME/Applications/NE_Scan.app" ]; }; then
  echo "🔨 กำลังสร้าง mac-os/NE_Scan.app ใหม่..."
  "$PYTHON" "$BUILD_SCRIPT"
fi

for TARGET_APP in "/Applications/NE_Scan.app" "$HOME/Applications/NE_Scan.app"; do
  TARGET_PARENT="$(dirname "$TARGET_APP")"
  if [ -d "$TARGET_APP" ] && [ -d "$DIR/NE_Scan.app" ]; then
    if [ -w "$TARGET_PARENT" ]; then
      echo "📦 กำลังอัปเดต $TARGET_APP ..."
      rm -rf "$TARGET_APP"
      cp -R "$DIR/NE_Scan.app" "$TARGET_APP"
      echo "✅ อัปเดต $TARGET_APP เรียบร้อยแล้ว"
    else
      echo "⚠️ ไม่มีสิทธิ์เขียนที่ $TARGET_PARENT — ข้ามการอัปเดต $TARGET_APP"
    fi
  fi
done
