#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
CORE_DIR="$(cd "$DIR/../main-all-os" && pwd)"

PYTHON=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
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

if [ -d "/Applications/NE_Scan.app" ] && [ -w "/Applications" ]; then
  echo "📦 กำลังอัปเดต /Applications/NE_Scan.app ..."
  rm -rf "/Applications/NE_Scan.app"
  cp -R "$DIR/NE_Scan.app" "/Applications/NE_Scan.app"
  echo "✅ อัปเดต /Applications/NE_Scan.app เรียบร้อยแล้ว"
fi
