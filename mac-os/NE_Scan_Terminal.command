#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
CORE_DIR="$(cd "$DIR/../main-all-os" && pwd)"
cd "$CORE_DIR"

PYTHON=""
for cand in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  echo "❌ ไม่พบ Python 3 กรุณาติดตั้ง Python 3.8+ ก่อนใช้งาน"
  read -p "กด Enter เพื่อปิด..." _
  exit 1
fi

exec "$PYTHON" "$CORE_DIR/main.py"
