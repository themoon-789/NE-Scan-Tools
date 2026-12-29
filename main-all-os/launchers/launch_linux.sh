#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "❌ ไม่พบ python3 กรุณาติดตั้ง Python 3.8+ ก่อนใช้งาน"
  exit 1
fi

exec python3 "$DIR/app_launcher.py" "$@"
