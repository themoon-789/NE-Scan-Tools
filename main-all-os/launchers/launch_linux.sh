#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_DIR="$(cd "$DIR/.." && pwd)"

PYTHON=""
for cand in "$REPO_DIR/.venv/bin/python" "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  echo "❌ ไม่พบ python3 กรุณาติดตั้ง Python 3.11+ ก่อนใช้งาน"
  exit 1
fi

export PYTHONPATH="$DIR${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON" "$DIR/app_launcher.py" "$@"
