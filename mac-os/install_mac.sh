#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$DIR/.." && pwd)"
CORE_DIR="$(cd "$DIR/../main-all-os" && pwd)"

PYTHON=""
for cand in "$REPO_DIR/.venv/bin/python" /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  echo "❌ ไม่พบ Python 3 กรุณาติดตั้งจาก https://www.python.org หรือ Homebrew (brew install python)"
  exit 1
fi

if ! "$PYTHON" -c "import PySide6, certifi" >/dev/null 2>&1; then
  echo "📦 กำลังติดตั้ง PySide6 และ certifi..."
  "$PYTHON" -m pip install --upgrade "PySide6>=6.7" "certifi>=2024.8.30" || true
fi

echo "🔨 กำลังสร้าง mac-os/NE_Scan.app..."
"$PYTHON" "$REPO_DIR/packaging/macos/build_mac_app.py"

if [ -w "/Applications" ]; then
  DEST="/Applications/NE_Scan.app"
else
  mkdir -p "$HOME/Applications"
  DEST="$HOME/Applications/NE_Scan.app"
fi

echo "📦 กำลังติดตั้งไปที่ $DEST ..."
rm -rf "$DEST"
cp -R "$DIR/NE_Scan.app" "$DEST"

mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/ne-scan" <<EOF
#!/usr/bin/env bash
exec "$PYTHON" "$CORE_DIR/app_launcher.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/ne-scan"

echo "✅ ติดตั้งเสร็จเรียบร้อย!"
echo "   • เปิดจาก Launchpad / Spotlight / Finder: $DEST"
echo "   • เปิดจาก Terminal: ~/.local/bin/ne-scan (GUI) หรือ ~/.local/bin/ne-scan --cli"
