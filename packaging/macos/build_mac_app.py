#!/usr/bin/env python3
"""
NE_Scan — macOS Standalone .app Bundle Builder (PyInstaller + Wrapper fallback)
================================================================================
สร้างโปรแกรม macOS NE_Scan.app แบบ Standalone Native Desktop (PySide6 / Qt 6)
พร้อมไอคอน Infinity (∞) AppIcon.icns และตัวเลือกสร้างไฟล์ .dmg

Usage:
    python3 packaging/macos/build_mac_app.py
    python3 packaging/macos/build_mac_app.py --mode pyinstaller --dmg
    python3 packaging/macos/build_mac_app.py --mode wrapper
    python3 packaging/macos/build_mac_app.py --output /Applications/NE_Scan.app
"""

import argparse
import importlib.util
import math
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(THIS_DIR, "..", ".."))
DEFAULT_CORE_DIR = (
    THIS_DIR
    if os.path.isfile(os.path.join(THIS_DIR, "app_launcher.py"))
    else os.path.join(REPO_ROOT, "main-all-os")
)
DEFAULT_MAC_DIR = os.path.join(REPO_ROOT, "mac-os")
if DEFAULT_CORE_DIR not in sys.path:
    sys.path.insert(0, DEFAULT_CORE_DIR)

import mac_ip_db  # noqa: E402
import ne_version  # noqa: E402

pkg_common = sys.modules.get("ne_packaging_common")
if pkg_common is None:
    _common_spec = importlib.util.spec_from_file_location(
        "ne_packaging_common", os.path.join(REPO_ROOT, "packaging", "common.py")
    )
    pkg_common = importlib.util.module_from_spec(_common_spec)
    sys.modules["ne_packaging_common"] = pkg_common
    _common_spec.loader.exec_module(pkg_common)

ROOT_PAYLOAD_FILES = pkg_common.ROOT_PAYLOAD_FILES
CORE_ROOT_MODULES = pkg_common.CORE_ROOT_MODULES
TOOLKIT_SUBMODULES = pkg_common.TOOLKIT_SUBMODULES
DESKTOP_SUBMODULES = pkg_common.DESKTOP_SUBMODULES
QT_HIDDEN_IMPORTS = pkg_common.QT_HIDDEN_IMPORTS
QT_EXCLUDES = pkg_common.QT_EXCLUDES
IGNORE_NAMES = pkg_common.IGNORE_NAMES


def _png_chunk(tag, data):
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def generate_icon_png(png_path, size=512):
    """สร้างไอคอน RGBA PNG รูป Infinity (∞) เรืองแสง Cyan→Emerald→Indigo ด้วย Pure Python (zlib + struct)"""
    cx = cy = (size - 1) / 2.0
    corner = size * 0.24
    half = size * 0.45
    a_param = size * 0.245
    a2 = a_param * a_param
    stroke_half = max(1.0, size * 0.038)
    glow_width = max(2.0, size * 0.105)
    rad_glow_r = max(1.0, size * 0.44)
    dot_offset = a_param * 0.88
    dot_r = max(1.0, size * 0.036)
    border_band = max(1.5, size * 0.018)
    inv_sqrt2 = 1.0 / math.sqrt(2.0)

    rows = bytearray()
    for y in range(size):
        rows.append(0)
        dy = y - cy
        dy2 = dy * dy
        t_y = y / max(1, size - 1)
        for x in range(size):
            dx = x - cx
            ax = max(abs(dx) - (half - corner), 0.0)
            ay = max(abs(dy) - (half - corner), 0.0)
            box_d = math.hypot(ax, ay) - corner
            if box_d > 1.0:
                rows.extend((0, 0, 0, 0))
                continue

            # Dark navy background (#060B16 -> #122140) matching theme.py
            r = 6.0 + 12.0 * t_y
            g = 11.0 + 22.0 * t_y
            b = 22.0 + 42.0 * t_y
            alpha = 255 if box_d <= 0.0 else int(255.0 * (1.0 - box_d))

            # Subtle radial glow behind emblem
            r2 = dx * dx + dy2
            dist_r = math.sqrt(r2)
            if dist_r < rad_glow_r:
                rg_t = dist_r / rad_glow_r
                if rg_t < 0.55:
                    u = rg_t / 0.55
                    glow_a = 0.33 * (1.0 - u) + 0.12 * u
                    gr_bg = 56.0 + (52.0 - 56.0) * u
                    gg_bg = 189.0 + (211.0 - 189.0) * u
                    gb_bg = 248.0 + (153.0 - 248.0) * u
                else:
                    u = (rg_t - 0.55) / 0.45
                    glow_a = 0.12 * (1.0 - u)
                    gr_bg, gg_bg, gb_bg = 52.0, 211.0, 153.0
                r = r + (gr_bg - r) * glow_a
                g = g + (gg_bg - g) * glow_a
                b = b + (gb_bg - b) * glow_a

            # Subtle inner border highlight (#2B6CB0)
            if -border_band < box_d <= 0.0:
                b_cov = max(0.0, min(1.0, (border_band + box_d) / border_band))
                r = r + (43.0 - r) * (0.65 * b_cov)
                g = g + (108.0 - g) * (0.65 * b_cov)
                b = b + (176.0 - b) * (0.65 * b_cov)

            # Lemniscate of Bernoulli: (x^2 + y^2)^2 - 2 a^2 (x^2 - y^2) = 0
            if dist_r < 0.18 * a_param:
                lem_d = min(abs(dx - dy), abs(dx + dy)) * inv_sqrt2
            else:
                f_val = r2 * r2 - 2.0 * a2 * (dx * dx - dy2)
                dfx = 4.0 * dx * (r2 - a2)
                dfy = 4.0 * dy * (r2 + a2)
                grad = max(math.hypot(dfx, dfy), 1e-6)
                lem_d = abs(f_val) / grad

            # 3-stop horizontal gradient: Cyan (#38BDF8) -> Emerald (#34D399) -> Indigo (#818CF8)
            gt = max(0.0, min(1.0, (dx / max(1.0, 2.0 * a_param * 1.45)) + 0.5))
            if gt <= 0.5:
                u = gt * 2.0
                gr = 56.0 + (52.0 - 56.0) * u
                gg = 189.0 + (211.0 - 189.0) * u
                gb = 248.0 + (153.0 - 248.0) * u
            else:
                u = (gt - 0.5) * 2.0
                gr = 52.0 + (129.0 - 52.0) * u
                gg = 211.0 + (140.0 - 211.0) * u
                gb = 153.0 + (248.0 - 153.0) * u

            # Outer glow around Infinity curve
            if lem_d < glow_width:
                glow = ((glow_width - lem_d) / glow_width) ** 2.2 * 0.55
                r = r + (gr - r) * glow
                g = g + (gg - g) * glow
                b = b + (gb - b) * glow

            # Solid anti-aliased Infinity stroke with bright core
            if lem_d < stroke_half + 1.5:
                cov = max(0.0, min(1.0, (stroke_half + 1.0 - lem_d) / 2.0))
                core = max(0.0, 1.0 - (lem_d / max(1e-6, stroke_half * 0.72)))
                sr = gr + (235.0 - gr) * (0.45 * core)
                sg = gg + (250.0 - gg) * (0.45 * core)
                sb = gb + (255.0 - gb) * (0.45 * core)
                r = r + (sr - r) * cov
                g = g + (sg - g) * cov
                b = b + (sb - b) * cov

            # Two focal dots inside left (#38BDF8) and right (#34D399) loops
            d_left = math.hypot(dx + dot_offset, dy)
            if d_left < dot_r + 1.0:
                cov_d = max(0.0, min(1.0, dot_r + 0.75 - d_left))
                r = r + (56.0 - r) * cov_d
                g = g + (189.0 - g) * cov_d
                b = b + (248.0 - b) * cov_d
            else:
                d_right = math.hypot(dx - dot_offset, dy)
                if d_right < dot_r + 1.0:
                    cov_d = max(0.0, min(1.0, dot_r + 0.75 - d_right))
                    r = r + (52.0 - r) * cov_d
                    g = g + (211.0 - g) * cov_d
                    b = b + (153.0 - b) * cov_d

            rows.extend((
                max(0, min(255, int(r))),
                max(0, min(255, int(g))),
                max(0, min(255, int(b))),
                max(0, min(255, alpha)),
            ))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    parent = os.path.dirname(png_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(png_path, "wb") as f:
        f.write(png_bytes)
    return png_path


def build_icns(png_path, icns_path):
    """แปลง PNG เป็น macOS .icns หลายความละเอียดด้วย sips + iconutil"""
    if not (shutil.which("sips") and shutil.which("iconutil")):
        return False
    sizes = [16, 32, 128, 256, 512]
    with tempfile.TemporaryDirectory() as tmp:
        iconset = os.path.join(tmp, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        try:
            for sz in sizes:
                out_1x = os.path.join(iconset, f"icon_{sz}x{sz}.png")
                subprocess.run(
                    ["sips", "-z", str(sz), str(sz), png_path, "--out", out_1x],
                    check=True, capture_output=True,
                )
                out_2x = os.path.join(iconset, f"icon_{sz}x{sz}@2x.png")
                subprocess.run(
                    ["sips", "-z", str(sz * 2), str(sz * 2), png_path, "--out", out_2x],
                    check=True, capture_output=True,
                )
            subprocess.run(
                ["iconutil", "-c", "icns", iconset, "-o", icns_path],
                check=True, capture_output=True,
            )
            return os.path.isfile(icns_path)
        except Exception:
            return False


def create_info_plist(plist_path, version=None):
    """สร้างไฟล์ Info.plist สำหรับ macOS .app (เลขเวอร์ชันล้วนตามสเปก Apple + ป้าย BETA ในชื่อแอป)"""
    raw_ver = version or ne_version.__version__
    numeric_ver = ne_version.base_version(raw_ver)
    app_title = ne_version.display_app_name(raw_ver)
    plist = {
        "CFBundleName": app_title,
        "CFBundleDisplayName": app_title,
        "CFBundleIdentifier": "com.nescan.allos",
        "CFBundleVersion": numeric_ver,
        "CFBundleShortVersionString": numeric_ver,
        "CFBundlePackageType": "APPL",
        "CFBundleExecutable": "NE_Scan",
        "CFBundleIconFile": "AppIcon",
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
        "LSApplicationCategoryType": "public.app-category.utilities",
    }
    parent = os.path.dirname(plist_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(plist_path, "wb") as f:
        plistlib.dump(plist, f)
    return plist_path


def create_launcher_script(launcher_path):
    """สร้าง wrapper shell script (fallback เมื่อไม่ใช้ PyInstaller) — เปิด Native Desktop App ตรง"""
    script = r"""#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONTENTS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_BUNDLE="$(cd "$CONTENTS_DIR/.." && pwd)"
APP_PARENT="$(cd "$APP_BUNDLE/.." && pwd)"
APP_DIR="$CONTENTS_DIR/Resources/app"

PYTHON=""
for cand in "$APP_PARENT/../.venv/bin/python" /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    PYTHON="$cand"
    break
  fi
done

if [ -z "$PYTHON" ]; then
  /usr/bin/osascript -e 'display alert "NE_Scan" message "ไม่พบ Python 3 ในเครื่อง กรุณาติดตั้ง Python 3.11+" as critical' >/dev/null 2>&1 || true
  exit 1
fi

if [ "$APP_PARENT" = "/Applications" ] || [ "$APP_PARENT" = "$HOME/Applications" ] || [ ! -w "$APP_PARENT" ]; then
  export NE_SCAN_HOME="$HOME/Documents/NE_Scan"
elif [ -d "$APP_PARENT/../main-all-os" ]; then
  export NE_SCAN_HOME="$(cd "$APP_PARENT/../main-all-os" && pwd)"
else
  export NE_SCAN_HOME="$APP_PARENT"
fi

export PYTHONUNBUFFERED=1
mkdir -p "$NE_SCAN_HOME/output" "$NE_SCAN_HOME/data"
cd "$APP_DIR"
exec "$PYTHON" "$APP_DIR/app_launcher.py" "$@"
"""
    parent = os.path.dirname(launcher_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(launcher_path, "w", encoding="utf-8") as f:
        f.write(script)
    mode = os.stat(launcher_path).st_mode
    os.chmod(launcher_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return launcher_path


def copy_app_payload(src_root, dest_dir):
    """คัดลอกโค้ดและไฟล์จำเป็นแบบ sanitized (กรอง secrets/db/logs ออก)"""
    return pkg_common.stage_clean_payload(src_root, dest_dir)


def build_pyinstaller_mac_command(
    stage_dir,
    dist_dir,
    work_dir,
    spec_dir,
    icon_path=None,
):
    """สร้างคำสั่ง PyInstaller แบบ --onedir --windowed สำหรับ macOS NE_Scan.app"""
    entrypoint = os.path.join(stage_dir, "app_launcher.py")
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name",
        "NE_Scan",
        "--osx-bundle-identifier",
        "com.nescan.allos",
        "--distpath",
        dist_dir,
        "--workpath",
        work_dir,
        "--specpath",
        spec_dir,
    ]
    if icon_path:
        cmd.extend(["--icon", icon_path])

    cmd.extend(pkg_common.pyinstaller_common_flags(stage_dir))
    cmd.append(entrypoint)
    return cmd


def build_pyinstaller_mac_app(src_root=None, output_app_path=None, include_icon=True):
    """สร้าง macOS NE_Scan.app แบบ Standalone จริงด้วย PyInstaller (--onedir --windowed)"""
    if importlib.util.find_spec("PyInstaller") is None:
        raise RuntimeError("PyInstaller is not installed. Run: python -m pip install pyinstaller")

    src = os.path.abspath(src_root or DEFAULT_CORE_DIR)
    app_path = os.path.abspath(output_app_path or os.path.join(DEFAULT_MAC_DIR, "NE_Scan.app"))
    os.makedirs(os.path.dirname(app_path), exist_ok=True)
    icon_ok = False

    with tempfile.TemporaryDirectory() as tmp:
        stage_dir = os.path.join(tmp, "stage")
        dist_dir = os.path.join(tmp, "dist")
        work_dir = os.path.join(tmp, "work")
        spec_dir = os.path.join(tmp, "spec")
        copy_app_payload(src, stage_dir)

        icns_tmp = None
        if include_icon:
            png_path = os.path.join(tmp, "AppIcon.png")
            generate_icon_png(png_path, size=512)
            cand_icns = os.path.join(tmp, "AppIcon.icns")
            if build_icns(png_path, cand_icns):
                icns_tmp = cand_icns
                icon_ok = True

        cmd = build_pyinstaller_mac_command(
            stage_dir=stage_dir,
            dist_dir=dist_dir,
            work_dir=work_dir,
            spec_dir=spec_dir,
            icon_path=icns_tmp,
        )
        subprocess.run(cmd, check=True)

        built_app = os.path.join(dist_dir, "NE_Scan.app")
        if os.path.exists(app_path):
            shutil.rmtree(app_path)
        shutil.copytree(built_app, app_path, symlinks=True)

        contents = os.path.join(app_path, "Contents")
        res_dir = os.path.join(contents, "Resources")
        os.makedirs(res_dir, exist_ok=True)
        create_info_plist(os.path.join(contents, "Info.plist"), version=mac_ip_db.APP_VERSION)
        if icns_tmp and os.path.isfile(icns_tmp):
            shutil.copy2(icns_tmp, os.path.join(res_dir, "AppIcon.icns"))

    certifi_ca = pkg_common.verify_bundled_certifi(app_path)

    codesign = shutil.which("codesign")
    if codesign:
        subprocess.run([codesign, "--force", "--deep", "-s", "-", app_path], capture_output=True, text=True)

    return {
        "app_path": app_path,
        "icon_built": icon_ok,
        "mode": "pyinstaller",
        "certifi_ca": certifi_ca,
    }


def build_app_bundle(src_root=None, output_app_path=None, include_icon=True, mode="auto"):
    """สร้าง macOS NE_Scan.app (รองรับ mode: auto / pyinstaller / wrapper)"""
    if mode not in ("auto", "pyinstaller", "wrapper"):
        raise ValueError(f"Unsupported build mode: {mode}")

    has_pyinstaller = importlib.util.find_spec("PyInstaller") is not None
    if mode == "pyinstaller" or (mode == "auto" and has_pyinstaller):
        return build_pyinstaller_mac_app(
            src_root=src_root,
            output_app_path=output_app_path,
            include_icon=include_icon,
        )

    src = os.path.abspath(src_root or DEFAULT_CORE_DIR)
    app_path = os.path.abspath(output_app_path or os.path.join(DEFAULT_MAC_DIR, "NE_Scan.app"))
    contents = os.path.join(app_path, "Contents")
    macos_dir = os.path.join(contents, "MacOS")
    res_dir = os.path.join(contents, "Resources")

    if os.path.exists(app_path):
        shutil.rmtree(app_path)
    os.makedirs(macos_dir, exist_ok=True)
    os.makedirs(res_dir, exist_ok=True)

    create_launcher_script(os.path.join(macos_dir, "NE_Scan"))
    create_info_plist(os.path.join(contents, "Info.plist"), version=mac_ip_db.APP_VERSION)
    copy_app_payload(src, os.path.join(res_dir, "app"))

    icon_ok = False
    if include_icon:
        png_path = os.path.join(res_dir, "AppIcon.png")
        generate_icon_png(png_path, size=512)
        icon_ok = build_icns(png_path, os.path.join(res_dir, "AppIcon.icns"))
        if os.path.isfile(png_path):
            os.remove(png_path)

    return {"app_path": app_path, "icon_built": icon_ok, "mode": "wrapper"}


def build_dmg(app_path, dmg_path, volname=None, staged_app_name=None):
    """สร้างไฟล์ .dmg ติดตั้งบน macOS ด้วย hdiutil"""
    if not shutil.which("hdiutil"):
        return False
    if os.path.exists(dmg_path):
        os.remove(dmg_path)
    volume_label = volname or ne_version.display_app_name()
    bundle_name = staged_app_name or f"{ne_version.display_app_name()}.app"
    with tempfile.TemporaryDirectory() as stage:
        shutil.copytree(app_path, os.path.join(stage, bundle_name), symlinks=True)
        res = subprocess.run(
            [
                "hdiutil", "create",
                "-volname", volume_label,
                "-srcfolder", stage,
                "-ov", "-format", "UDZO",
                dmg_path,
            ],
            capture_output=True, text=True,
        )
        return res.returncode == 0 and os.path.isfile(dmg_path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build standalone macOS NE_Scan.app bundle")
    parser.add_argument("--output", help="Path ปลายทางสำหรับ NE_Scan.app")
    parser.add_argument("--dmg", action="store_true", help="สร้างไฟล์ .dmg สำหรับแจกจ่าย")
    parser.add_argument("--no-icon", action="store_true", help="ข้ามการสร้าง AppIcon.icns")
    parser.add_argument(
        "--mode",
        choices=["auto", "pyinstaller", "wrapper"],
        default="auto",
        help="โหมดสร้าง .app (auto / pyinstaller / wrapper)",
    )
    args = parser.parse_args(argv)

    info = build_app_bundle(
        DEFAULT_CORE_DIR,
        output_app_path=args.output,
        include_icon=not args.no_icon,
        mode=args.mode,
    )
    print(f"Built macOS app: {info['app_path']} (mode={info['mode']}, icon={info['icon_built']})")

    if args.dmg:
        dmg_dir = os.path.dirname(info["app_path"])
        dmg_path = os.path.join(dmg_dir, f"NE_Scan_v{mac_ip_db.APP_VERSION}.dmg")
        ok = build_dmg(info["app_path"], dmg_path)
        print(f"DMG {'created' if ok else 'failed'}: {dmg_path}")
        if not ok:
            sys.exit(1)


if __name__ == "__main__":
    main()
