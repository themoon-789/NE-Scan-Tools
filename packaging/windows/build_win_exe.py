#!/usr/bin/env python3
"""
NE_Scan — Windows Standalone .exe Builder (PyInstaller)
=======================================================
สร้างไฟล์ NE_Scan_v<version>.exe สำหรับ Windows 10/11
- ฝัง Windows PE VersionInfo (ProductName = 'NE_Scan BETA' เมื่อเป็น beta)
- สร้างไอคอน .ico แบบ Pure Python (ไม่ต้องติดตั้ง Pillow)
- คัดกรองไฟล์อ่อนไหวออกก่อน bundle เสมอ (credential.json, *.pem, *.log)

Usage:
    python packaging/windows/build_win_exe.py
    python packaging/windows/build_win_exe.py --dist dist
"""

import argparse
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(THIS_DIR, "..", ".."))
DEFAULT_CORE_DIR = os.path.join(REPO_ROOT, "main-all-os")
DEFAULT_DIST_DIR = os.path.join(REPO_ROOT, "dist")
MAC_BUILDER_PATH = os.path.join(REPO_ROOT, "packaging", "macos", "build_mac_app.py")

if DEFAULT_CORE_DIR not in sys.path:
    sys.path.insert(0, DEFAULT_CORE_DIR)

import ne_version  # noqa: E402

pkg_common = sys.modules.get("ne_packaging_common")
if pkg_common is None:
    _common_spec = importlib.util.spec_from_file_location(
        "ne_packaging_common", os.path.join(REPO_ROOT, "packaging", "common.py")
    )
    pkg_common = importlib.util.module_from_spec(_common_spec)
    sys.modules["ne_packaging_common"] = pkg_common
    _common_spec.loader.exec_module(pkg_common)

CORE_ROOT_MODULES = pkg_common.CORE_ROOT_MODULES
TOOLKIT_SUBMODULES = pkg_common.TOOLKIT_SUBMODULES
DESKTOP_SUBMODULES = pkg_common.DESKTOP_SUBMODULES
QT_HIDDEN_IMPORTS = pkg_common.QT_HIDDEN_IMPORTS
QT_EXCLUDES = pkg_common.QT_EXCLUDES
IGNORE_NAMES = pkg_common.IGNORE_NAMES


def _generate_png_icon(png_path, size=256):
    """Reuse the pure-Python Radar icon generator from packaging/macos/build_mac_app.py."""
    spec = importlib.util.spec_from_file_location("ne_mac_builder_icon", MAC_BUILDER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_icon_png(png_path, size=size)


def png_to_ico(png_path, ico_path, size=256):
    """Wrap a PNG image into a Vista+ .ico container using pure Python."""
    with open(png_path, "rb") as fh:
        png_bytes = fh.read()
    dim = 0 if size >= 256 else int(size)
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), 6 + 16)
    parent = os.path.dirname(ico_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(ico_path, "wb") as fh:
        fh.write(header + entry + png_bytes)
    return ico_path


def create_version_info_file(version_file_path, version=None):
    """Generate a PyInstaller VSVersionInfo resource file with BETA-aware app metadata."""
    semver = ne_version.normalize_version(version or ne_version.__version__)
    core = ne_version.base_version(semver)
    parts = [int(p) for p in core.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    ver_tuple = (parts[0], parts[1], parts[2], 0)
    app_name = ne_version.display_app_name(semver)
    exe_name = f"NE_Scan_v{semver}.exe"
    description = f"{app_name} — All-OS Network Security Toolkit"

    content = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={ver_tuple},
    prodvers={ver_tuple},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          '040904B0',
          [
            StringStruct('CompanyName', 'themoon-789'),
            StringStruct('FileDescription', {description!r}),
            StringStruct('FileVersion', {semver!r}),
            StringStruct('InternalName', {app_name!r}),
            StringStruct('LegalCopyright', 'MIT License'),
            StringStruct('OriginalFilename', {exe_name!r}),
            StringStruct('ProductName', {app_name!r}),
            StringStruct('ProductVersion', {semver!r})
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    parent = os.path.dirname(version_file_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(version_file_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return version_file_path


def stage_clean_payload(src_root, stage_dir):
    """Copy scripts, docs, data, and sanitized extras into a clean PyInstaller build dir."""
    return pkg_common.stage_clean_payload(src_root, stage_dir)


def build_pyinstaller_command(
    stage_dir,
    dist_dir,
    work_dir,
    spec_dir,
    version=None,
    icon_path=None,
    version_file=None,
):
    """Construct the PyInstaller CLI invocation for a single-file Windows .exe."""
    semver = ne_version.normalize_version(version or ne_version.__version__)
    exe_stem = f"NE_Scan_v{semver}"
    entrypoint = os.path.join(stage_dir, "app_launcher.py")

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        exe_stem,
        "--distpath",
        dist_dir,
        "--workpath",
        work_dir,
        "--specpath",
        spec_dir,
    ]
    if icon_path:
        cmd.extend(["--icon", icon_path])
    if version_file:
        cmd.extend(["--version-file", version_file])

    cmd.extend(pkg_common.pyinstaller_common_flags(stage_dir))
    cmd.append(entrypoint)
    return cmd


def build_windows_exe(core_dir=None, dist_dir=None, include_icon=True, version=None):
    """Build standalone Windows NE_Scan_v<ver>.exe via PyInstaller."""
    if importlib.util.find_spec("PyInstaller") is None:
        raise RuntimeError(
            "PyInstaller is not installed. Run: python -m pip install pyinstaller"
        )

    src_root = os.path.abspath(core_dir or DEFAULT_CORE_DIR)
    out_dist = os.path.abspath(dist_dir or DEFAULT_DIST_DIR)
    os.makedirs(out_dist, exist_ok=True)
    semver = ne_version.normalize_version(version or ne_version.__version__)

    with tempfile.TemporaryDirectory() as tmp:
        stage_dir = os.path.join(tmp, "stage")
        work_dir = os.path.join(tmp, "work")
        spec_dir = os.path.join(tmp, "spec")
        stage_clean_payload(src_root, stage_dir)

        ver_file = create_version_info_file(
            os.path.join(tmp, "version_info.txt"),
            version=semver,
        )
        ico_path = None
        if include_icon:
            png_path = os.path.join(tmp, "AppIcon.png")
            _generate_png_icon(png_path, size=256)
            ico_path = png_to_ico(png_path, os.path.join(tmp, "AppIcon.ico"), size=256)

        cmd = build_pyinstaller_command(
            stage_dir=stage_dir,
            dist_dir=out_dist,
            work_dir=work_dir,
            spec_dir=spec_dir,
            version=semver,
            icon_path=ico_path,
            version_file=ver_file,
        )
        subprocess.run(cmd, check=True)

    exe_path = os.path.join(out_dist, f"NE_Scan_v{semver}.exe")
    certifi_ca = pkg_common.verify_bundled_certifi(exe_path)
    return {
        "exe_path": exe_path,
        "app_name": ne_version.display_app_name(semver),
        "version": semver,
        "certifi_ca": certifi_ca,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build standalone Windows NE_Scan .exe via PyInstaller")
    parser.add_argument("--dist", default=DEFAULT_DIST_DIR, help="Output directory for .exe (default: dist/)")
    parser.add_argument("--no-icon", action="store_true", help="Skip generating AppIcon.ico")
    args = parser.parse_args(argv)

    try:
        info = build_windows_exe(
            core_dir=DEFAULT_CORE_DIR,
            dist_dir=args.dist,
            include_icon=not args.no_icon,
        )
    except Exception as exc:
        print(f"❌ Windows .exe build failed: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Built Windows exe: {info['exe_path']} ({info['app_name']} v{info['version']})")


if __name__ == "__main__":
    main()
