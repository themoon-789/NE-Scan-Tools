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

CORE_ROOT_MODULES = [
    "app_launcher",
    "ne_scan_desktop",
    "main",
    "ne_paths",
    "ne_version",
    "mac_ip_db",
    "lookup_tool",
    "updater",
    "network_scanner",
    "port_scanner",
    "vuln_scanner",
    "net_device_audit",
    "windows_audit",
    "security_monitor",
    "monitor",
    "report_generator",
    "bcast_simple",
    "broadcast_monitor",
    "network_mapper",
    "toolkit_cli",
]

TOOLKIT_SUBMODULES = [
    "ne_toolkit",
    "ne_toolkit.models",
    "ne_toolkit.db",
    "ne_toolkit.mibs",
    "ne_toolkit.snmp",
    "ne_toolkit.dns_whois",
    "ne_toolkit.tftp",
    "ne_toolkit.syslog",
    "ne_toolkit.netflow",
    "ne_toolkit.net_utils",
    "ne_toolkit.tools_snmp",
    "ne_toolkit.tools_ipam_dns",
    "ne_toolkit.tools_ops",
]

DESKTOP_SUBMODULES = [
    "ne_desktop",
    "ne_desktop.theme",
    "ne_desktop.workers",
    "ne_desktop.widgets",
    "ne_desktop.topology_view",
    "ne_desktop.report_viewer",
    "ne_desktop.toolkit_tabs",
    "ne_desktop.main_window",
]

QT_HIDDEN_IMPORTS = [
    "PySide6.QtCore",
    "PySide6.QtGui",
    "PySide6.QtWidgets",
    "PySide6.QtSvg",
]

QT_EXCLUDES = [
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtQuick",
    "PySide6.QtQml",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
    "PySide6.QtPdf",
    "PySide6.QtSql",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtSensors",
    "PySide6.QtBluetooth",
    "PySide6.QtPositioning",
    "PySide6.QtLocation",
    "PySide6.QtNfc",
    "PySide6.QtRemoteObjects",
    "PySide6.QtScxml",
    "PySide6.QtStateMachine",
    "PySide6.QtTextToSpeech",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtTest",
]

IGNORE_NAMES = (
    "__pycache__", "*.pyc", ".DS_Store",
    "credential.json", "remoteServer.json", "devices_ip.txt",
    "deploy_commands.txt", "oui_cache.json", "monitor_baseline.json",
    "gui_launch.log", "gui_server.state",
    "*.pem", "*.key", "*.p12", "*.pfx",
    "*.log", "*.csv", "*.state", "*.tmp", "*.bak",
    "*.db", "*.sqlite", "*.sqlite-*",
    "logs", "session-logs", "baseline",
)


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
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)
    os.makedirs(stage_dir, exist_ok=True)

    for mod_name in CORE_ROOT_MODULES:
        src = os.path.join(src_root, f"{mod_name}.py")
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(stage_dir, f"{mod_name}.py"))

    for doc_name in ("README.md", "LICENSE"):
        src = os.path.join(src_root, doc_name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(stage_dir, doc_name))

    for folder in ("data", "docs", "extras", "ne_toolkit", "ne_desktop"):
        src_folder = os.path.join(src_root, folder)
        if os.path.isdir(src_folder):
            shutil.copytree(
                src_folder,
                os.path.join(stage_dir, folder),
                ignore=shutil.ignore_patterns(*IGNORE_NAMES),
            )
    return stage_dir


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
        "--paths",
        stage_dir,
    ]
    if icon_path:
        cmd.extend(["--icon", icon_path])
    if version_file:
        cmd.extend(["--version-file", version_file])

    for mod_name in CORE_ROOT_MODULES:
        cmd.extend(["--hidden-import", mod_name])
        py_file = os.path.join(stage_dir, f"{mod_name}.py")
        if os.path.isfile(py_file):
            cmd.extend(["--add-data", f"{py_file}{os.pathsep}."])

    for tk_mod in TOOLKIT_SUBMODULES + DESKTOP_SUBMODULES + QT_HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", tk_mod])

    for exc_mod in QT_EXCLUDES:
        cmd.extend(["--exclude-module", exc_mod])

    for extra_file in ("README.md", "LICENSE"):
        path = os.path.join(stage_dir, extra_file)
        if os.path.isfile(path):
            cmd.extend(["--add-data", f"{path}{os.pathsep}."])

    for folder in ("data", "docs", "extras", "ne_toolkit", "ne_desktop"):
        folder_path = os.path.join(stage_dir, folder)
        if os.path.isdir(folder_path):
            cmd.extend(["--add-data", f"{folder_path}{os.pathsep}{folder}"])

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
    return {
        "exe_path": exe_path,
        "app_name": ne_version.display_app_name(semver),
        "version": semver,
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
