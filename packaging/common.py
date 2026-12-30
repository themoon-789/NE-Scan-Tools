#!/usr/bin/env python3
"""
NE_Scan — Shared Packaging Constants, Staging & Certifi Verification
====================================================================
Centralized helpers shared by macOS, Windows, and Linux PyInstaller builders.
Must remain importable with zero third-party packages (uses lazy importlib checks).
"""

from __future__ import annotations

import importlib.util
import os
import shutil

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(THIS_DIR, ".."))
DEFAULT_CORE_DIR = os.path.join(REPO_ROOT, "main-all-os")

ROOT_PAYLOAD_FILES: list[str] = [
    "app_launcher.py",
    "ne_scan_desktop.py",
    "main.py",
    "ne_paths.py",
    "ne_tls.py",
    "ne_sources.py",
    "ne_intel.py",
    "ne_pdf.py",
    "ne_version.py",
    "mac_ip_db.py",
    "lookup_tool.py",
    "updater.py",
    "network_scanner.py",
    "port_scanner.py",
    "vuln_scanner.py",
    "net_device_audit.py",
    "windows_audit.py",
    "security_monitor.py",
    "monitor.py",
    "report_generator.py",
    "bcast_simple.py",
    "broadcast_monitor.py",
    "network_mapper.py",
    "toolkit_cli.py",
    "README.md",
    "LICENSE",
]

CORE_ROOT_MODULES: list[str] = [
    os.path.splitext(fname)[0] for fname in ROOT_PAYLOAD_FILES if fname.endswith(".py")
]

TOOLKIT_SUBMODULES: list[str] = [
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

DEFAULT_DESKTOP_SUBMODULES: tuple[str, ...] = (
    "ne_desktop",
    "ne_desktop.theme",
    "ne_desktop.workers",
    "ne_desktop.widgets",
    "ne_desktop.topology_view",
    "ne_desktop.report_viewer",
    "ne_desktop.toolkit_tabs",
    "ne_desktop.main_window",
)


def discover_desktop_submodules(main_dir: str | None = None) -> list[str]:
    """Discover `ne_desktop` submodules dynamically (auto-includes e.g. `e2e_probe`)."""
    base = os.path.abspath(main_dir or DEFAULT_CORE_DIR)
    desktop_dir = os.path.join(base, "ne_desktop")
    modules: list[str] = list(DEFAULT_DESKTOP_SUBMODULES)
    seen = set(modules)

    if os.path.isdir(desktop_dir):
        for fname in sorted(os.listdir(desktop_dir)):
            if not fname.endswith(".py") or fname == "__init__.py" or fname.startswith("_"):
                continue
            mod_name = f"ne_desktop.{fname[:-3]}"
            if mod_name not in seen:
                seen.add(mod_name)
                modules.append(mod_name)
    return modules


DESKTOP_SUBMODULES: list[str] = discover_desktop_submodules(DEFAULT_CORE_DIR)

QT_HIDDEN_IMPORTS: list[str] = [
    "PySide6.QtCore",
    "PySide6.QtGui",
    "PySide6.QtWidgets",
    "PySide6.QtSvg",
]

QT_EXCLUDES: list[str] = [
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

IGNORE_NAMES: tuple[str, ...] = (
    "__pycache__",
    "*.pyc",
    ".DS_Store",
    "credential.json",
    "remoteServer.json",
    "devices_ip.txt",
    "deploy_commands.txt",
    "oui_cache.json",
    "api_keys.json",
    "ipinfo_db",
    "monitor_baseline.json",
    "gui_launch.log",
    "gui_server.state",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.log",
    "*.csv",
    "*.state",
    "*.tmp",
    "*.bak",
    "*.db",
    "*.sqlite",
    "*.sqlite-*",
    "logs",
    "session-logs",
    "baseline",
)

PAYLOAD_FOLDERS: tuple[str, ...] = ("data", "docs", "extras", "ne_toolkit", "ne_desktop")


def stage_clean_payload(src_root: str, dest_dir: str) -> str:
    """Copy core scripts, docs, data, and sanitized extras into a clean staging dir."""
    if os.path.exists(dest_dir):
        shutil.rmtree(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)

    for fname in ROOT_PAYLOAD_FILES:
        src_file = os.path.join(src_root, fname)
        if os.path.isfile(src_file):
            shutil.copy2(src_file, os.path.join(dest_dir, fname))

    for folder in PAYLOAD_FOLDERS:
        src_folder = os.path.join(src_root, folder)
        if os.path.isdir(src_folder):
            shutil.copytree(
                src_folder,
                os.path.join(dest_dir, folder),
                ignore=shutil.ignore_patterns(*IGNORE_NAMES),
            )
    return dest_dir


def pyinstaller_common_flags(stage_dir: str, main_dir: str | None = None) -> list[str]:
    """Return shared PyInstaller --paths / --hidden-import / --collect-data / --add-data flags."""
    flags: list[str] = ["--paths", stage_dir]

    for mod_name in CORE_ROOT_MODULES:
        flags.extend(["--hidden-import", mod_name])
        py_file = os.path.join(stage_dir, f"{mod_name}.py")
        if os.path.isfile(py_file):
            flags.extend(["--add-data", f"{py_file}{os.pathsep}."])

    desktop_mods = discover_desktop_submodules(main_dir or stage_dir)
    for sub_mod in TOOLKIT_SUBMODULES + desktop_mods + QT_HIDDEN_IMPORTS:
        flags.extend(["--hidden-import", sub_mod])

    if importlib.util.find_spec("certifi") is not None:
        flags.extend(["--hidden-import", "certifi", "--collect-data", "certifi"])

    for exc_mod in QT_EXCLUDES:
        flags.extend(["--exclude-module", exc_mod])

    for doc_file in ("README.md", "LICENSE"):
        doc_path = os.path.join(stage_dir, doc_file)
        if os.path.isfile(doc_path):
            flags.extend(["--add-data", f"{doc_path}{os.pathsep}."])

    for folder in PAYLOAD_FOLDERS:
        folder_path = os.path.join(stage_dir, folder)
        if os.path.isdir(folder_path):
            flags.extend(["--add-data", f"{folder_path}{os.pathsep}{folder}"])

    return flags


def find_bundled_certifi(bundle_root: str) -> str | None:
    """Locate bundled `certifi/cacert.pem` inside a PyInstaller dir bundle or onefile executable."""
    if not bundle_root:
        return None
    if os.path.isdir(bundle_root):
        for dirpath, dirnames, filenames in os.walk(bundle_root):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            if os.path.basename(dirpath) == "certifi" and "cacert.pem" in filenames:
                cand = os.path.join(dirpath, "cacert.pem")
                if os.path.isfile(cand) and os.path.getsize(cand) > 0:
                    return cand
        return None

    if os.path.isfile(bundle_root):
        try:
            from PyInstaller.archive.readers import CArchiveReader

            reader = CArchiveReader(bundle_root)
            for name, meta in reader.toc.items():
                norm = name.replace("\\", "/")
                if norm == "certifi/cacert.pem" or norm.endswith("/certifi/cacert.pem"):
                    uncompressed_len = meta[2] if len(meta) > 2 else 0
                    if uncompressed_len > 0:
                        return norm
        except Exception:
            return None
    return None


def verify_bundled_certifi(bundle_root: str) -> str:
    """Assert that a non-empty `certifi/cacert.pem` exists inside `bundle_root`."""
    found = find_bundled_certifi(bundle_root)
    if not found:
        raise RuntimeError(
            f"Bundled certifi CA store (certifi/cacert.pem) not found inside: {bundle_root}"
        )
    return found
