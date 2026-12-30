#!/usr/bin/env python3
"""
NE_Scan — Unified All-OS Application Launcher
=============================================
จุดเริ่มต้นเดียวสำหรับ macOS (.app), Windows (.exe/.bat/.vbs) และ Linux (.sh/.desktop)

Usage:
    python3 app_launcher.py                    # เปิด Desktop Web UI (ค่าเริ่มต้น)
    python3 app_launcher.py --cli              # เปิด Terminal CLI (main.py)
    python3 app_launcher.py --port 8765        # กำหนดพอร์ต Web UI
    python3 app_launcher.py --no-open          # เปิด Web UI โดยไม่เด้ง Browser
    python3 app_launcher.py --version          # แสดงเวอร์ชัน
"""

import argparse
import os
import runpy
import sys

import mac_ip_db
import main as ne_main
import ne_paths
import ne_scan_gui
import ne_version


def _run_bundled_module(module_relpath, extra_args=None):
    """รันสคริปต์ย่อยภายใน bundle (ใช้เมื่อรันจาก PyInstaller .exe)"""
    if (
        not module_relpath
        or "\x00" in module_relpath
        or os.path.isabs(module_relpath)
        or module_relpath.startswith(("/", "\\"))
    ):
        raise ValueError(f"Unsafe module path: {module_relpath}")
    real_base = os.path.realpath(ne_paths.get_bundle_dir())
    real_target = os.path.realpath(os.path.join(real_base, module_relpath))
    try:
        common = os.path.commonpath([real_base, real_target])
    except ValueError as exc:
        raise ValueError(f"Unsafe module path: {module_relpath}") from exc
    if common != real_base or real_target == real_base:
        raise ValueError(f"Unsafe module path: {module_relpath}")
    if not os.path.isfile(real_target):
        raise FileNotFoundError(f"Bundled script not found: {module_relpath}")
    script_parent = os.path.dirname(real_target)
    if script_parent not in sys.path:
        sys.path.insert(0, script_parent)
    saved_argv = sys.argv
    sys.argv = [real_target, *(extra_args or [])]
    try:
        runpy.run_path(real_target, run_name="__main__")
    finally:
        sys.argv = saved_argv


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) >= 2 and raw_argv[0] == "--run-module":
        _run_bundled_module(raw_argv[1], raw_argv[2:])
        return

    parser = argparse.ArgumentParser(
        description="NE_Scan All-OS Application Launcher (macOS / Windows / Linux)"
    )
    parser.add_argument("--cli", action="store_true", help="เปิดโหมด Terminal Interactive CLI")
    parser.add_argument("--port", type=int, default=8765, help="พอร์ตสำหรับ Desktop Web UI (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="ไม่ต้องเปิด Web Browser อัตโนมัติ")
    parser.add_argument("-V", "--version", action="store_true", help="แสดงเวอร์ชันโปรแกรม")
    args = parser.parse_args(raw_argv)

    if args.version:
        print(
            f"NE_Scan {ne_version.format_version_banner()} "
            f"(All-OS Edition — macOS / Windows / Linux · DB: {mac_ip_db.DB_UPDATED})"
        )
        return

    if args.cli:
        ne_main.main([])
        return

    ne_scan_gui.run_gui(port=args.port, open_browser=not args.no_open)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
