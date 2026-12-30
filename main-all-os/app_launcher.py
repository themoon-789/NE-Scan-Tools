#!/usr/bin/env python3
"""
NE_Scan — Unified All-OS Application Launcher
=============================================
จุดเริ่มต้นเดียวสำหรับ macOS (.app), Windows (.exe/.bat/.vbs) และ Linux (.sh/.desktop)

Usage:
    python3 app_launcher.py                    # เปิด Standalone Native Desktop App (ค่าเริ่มต้น)
    python3 app_launcher.py --theme dark       # เปิด Desktop App ด้วยธีมที่กำหนด
    python3 app_launcher.py --cli              # เปิด Terminal CLI (main.py)
    python3 app_launcher.py --version          # แสดงเวอร์ชัน
"""

import argparse
import os
import runpy
import sys

import mac_ip_db
import main as ne_main
import ne_paths
import ne_scan_desktop
import ne_tls
import ne_version


def _run_bundled_module(module_relpath, extra_args=None):
    """รันสคริปต์ย่อยภายใน bundle (ใช้เมื่อรันจาก PyInstaller frozen binary)"""
    if (
        not module_relpath
        or "\x00" in module_relpath
        or os.path.isabs(module_relpath)
        or module_relpath.startswith(("/", "\\"))
    ):
        raise ValueError(f"Unsafe module path: {module_relpath}")
    abs_base = os.path.abspath(ne_paths.get_bundle_dir())
    abs_target = os.path.abspath(os.path.join(abs_base, module_relpath))
    try:
        if os.path.commonpath([abs_base, abs_target]) != abs_base or abs_target == abs_base:
            raise ValueError(f"Unsafe module path: {module_relpath}")
    except ValueError as exc:
        raise ValueError(f"Unsafe module path: {module_relpath}") from exc

    real_base = os.path.realpath(abs_base)
    allowed_roots = [real_base]
    contents_dir = os.path.dirname(real_base)
    if os.path.basename(real_base) == "Frameworks" and os.path.basename(contents_dir) == "Contents":
        res_dir = os.path.realpath(os.path.join(contents_dir, "Resources"))
        if os.path.isdir(res_dir):
            allowed_roots.append(res_dir)

    real_target = os.path.realpath(abs_target)
    in_allowed_root = False
    for root in allowed_roots:
        try:
            if os.path.commonpath([root, real_target]) == root and real_target != root:
                in_allowed_root = True
                break
        except ValueError:
            continue
    if not in_allowed_root:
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


def _configure_utf8_stdio():
    """ตั้งค่า stdout/stderr เป็น UTF-8 บน Windows console เมื่อ stream รองรับ reconfigure"""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                continue


def main(argv=None):
    _configure_utf8_stdio()
    ne_tls.configure_process_ssl_env()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) >= 2 and raw_argv[0] == "--run-module":
        _run_bundled_module(raw_argv[1], raw_argv[2:])
        return

    parser = argparse.ArgumentParser(
        description="NE_Scan All-OS Application Launcher (macOS / Windows / Linux)"
    )
    parser.add_argument("--cli", action="store_true", help="เปิดโหมด Terminal Interactive CLI")
    parser.add_argument(
        "--theme",
        choices=["system", "dark", "light"],
        default=None,
        help="โหมดธีมสำหรับ Standalone Native Desktop App (system/dark/light)",
    )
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

    ne_scan_desktop.run_desktop_app(theme=args.theme)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
