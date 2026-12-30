#!/usr/bin/env python3
"""
NE_Scan — Standalone Native Desktop App Entrypoint (PySide6 / Qt 6)
===================================================================
จุดเปิดแอพ Desktop Native แท้ (ไม่มี HTTP Server และไม่เปิด Browser)

Usage:
    python3 ne_scan_desktop.py
    python3 ne_scan_desktop.py --theme dark
    python3 ne_scan_desktop.py --version
"""

from __future__ import annotations

import argparse
import sys

import mac_ip_db
import ne_tls
import ne_version


def run_desktop_app(theme: str | None = None) -> int:
    """เปิดหน้าต่าง Standalone Native Desktop (lazy-import Qt เพื่อรักษา zero-dep CLI)"""
    ne_tls.configure_process_ssl_env()
    from ne_desktop.main_window import run_desktop_app as _run_qt_app

    return _run_qt_app(theme=theme)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NE_Scan Standalone Native Desktop App (PySide6 / Qt 6)")
    parser.add_argument("--theme", choices=["system", "dark", "light"], default=None, help="โหมดธีม (system/dark/light)")
    parser.add_argument("-V", "--version", action="store_true", help="แสดงเวอร์ชันโปรแกรม")
    args = parser.parse_args(argv)

    if args.version:
        print(
            f"NE_Scan {ne_version.format_version_banner()} "
            f"(Standalone Native Desktop — PySide6 / Qt 6 · DB: {mac_ip_db.DB_UPDATED})"
        )
        return 0

    return run_desktop_app(theme=args.theme)


if __name__ == "__main__":
    sys.exit(main())
