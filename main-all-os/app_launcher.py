#!/usr/bin/env python3
"""
NE_Scan — Unified All-OS Application Launcher
=============================================
จุดเริ่มต้นเดียวสำหรับ macOS (.app), Windows (.bat/.vbs) และ Linux (.sh/.desktop)

Usage:
    python3 app_launcher.py                    # เปิด Desktop Web UI (ค่าเริ่มต้น)
    python3 app_launcher.py --cli              # เปิด Terminal CLI (main.py)
    python3 app_launcher.py --port 8765        # กำหนดพอร์ต Web UI
    python3 app_launcher.py --no-open          # เปิด Web UI โดยไม่เด้ง Browser
    python3 app_launcher.py --version          # แสดงเวอร์ชัน
"""

import argparse
import sys

import mac_ip_db
import main as ne_main
import ne_scan_gui


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="NE_Scan All-OS Application Launcher (macOS / Windows / Linux)"
    )
    parser.add_argument("--cli", action="store_true", help="เปิดโหมด Terminal Interactive CLI")
    parser.add_argument("--port", type=int, default=8765, help="พอร์ตสำหรับ Desktop Web UI (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="ไม่ต้องเปิด Web Browser อัตโนมัติ")
    parser.add_argument("-V", "--version", action="store_true", help="แสดงเวอร์ชันโปรแกรม")
    args = parser.parse_args(argv)

    if args.version:
        print(
            f"NE_Scan v{mac_ip_db.APP_VERSION} "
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
