#!/usr/bin/env python3
"""
NE_Scan — Shared path helpers (All-OS & standalone .app aware)
- รองรับ env var `NE_SCAN_HOME` สำหรับกรณีรันจาก macOS .app ใน /Applications
- ไฟล์ผลลัพธ์ (report/scan/map) จะถูกบันทึกลงโฟลเดอร์ output/ อัตโนมัติ
- ไฟล์ input (CSV/JSON) ค้นหาจากโฟลเดอร์ปัจจุบัน, data/ และ output/
"""

import glob
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def get_bundle_dir():
    """คืนค่าโฟลเดอร์โค้ดและทรัพยากร (รองรับ PyInstaller frozen binary ผ่าน sys._MEIPASS)"""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.abspath(sys._MEIPASS)
    return SCRIPT_DIR


def get_base_dir():
    """คืนค่าโฟลเดอร์หลักสำหรับเก็บ data/ และ output/ (รองรับ NE_SCAN_HOME, .app และ .exe)"""
    custom = os.environ.get("NE_SCAN_HOME", "").strip()
    if custom:
        return os.path.abspath(custom)
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        contents_dir = os.path.dirname(exe_dir)
        if os.path.basename(exe_dir) == "MacOS" and os.path.basename(contents_dir) == "Contents":
            app_bundle = os.path.dirname(contents_dir)
            app_parent = os.path.dirname(app_bundle)
            dev_core = os.path.abspath(os.path.join(app_parent, "..", "main-all-os"))
            if os.path.isdir(dev_core):
                return dev_core
            return os.path.join(os.path.expanduser("~"), "Documents", "NE_Scan")
        if os.access(exe_dir, os.W_OK):
            return exe_dir
        return os.path.join(os.path.expanduser("~"), "Documents", "NE_Scan")
    return SCRIPT_DIR


OUTPUT_DIR = os.path.join(get_base_dir(), "output")
DATA_DIR = os.path.join(get_base_dir(), "data")


def out_path(filename):
    """คืน path ภายใน output/ ถ้า filename ไม่ได้ระบุโฟลเดอร์มาเอง"""
    if not filename or os.path.isabs(filename) or os.path.dirname(filename):
        return filename
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    return os.path.join(OUTPUT_DIR, filename)


def find_inputs(*patterns):
    """ค้นหาไฟล์ตาม pattern ใน cwd, data/ และ output/ (ไม่ซ้ำ, เรียงตามชื่อ)"""
    seen, results = set(), []
    cwd_real = os.path.realpath(os.getcwd())
    for base in (os.getcwd(), DATA_DIR, OUTPUT_DIR):
        for pat in patterns:
            for f in glob.glob(os.path.join(base, pat)):
                real = os.path.realpath(f)
                key = os.path.normcase(real)
                if key not in seen:
                    seen.add(key)
                    try:
                        rel = os.path.relpath(real, cwd_real)
                    except ValueError:
                        rel = real
                    results.append(rel)
    return sorted(results)
