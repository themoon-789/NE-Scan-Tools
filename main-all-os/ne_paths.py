#!/usr/bin/env python3
"""
NE_Scan — Shared path helpers (All-OS & standalone .app aware)
- รองรับ env var `NE_SCAN_HOME` สำหรับกรณีรันจาก macOS .app ใน /Applications หรือ read-only CWD
- ไฟล์ผลลัพธ์ (report/scan/map) จะถูกบันทึกลงโฟลเดอร์ output/ อัตโนมัติ
- ไฟล์ input (CSV/JSON) ค้นหาจากโฟลเดอร์ปัจจุบัน, data/ และ output/
"""

import glob
import os
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _is_writable_dir(path):
    """ตรวจสอบว่า path สามารถสร้าง/เขียนไฟล์ได้จริง (รองรับ directory ที่ยังไม่ถูกสร้างและ catch OSError)"""
    if not path:
        return False
    target = os.path.abspath(path)
    try:
        if os.path.exists(target):
            if not os.path.isdir(target) or not os.access(target, os.W_OK):
                return False
            probe = os.path.join(target, f".ne_write_probe_{os.getpid()}")
            with open(probe, "w", encoding="utf-8"):
                pass
            os.remove(probe)
            return True
        cur = target
        while cur and not os.path.exists(cur):
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
        return bool(cur and os.path.isdir(cur) and os.access(cur, os.W_OK))
    except OSError:
        return False


def ensure_dir(path):
    """สร้างโฟลเดอร์อย่างปลอดภัยและคืนค่า path"""
    os.makedirs(path, exist_ok=True)
    return path


def _writable_user_dir():
    """เลือกโฟลเดอร์ผู้ใช้ที่เขียนได้จริง (Documents -> AppSupport/.local -> tempdir)"""
    home = os.path.expanduser("~")
    candidates = [os.path.join(home, "Documents", "NE_Scan")]
    plat = sys.platform.lower()
    if plat == "darwin":
        candidates.append(os.path.join(home, "Library", "Application Support", "NE_Scan"))
    elif plat.startswith("linux"):
        xdg = os.environ.get("XDG_DATA_HOME", "").strip() or os.path.join(home, ".local", "share")
        candidates.append(os.path.join(xdg, "ne_scan"))
    elif plat.startswith("win"):
        local_app = os.environ.get("LOCALAPPDATA", "").strip() or home
        candidates.append(os.path.join(local_app, "NE_Scan"))
    candidates.append(os.path.join(tempfile.gettempdir(), "NE_Scan"))

    for cand in candidates:
        abs_cand = os.path.abspath(cand)
        try:
            ensure_dir(abs_cand)
            if _is_writable_dir(abs_cand):
                return abs_cand
        except OSError:
            continue
    return os.path.abspath(candidates[-1])


def get_bundle_dir():
    """คืนค่าโฟลเดอร์โค้ดและทรัพยากร (รองรับ PyInstaller frozen binary ผ่าน sys._MEIPASS)"""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.abspath(sys._MEIPASS)
    return SCRIPT_DIR


def get_base_dir():
    """คืนค่าโฟลเดอร์หลักที่เขียนได้สำหรับเก็บ data/ และ output/ (รองรับ NE_SCAN_HOME, .app, .exe และ read-only install)"""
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
            if os.path.isdir(dev_core) and _is_writable_dir(dev_core):
                return dev_core
            return _writable_user_dir()
        if _is_writable_dir(exe_dir):
            return exe_dir
        return _writable_user_dir()
    if _is_writable_dir(SCRIPT_DIR):
        return SCRIPT_DIR
    return _writable_user_dir()


OUTPUT_DIR = os.path.join(get_base_dir(), "output")
DATA_DIR = os.path.join(get_base_dir(), "data")


def get_output_dir():
    """คืนค่าโฟลเดอร์ output/ ปัจจุบัน (เคารพการ monkeypatch OUTPUT_DIR)"""
    return OUTPUT_DIR


def get_data_dir():
    """คืนค่าโฟลเดอร์ data/ ปัจจุบัน (เคารพการ monkeypatch DATA_DIR)"""
    return DATA_DIR


def out_path(filename):
    """คืน path ภายใน output/ ถ้า filename ไม่ได้ระบุโฟลเดอร์มาเอง"""
    if not filename or os.path.isabs(filename) or os.path.dirname(filename):
        return filename
    ensure_dir(OUTPUT_DIR)
    return os.path.join(OUTPUT_DIR, filename)


def find_inputs(*patterns):
    """ค้นหาไฟล์ตาม pattern ใน cwd, data/ และ output/ (ไม่ซ้ำ, เรียงตามชื่อ)"""
    seen, results = set(), []
    try:
        cwd = os.getcwd()
        cwd_real = os.path.realpath(cwd)
    except OSError:
        cwd = None
        cwd_real = None

    bases = []
    if cwd is not None:
        bases.append((cwd, True))
    bases.extend([(DATA_DIR, False), (OUTPUT_DIR, False)])

    for base, is_cwd in bases:
        for pat in patterns:
            for f in glob.glob(os.path.join(base, pat)):
                real = os.path.realpath(f)
                key = os.path.normcase(real)
                if key not in seen:
                    seen.add(key)
                    if is_cwd and cwd_real is not None:
                        try:
                            results.append(os.path.relpath(real, cwd_real))
                        except ValueError:
                            results.append(real)
                    else:
                        results.append(real)
    return sorted(results)
