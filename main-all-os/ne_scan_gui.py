#!/usr/bin/env python3
"""
NE_Scan — All-OS Pure-Python Desktop Web UI
===========================================
Local-only offline Web Dashboard (bind 127.0.0.1 + per-session CSRF token)
รองรับ macOS, Windows 10/11 และ Linux โดยไม่ต้องติดตั้ง third-party library

Usage:
    python3 ne_scan_gui.py
    python3 ne_scan_gui.py --port 8765 --no-open
"""

import argparse
import ipaddress
import json
import mimetypes
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import lookup_tool
import mac_ip_db
import main as ne_main
import ne_paths
import ne_version
import network_mapper
import network_scanner
import port_scanner
import updater
import vuln_scanner

ALLOWED_OUTPUT_EXTS = {".html", ".json", ".csv", ".mmd", ".txt"}
MAX_REQUEST_BODY_BYTES = 1_048_576
REPORT_HTML_CSP = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "connect-src 'none'; "
    "form-action 'none'"
)

_PREVIEW_LOCK = threading.Lock()
_TOPO_PREVIEWS = {}
_SCAN_PREVIEWS = {}
_MAX_PREVIEWS = 12

TERMINAL_TOOLS = {
    "main": ("main.py", False, "NE_Scan Interactive CLI"),
    "monitor": ("monitor.py", False, "Continuous Network Monitor"),
    "bcast": ("bcast_simple.py", True, "Broadcast Storm Monitor (sudo)"),
    "cisco": (os.path.join("extras", "CiscoIOS_v0.6", "main.py"), False, "Cisco IOS Toolkit"),
    "scp-server": (os.path.join("extras", "siraspaces", "scp_server.py"), False, "SCP/SFTP Server (siraspaces)"),
    "net-dev": ("net_device_audit.py", False, "Network Device Audit"),
    "win": ("windows_audit.py", False, "Windows Security Audit"),
    "sec": ("security_monitor.py", False, "Security & Privacy Monitor"),
}


def find_available_port(host="127.0.0.1", preferred=8765):
    """หาพอร์ตว่างบน host (ลอง preferred ก่อน แล้ว fallback ไป ephemeral port)"""
    for candidate in (preferred, 0):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((host, candidate))
                return s.getsockname()[1]
        except OSError:
            continue
    return preferred


def get_system_status(active_jobs=0):
    """รวบรวมสถานะระบบ เครื่องปัจจุบัน และฐานข้อมูล OUI/IP"""
    local_ip, default_subnet, ip_scope = ne_main.get_local_subnet_hint()
    stats = mac_ip_db.get_db_stats()
    return {
        "app_name": ne_version.APP_NAME,
        "app_version": ne_version.__version__,
        "is_beta": ne_version.is_beta(),
        "app_channel": ne_version.CHANNEL,
        "update_channel": updater.load_update_channel(),
        "db_updated": mac_ip_db.DB_UPDATED,
        "os": f"{platform.system()} {platform.release()}",
        "hostname": socket.gethostname(),
        "python": platform.python_version(),
        "local_ip": local_ip,
        "ip_scope": ip_scope,
        "default_subnet": default_subnet,
        "output_dir": ne_paths.OUTPUT_DIR,
        "data_dir": ne_paths.DATA_DIR,
        "oui_builtin": stats["builtin_oui_count"],
        "oui_cached": stats["cached_oui_count"],
        "unique_vendors": stats["unique_vendors"],
        "special_ip_ranges": stats["special_ip_ranges"],
        "known_ip_services": stats["known_ip_services"],
        "active_jobs": active_jobs,
    }


def perform_lookup(query):
    """ค้นหาข้อมูล IP / CIDR / MAC / OUI / Vendor และคืนผลลัพธ์เป็น dict"""
    text = (query or "").strip()
    if not text:
        return {"ok": False, "error": "กรุณาระบุ IP, CIDR, MAC/OUI หรือชื่อ Vendor"}

    qtype = lookup_tool.detect_query_type(text)
    if qtype == "cidr":
        info = mac_ip_db.calculate_subnet(text)
        return {"ok": info["valid"], "type": "cidr", "data": info}
    if qtype == "ip":
        info = mac_ip_db.classify_ip(text)
        return {"ok": info["valid"], "type": "ip", "data": info}
    if qtype == "mac":
        padded = text
        if re.fullmatch(r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}", text):
            padded = text.replace("-", ":") + ":00:00:00"
        info = mac_ip_db.analyze_mac(padded)
        return {"ok": info["valid"], "type": "mac", "data": info}
    matches, total = mac_ip_db.search_oui_by_vendor(text, limit=50)
    return {
        "ok": True,
        "type": "vendor",
        "data": {
            "keyword": text,
            "total": total,
            "matches": [{"oui": p, "vendor": v} for p, v in matches],
        },
    }


def list_output_files():
    """แสดงรายการไฟล์ผลลัพธ์ใน output/ เรียงจากใหม่ไปเก่า"""
    os.makedirs(ne_paths.OUTPUT_DIR, exist_ok=True)
    items = []
    for name in os.listdir(ne_paths.OUTPUT_DIR):
        full = os.path.join(ne_paths.OUTPUT_DIR, name)
        if not os.path.isfile(full):
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_OUTPUT_EXTS:
            continue
        st = os.stat(full)
        items.append({
            "name": name,
            "ext": ext,
            "size": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "url": f"/files/{urllib.parse.quote(name)}",
            "_mtime": st.st_mtime,
        })
    items.sort(key=lambda x: -x["_mtime"])
    for it in items:
        it.pop("_mtime", None)
    return items


def list_input_files():
    """แสดงไฟล์ CSV/JSON ที่นำเข้าสร้างแผนผังได้จาก data/ และ output/"""
    found = []
    seen = set()
    for base, label in ((ne_paths.DATA_DIR, "data"), (ne_paths.OUTPUT_DIR, "output")):
        if not os.path.isdir(base):
            continue
        real_base = os.path.realpath(base)
        for name in sorted(os.listdir(base)):
            ext = os.path.splitext(name)[1].lower()
            if ext not in (".csv", ".json"):
                continue
            full = os.path.realpath(os.path.join(real_base, name))
            try:
                if os.path.commonpath([real_base, full]) != real_base or full == real_base:
                    continue
            except ValueError:
                continue
            if not os.path.isfile(full) or full in seen:
                continue
            seen.add(full)
            found.append({"label": f"{label}/{name}", "path": full})
    return found


def resolve_safe_input_file(input_file):
    """ตรวจสอบว่า input_file อยู่ภายใน DATA_DIR หรือ OUTPUT_DIR อย่างปลอดภัย"""
    raw = str(input_file or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError("Invalid input file path")
    real_target = os.path.realpath(raw)
    for base_dir in (ne_paths.DATA_DIR, ne_paths.OUTPUT_DIR):
        real_base = os.path.realpath(base_dir)
        try:
            if os.path.commonpath([real_base, real_target]) == real_base and real_target != real_base:
                return real_target
        except ValueError:
            continue
    raise ValueError("Input file must reside inside data/ or output/ directory")


def safe_output_file(filename):
    """คืน path จริงใน OUTPUT_DIR และป้องกัน path traversal และ symlink escape"""
    decoded = urllib.parse.unquote(filename or "")
    if not decoded or "\x00" in decoded or "/" in decoded or "\\" in decoded or ".." in decoded:
        return None
    real_base = os.path.realpath(ne_paths.OUTPUT_DIR)
    real_target = os.path.realpath(os.path.join(real_base, decoded))
    try:
        if os.path.commonpath([real_base, real_target]) != real_base or real_target == real_base:
            return None
    except ValueError:
        return None
    if not os.path.isfile(real_target):
        return None
    return real_target


def open_in_terminal(tool_key, use_sudo=False):
    """เปิดเครื่องมือ CLI ในหน้าต่าง Terminal ของแต่ละ OS (macOS / Windows / Linux)"""
    spec = TERMINAL_TOOLS.get(tool_key)
    if spec is None:
        return {"ok": False, "error": f"Unknown tool: {tool_key}"}

    rel_script, default_sudo, title = spec
    bundle_dir = ne_paths.get_bundle_dir()
    script_path = os.path.join(bundle_dir, rel_script)
    if not os.path.exists(script_path):
        return {"ok": False, "error": f"Script not found: {rel_script}"}

    want_sudo = bool(use_sudo or default_sudo)
    system = platform.system().lower()
    py_exe = sys.executable
    is_frozen = bool(getattr(sys, "frozen", False))
    launch_args = ["--run-module", rel_script] if is_frozen else [script_path]
    work_cwd = ne_paths.get_base_dir() if is_frozen else ne_paths.SCRIPT_DIR

    if system == "darwin":
        sudo_prefix = "sudo " if want_sudo else ""
        arg_str = " ".join(shlex.quote(p) for p in launch_args)
        shell_cmd = f"cd {shlex.quote(work_cwd)} && {sudo_prefix}{shlex.quote(py_exe)} {arg_str}"
        osa_cmd = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{osa_cmd}"',
                          "-e", 'tell application "Terminal" to activate'])
        return {"ok": True, "tool": tool_key, "title": title, "os": "macOS"}

    if system == "windows":
        subprocess.Popen(
            ["cmd", "/c", "start", title, "cmd", "/k", py_exe, *launch_args],
            cwd=work_cwd,
        )
        return {"ok": True, "tool": tool_key, "title": title, "os": "Windows"}

    # Linux
    prefix = ["sudo", py_exe, *launch_args] if want_sudo else [py_exe, *launch_args]
    cmd_str = " ".join(shlex.quote(p) for p in prefix) + "; echo; read -p 'Press Enter to close...'"
    for term_cmd in (
        ["x-terminal-emulator", "-e", "bash", "-c", cmd_str],
        ["gnome-terminal", "--", "bash", "-c", cmd_str],
        ["konsole", "-e", "bash", "-c", cmd_str],
        ["xterm", "-e", "bash", "-c", cmd_str],
    ):
        if shutil.which(term_cmd[0]):
            subprocess.Popen(term_cmd, cwd=work_cwd)
            return {"ok": True, "tool": tool_key, "title": title, "os": "Linux"}

    return {"ok": False, "error": "No supported terminal emulator found"}


class JobManager:
    """จัดการงานสแกนเบื้องหลังแบบ thread-safe"""

    def __init__(self, max_jobs=100):
        self._lock = threading.Lock()
        self._jobs = {}
        self._max_jobs = max(1, int(max_jobs))

    def _prune_locked(self):
        if len(self._jobs) <= self._max_jobs:
            return
        for jid in list(self._jobs.keys()):
            if len(self._jobs) <= self._max_jobs:
                break
            if self._jobs[jid].get("status") != "running":
                self._jobs.pop(jid, None)

    def start_job(self, kind, fn):
        job_id = uuid.uuid4().hex[:10]
        record = {
            "id": job_id,
            "kind": kind,
            "status": "running",
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "finished_at": None,
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = record
            self._prune_locked()

        def _worker():
            try:
                res = fn()
                with self._lock:
                    record["status"] = "done"
                    record["result"] = res
                    record["finished_at"] = datetime.now().isoformat(timespec="seconds")
                    self._prune_locked()
            except Exception as exc:
                with self._lock:
                    record["status"] = "error"
                    record["error"] = str(exc)
                    record["finished_at"] = datetime.now().isoformat(timespec="seconds")
                    self._prune_locked()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return job_id

    def get_job(self, job_id):
        with self._lock:
            rec = self._jobs.get(job_id)
            return dict(rec) if rec is not None else None

    def active_count(self):
        with self._lock:
            return sum(1 for j in self._jobs.values() if j["status"] == "running")


def _cache_preview(store, key, value):
    with _PREVIEW_LOCK:
        store[key] = value
        while len(store) > _MAX_PREVIEWS:
            oldest = next(iter(store))
            store.pop(oldest, None)


def _get_preview(store, key):
    with _PREVIEW_LOCK:
        return store.get(key)


def _extract_map_devices(topo):
    """ดึงรายการอุปกรณ์จริงจาก Topology สำหรับแสดงตาราง MAC → Vendor ใน Web UI"""
    devices = []
    for n in topo.get("nodes", []):
        if not isinstance(n, dict) or n.get("is_virtual"):
            continue
        devices.append({
            "ip": n.get("ip", ""),
            "mac": n.get("mac", "N/A"),
            "mac_oui": n.get("mac_oui", "N/A"),
            "mac_type": n.get("mac_type", "-"),
            "vendor": n.get("vendor", "Unknown"),
            "device_type": n.get("device_type", "-"),
            "role": n.get("role", "unknown"),
            "role_label": n.get("role_label", ""),
            "hostname": n.get("hostname", "N/A"),
            "os": n.get("os", "Unknown"),
            "open_ports": n.get("open_ports", []),
        })
    return devices


def _save_topo_files(topo, network_name=""):
    """บันทึกไฟล์แผนผัง HTML, JSON และ Mermaid ลง output/ ด้วยชื่อเครือข่าย"""
    clean_name = str(network_name or "").strip()
    if clean_name and isinstance(topo, dict):
        topo.setdefault("meta", {})["network_name"] = clean_name
    slug = network_mapper.sanitize_network_name(
        clean_name or (topo.get("meta") or {}).get("network_name", "")
    )
    prefix = f"{slug}_" if slug else "network_map_"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_name = f"{prefix}{ts}.html"
    json_name = f"{prefix}{ts}.json"
    mmd_name = f"{prefix}{ts}.mmd"
    network_mapper.save_outputs(
        topo,
        html_out=ne_paths.out_path(html_name),
        json_out=ne_paths.out_path(json_name),
        mermaid_out=ne_paths.out_path(mmd_name),
        open_browser=False,
    )
    return html_name, json_name, mmd_name


def _run_network_scan_task(target, threads=100, save_csv=True, network_name=""):
    ips = network_scanner.parse_target(target)
    if not ips:
        raise ValueError(f"Invalid target: {target}")
    results = network_scanner.run_scan(ips, max_threads=min(max(1, int(threads)), 500))
    clean_name = str(network_name or "").strip()
    scan_id = uuid.uuid4().hex[:10]
    _cache_preview(_SCAN_PREVIEWS, scan_id, {"target": target, "network_name": clean_name, "results": results})
    saved_file = None
    if results and save_csv:
        slug = network_mapper.sanitize_network_name(clean_name)
        prefix = f"{slug}_" if slug else "network_scan_"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"{prefix}{ts}.csv"
        network_scanner.export_results(results, fname)
        saved_file = fname
    return {
        "scan_id": scan_id,
        "target": target,
        "network_name": clean_name,
        "saved": bool(saved_file),
        "count": len(results),
        "results": results,
        "file": saved_file,
    }


def _run_save_network_scan_task(scan_id, network_name=""):
    cached = _get_preview(_SCAN_PREVIEWS, scan_id)
    if not cached:
        raise ValueError("Scan session not found or expired")
    results = cached.get("results") or []
    if not results:
        raise ValueError("No discovered devices to save")
    clean_name = str(network_name or cached.get("network_name") or "").strip()
    slug = network_mapper.sanitize_network_name(clean_name)
    prefix = f"{slug}_" if slug else "network_scan_"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"{prefix}{ts}.csv"
    network_scanner.export_results(results, fname)
    return {
        "ok": True,
        "file": fname,
        "url": f"/files/{urllib.parse.quote(fname)}",
        "network_name": clean_name,
    }


def _run_port_scan_task(target, preset="quick", custom_ports=""):
    target = (target or "").strip()
    if not target:
        raise ValueError("Target is required")
    preset_map = {
        "quick": port_scanner.QUICK_PORTS,
        "common": port_scanner.COMMON_PORTS,
        "web": port_scanner.WEB_PORTS,
        "database": port_scanner.DATABASE_PORTS,
        "camera": port_scanner.CAMERA_PORTS,
        "remote": port_scanner.REMOTE_PORTS,
        "mail": port_scanner.MAIL_PORTS,
        "iot": port_scanner.IOT_PORTS,
    }
    if preset == "custom" and custom_ports:
        ports = port_scanner.parse_ports(custom_ports)
    else:
        ports = preset_map.get(preset, port_scanner.QUICK_PORTS)
    if not ports:
        raise ValueError("No valid ports selected")
    results = port_scanner.run_port_scan(target, ports, max_threads=100, timeout=1.0)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"port_scan_{ts}.json"
    port_scanner.export_results(target, results, fname)
    return {"target": target, "preset": preset, "count": len(results), "results": results, "file": fname}


def _run_vuln_scan_task(target):
    target = (target or "").strip()
    if not target:
        raise ValueError("Target IP is required")
    findings = vuln_scanner.run_full_scan(target)
    if findings is None:
        findings = []
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"\.{2,}", ".", re.sub(r"[^A-Za-z0-9._-]", "_", target)).strip("._") or "target"
    fname = f"vuln_report_{safe_target}_{ts}.json"
    vuln_scanner.export_report(target, findings, 0.0, fname)
    counts = {}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return {"target": target, "summary": counts, "count": len(findings), "findings": findings, "file": fname}


def _run_map_task(
    target="",
    input_file="",
    no_public_ip=True,
    network_name="",
    auto_save=True,
    online_oui=False,
):
    clean_name = str(network_name or "").strip()
    if input_file:
        safe_input = resolve_safe_input_file(input_file)
        hosts, meta, existing_topo = network_mapper.load_hosts_from_file(
            safe_input, online_oui=online_oui
        )
        if clean_name:
            meta["network_name"] = clean_name
        if existing_topo is not None:
            topo = existing_topo
            if clean_name and isinstance(topo, dict):
                topo.setdefault("meta", {})["network_name"] = clean_name
        else:
            topo = network_mapper.build_topology_data(hosts, meta=meta)
    else:
        target = (target or "").strip()
        if not target:
            raise ValueError("Target subnet or input file is required")
        topo = network_mapper.scan_targets_for_map(
            target,
            scan_ports=True,
            max_threads=100,
            detect_public_ip=not no_public_ip,
            network_name=clean_name,
            online_oui=online_oui,
        )
        if topo is None:
            raise ValueError(f"Invalid target subnet: {target}")

    preview_id = uuid.uuid4().hex[:10]
    _cache_preview(_TOPO_PREVIEWS, preview_id, topo)

    html_name = None
    json_name = None
    mmd_name = None
    if auto_save:
        html_name, json_name, mmd_name = _save_topo_files(topo, network_name=clean_name)
        html_url = f"/files/{urllib.parse.quote(html_name)}"
    else:
        html_url = f"/preview/{preview_id}"

    effective_name = clean_name or ((topo.get("meta") or {}).get("network_name") if isinstance(topo, dict) else "") or ""
    return {
        "preview_id": preview_id,
        "saved": bool(auto_save),
        "network_name": effective_name,
        "html_file": html_name,
        "html_url": html_url,
        "json_file": json_name,
        "mermaid_file": mmd_name,
        "node_count": len(topo.get("nodes", [])),
        "summary": topo.get("summary", {}) if isinstance(topo, dict) else {},
        "devices": _extract_map_devices(topo) if isinstance(topo, dict) else [],
    }


def _run_save_map_task(preview_id, network_name=""):
    topo = _get_preview(_TOPO_PREVIEWS, preview_id)
    if topo is None:
        raise ValueError("Topology preview not found or expired")
    clean_name = str(network_name or "").strip()
    html_name, json_name, mmd_name = _save_topo_files(topo, network_name=clean_name)
    effective_name = clean_name or (topo.get("meta") or {}).get("network_name", "")
    return {
        "ok": True,
        "preview_id": preview_id,
        "saved": True,
        "network_name": effective_name,
        "html_file": html_name,
        "html_url": f"/files/{urllib.parse.quote(html_name)}",
        "json_file": json_name,
        "mermaid_file": mmd_name,
    }


def _run_resolve_map_macs_task(preview_id, online_oui=True):
    topo = _get_preview(_TOPO_PREVIEWS, preview_id)
    if topo is None:
        raise ValueError("Topology preview not found or expired")
    nodes = [n for n in topo.get("nodes", []) if isinstance(n, dict) and not n.get("is_virtual")]
    network_mapper.resolve_hosts_mac_vendors(nodes, online_oui=online_oui)
    resolved = sum(1 for n in nodes if n.get("mac", "N/A") != "N/A" and n.get("vendor", "Unknown") != "Unknown")
    unknown = sum(1 for n in nodes if n.get("mac", "N/A") != "N/A" and n.get("vendor", "Unknown") == "Unknown")
    by_vendor = {}
    for n in nodes:
        v = n.get("vendor", "Unknown")
        by_vendor[v] = by_vendor.get(v, 0) + 1
    summary = topo.setdefault("summary", {})
    summary["mac_resolved_count"] = resolved
    summary["mac_unknown_count"] = unknown
    summary["by_vendor"] = dict(sorted(by_vendor.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
    return {
        "ok": True,
        "preview_id": preview_id,
        "summary": summary,
        "devices": _extract_map_devices(topo),
    }


def _run_delete_output_file_task(filename):
    fpath = safe_output_file(filename)
    if fpath is None:
        return {"ok": False, "error": "File not found"}
    os.remove(fpath)
    return {"ok": True, "deleted": filename}


def _run_clear_output_task():
    base = os.path.abspath(ne_paths.OUTPUT_DIR)
    if not os.path.isdir(base):
        return {"ok": True, "deleted_count": 0}
    deleted = 0
    for name in os.listdir(base):
        full = os.path.join(base, name)
        if os.path.isfile(full):
            os.remove(full)
            deleted += 1
    return {"ok": True, "deleted_count": deleted}


def _run_update_oui_task():
    count, path = mac_ip_db.update_oui_cache()
    return {"count": count, "path": path}


def _run_update_check_task():
    return updater.check_github_update()


def _run_update_apply_task():
    return updater.apply_git_update()


def _run_set_update_channel_task(channel):
    saved_ch, _ = updater.save_update_channel(channel)
    return {"ok": True, "update_channel": saved_ch}


def build_dashboard_html(token):
    """สร้างหน้า Offline Desktop Web Dashboard (HTML5/CSS/JS ในไฟล์เดียว)"""
    ver = ne_version.__version__
    db_date = mac_ip_db.DB_UPDATED
    is_beta_build = ne_version.is_beta()
    app_title = ne_version.display_app_name()
    beta_pill = ' <span class="badge-beta">BETA</span>' if is_beta_build else ""
    init_channel = updater.load_update_channel()
    return f"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{app_title} v{ver} — All-OS Security Toolkit</title>
<style>
  :root {{
    --bg: #0b1220; --panel: #111b2e; --panel2: #17233b; --border: #243554;
    --text: #e6edf7; --muted: #8ea3c2; --accent: #38bdf8; --green: #34d399;
    --yellow: #fbbf24; --red: #f87171; --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); display:flex; min-height:100vh; }}
  aside {{ width:235px; background:var(--panel); border-right:1px solid var(--border);
           padding:18px 12px; display:flex; flex-direction:column; gap:6px; flex-shrink:0; }}
  .brand {{ padding:8px 10px 16px; border-bottom:1px solid var(--border); margin-bottom:8px; }}
  .brand h1 {{ margin:0; font-size:20px; color:var(--accent); letter-spacing:.5px; }}
  .brand span {{ font-size:11px; color:var(--muted); }}
  nav button {{ width:100%; text-align:left; background:transparent; color:var(--text);
                border:1px solid transparent; padding:10px 12px; border-radius:10px;
                cursor:pointer; font-size:13.5px; display:flex; align-items:center; gap:8px; }}
  nav button:hover {{ background:var(--panel2); }}
  nav button.active {{ background:rgba(56,189,248,.14); border-color:rgba(56,189,248,.4); color:var(--accent); font-weight:600; }}
  .side-foot {{ margin-top:auto; padding-top:12px; border-top:1px solid var(--border); }}
  main {{ flex:1; padding:24px 28px; overflow-y:auto; max-width:1280px; }}
  h2 {{ margin:0 0 6px; font-size:21px; }}
  p.sub {{ margin:0 0 18px; color:var(--muted); font-size:13px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:18px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px; }}
  .stat-label {{ font-size:11.5px; color:var(--muted); text-transform:uppercase; letter-spacing:.4px; }}
  .stat-val {{ font-size:22px; font-weight:700; margin-top:6px; color:var(--text); }}
  .stat-sub {{ font-size:12px; color:var(--accent); margin-top:4px; }}
  .row {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:14px; }}
  input, select {{ background:var(--panel2); border:1px solid var(--border); color:var(--text);
                   padding:9px 12px; border-radius:9px; font-size:13.5px; min-width:210px; }}
  input:focus, select:focus {{ outline:none; border-color:var(--accent); }}
  .btn {{ background:var(--accent); color:#06121f; border:none; padding:9px 16px; border-radius:9px;
          font-weight:600; cursor:pointer; font-size:13.5px; }}
  .btn:hover {{ filter:brightness(1.08); }}
  .btn.sec {{ background:var(--panel2); color:var(--text); border:1px solid var(--border); }}
  .btn.danger {{ background:rgba(248,113,113,.15); color:var(--red); border:1px solid rgba(248,113,113,.4); }}
  .tab {{ display:none; }}
  .tab.active {{ display:block; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin-top:8px; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }}
  tr:hover td {{ background:rgba(255,255,255,.02); }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:99px; font-size:11px; font-weight:600; }}
  .b-crit {{ background:rgba(248,113,113,.2); color:var(--red); }}
  .b-high {{ background:rgba(251,191,36,.2); color:var(--yellow); }}
  .b-med {{ background:rgba(167,139,250,.2); color:var(--purple); }}
  .b-ok {{ background:rgba(52,211,153,.2); color:var(--green); }}
  .badge-beta {{ display:inline-block; padding:2px 7px; border-radius:6px; font-size:11px; font-weight:700;
                 background:rgba(251,191,36,.2); color:var(--yellow); border:1px solid rgba(251,191,36,.5);
                 vertical-align:middle; letter-spacing:.5px; }}
  .chan-group {{ display:inline-flex; gap:6px; background:var(--panel2); border:1px solid var(--border);
                 padding:4px; border-radius:10px; align-items:center; }}
  .chan-btn {{ background:transparent; color:var(--muted); border:none; padding:6px 12px; border-radius:7px;
               cursor:pointer; font-size:12.5px; font-weight:600; }}
  .chan-btn.active {{ background:rgba(56,189,248,.18); color:var(--accent); }}
  .chan-btn.active.beta {{ background:rgba(251,191,36,.2); color:var(--yellow); }}
  .confirm-box {{ background:rgba(251,191,36,.08); border:1px solid rgba(251,191,36,.45); border-radius:10px;
                  padding:12px; margin:10px 0; font-size:13px; }}
  .status-msg {{ font-size:13px; color:var(--accent); margin:8px 0; min-height:20px; }}
  .term-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }}
  .term-card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px;
                display:flex; flex-direction:column; gap:8px; }}
  a.link {{ color:var(--accent); text-decoration:none; }}
  a.link:hover {{ text-decoration:underline; }}
  pre {{ background:var(--panel2); border:1px solid var(--border); padding:12px; border-radius:10px;
         overflow:auto; font-size:12.5px; color:#cfe3ff; }}
</style>
</head>
<body>
<aside>
  <div class="brand">
    <h1>NE_Scan{beta_pill}</h1>
    <span>v{ver} · All-OS · DB {db_date}</span>
  </div>
  <nav>
    <button class="active" data-tab="dash">🏠 ภาพรวม (Dashboard)</button>
    <button data-tab="net">🌐 Network Scanner</button>
    <button data-tab="port">🔍 Port Scanner</button>
    <button data-tab="vuln">🛡️ Vulnerability Scan</button>
    <button data-tab="map">🗺️ Topology Map</button>
    <button data-tab="lookup">🔎 IP / MAC Lookup</button>
    <button data-tab="term">🖧 Terminal & Cisco</button>
    <button data-tab="reports">📄 Reports & Files</button>
  </nav>
  <div class="side-foot">
    <button class="btn danger" style="width:100%" onclick="shutdownApp()">ปิดโปรแกรม (Quit)</button>
  </div>
</aside>

<main>
  <section id="tab-dash" class="tab active">
    <h2>ภาพรวมระบบ {app_title}{beta_pill}</h2>
    <p class="sub">All-OS Offline Desktop UI — macOS · Windows · Linux (Pure Python Standard Library)</p>
    <div class="grid" id="statusCards"></div>
    <div class="card">
      <div class="stat-label" style="margin-bottom:10px">เริ่มต้นใช้งานด่วน (Quick Actions)</div>
      <div class="row">
        <button class="btn" onclick="switchTab('net')">สแกนหาอุปกรณ์ใน LAN</button>
        <button class="btn sec" onclick="switchTab('map')">สร้างแผนผัง Network Map</button>
        <button class="btn sec" onclick="switchTab('lookup')">ค้นหา IP / MAC / Subnet</button>
        <button class="btn sec" onclick="openTerm('cisco')">เปิด Cisco IOS Toolkit</button>
      </div>
      <div id="dashHint" class="stat-sub"></div>
    </div>
    <div class="card" style="margin-top:14px">
      <div class="stat-label" style="margin-bottom:10px">🔄 App Update (Git / GitHub)</div>
      <div class="row">
        <span style="font-size:13px;color:var(--muted)">ช่องอัปเดต:</span>
        <div class="chan-group">
          <button id="btnChanStable" class="chan-btn" onclick="requestChannelSwitch('stable')">Stable (แนะนำ)</button>
          <button id="btnChanBeta" class="chan-btn" onclick="requestChannelSwitch('beta')">Beta (Pre-release)</button>
        </div>
        <button class="btn sec" onclick="checkAppUpdate()">ตรวจสอบอัปเดต (Check)</button>
        <button class="btn" onclick="applyAppUpdate()">อัปเดตทันที (Git Pull + Rebuild App)</button>
      </div>
      <div id="betaConfirmBox" class="confirm-box" style="display:none">
        <b>⚠️ ยืนยันการเปลี่ยนเป็นช่อง Beta (Pre-release)</b><br>
        <span style="color:var(--muted);font-size:12.5px">เวอร์ชัน Beta มีไว้สำหรับทดสอบฟีเจอร์ใหม่ล่วงหน้า อาจยังไม่เสถียรและไฟล์ยังไม่ได้รับ Code Signing</span>
        <div class="row" style="margin-top:8px;margin-bottom:0">
          <button class="btn" onclick="confirmSwitchBeta()">ยืนยันเปลี่ยนเป็น Beta</button>
          <button class="btn sec" onclick="cancelSwitchBeta()">ยกเลิก</button>
        </div>
      </div>
      <div class="status-msg" id="updateMsg"></div>
    </div>
  </section>

  <section id="tab-net" class="tab">
    <h2>🌐 Network Scanner</h2>
    <p class="sub">ค้นหาอุปกรณ์ออนไลน์พร้อม IP, MAC, Vendor, Device Type และ OS (ตั้งชื่อเครือข่ายและเลือก Save / Auto-save ได้)</p>
    <div class="card">
      <div class="row">
        <input id="netTarget" placeholder="เช่น 192.168.1.0/24 หรือ 192.168.1.1-50">
        <input id="netName" placeholder="ชื่อเครือข่าย (เช่น Office-LAN)">
        <input id="netThreads" type="number" value="100" min="1" max="500" style="min-width:95px;width:95px">
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
          <input id="netAutoSave" type="checkbox" checked style="min-width:auto;width:auto"> Auto-save CSV
        </label>
        <button class="btn" onclick="startNetScan()">เริ่มสแกน</button>
      </div>
      <div class="status-msg" id="netMsg"></div>
      <div id="netResult"></div>
    </div>
  </section>

  <section id="tab-port" class="tab">
    <h2>🔍 Port Scanner</h2>
    <p class="sub">สแกน TCP Ports พร้อม Service Detection และ Banner Grabbing</p>
    <div class="card">
      <div class="row">
        <input id="portTarget" placeholder="Target IP เช่น 192.168.1.1">
        <select id="portPreset" style="min-width:160px">
          <option value="quick">Quick (Top 20)</option>
          <option value="common">Common (140+)</option>
          <option value="web">Web Services</option>
          <option value="camera">IP Camera / NVR</option>
          <option value="database">Database</option>
          <option value="remote">Remote Access</option>
          <option value="iot">IoT / Smart Home</option>
          <option value="custom">Custom Ports</option>
        </select>
        <input id="portCustom" placeholder="เช่น 22,80,443,8000-8010" style="min-width:180px">
        <button class="btn" onclick="startPortScan()">เริ่มสแกน</button>
      </div>
      <div class="status-msg" id="portMsg"></div>
      <div id="portResult"></div>
    </div>
  </section>

  <section id="tab-vuln" class="tab">
    <h2>🛡️ Vulnerability Scanner</h2>
    <p class="sub">ตรวจ Default Credentials, HTTP Security Headers, SSL/TLS, RTSP และ Known CVEs</p>
    <div class="card">
      <div class="row">
        <input id="vulnTarget" placeholder="Target IP เช่น 192.168.1.100">
        <button class="btn" onclick="startVulnScan()">เริ่มตรวจสอบ</button>
      </div>
      <div class="status-msg" id="vulnMsg"></div>
      <div id="vulnResult"></div>
    </div>
  </section>

  <section id="tab-map" class="tab">
    <h2>🗺️ Network Topology Mapper</h2>
    <p class="sub">สร้างแผนผัง Interactive HTML5/SVG จากการสแกนสด หรือนำเข้าไฟล์ CSV/JSON พร้อมจับคู่ MAC Address → Vendor/อุปกรณ์ และตั้งชื่อบันทึก</p>
    <div class="card">
      <div class="row">
        <input id="mapTarget" placeholder="Subnet เช่น 192.168.1.0/24">
        <input id="mapNetworkName" placeholder="ชื่อเครือข่ายที่สแกน (เช่น Office-Floor2, CCTV-LAN)">
        <button class="btn" onclick="startMapLive()">สแกนและสร้างแผนผัง</button>
      </div>
      <div class="row">
        <select id="mapInputFile" style="min-width:280px"></select>
        <button class="btn sec" onclick="startMapFromFile()">สร้างจากไฟล์ที่เลือก</button>
        <button class="btn sec" onclick="loadInputs()">รีเฟรชรายการไฟล์</button>
      </div>
      <div class="row" style="margin-bottom:4px">
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
          <input id="mapAutoSave" type="checkbox" checked style="min-width:auto;width:auto"> 💾 Auto-save ลง output/ อัตโนมัติ
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
          <input id="mapOnlineOui" type="checkbox" style="min-width:auto;width:auto"> 🌐 ค้น MAC ที่ไม่พบในเครื่องจากอินเทอร์เน็ต (Online OUI)
        </label>
      </div>
      <div class="status-msg" id="mapMsg"></div>
      <div id="mapResult"></div>
    </div>
  </section>

  <section id="tab-lookup" class="tab">
    <h2>🔎 IP / MAC / OUI / Subnet Lookup</h2>
    <p class="sub">พิมพ์อะไรก็ได้: IP (8.8.8.8), CIDR (192.168.10.0/26), MAC (BC:24:11:01:02:03 / 0050.56ab.cdef), หรือชื่อ Vendor (ubiquiti)</p>
    <div class="card">
      <div class="row">
        <input id="lookupInput" placeholder="8.8.8.8 / 192.168.1.0/26 / BC:24:11:01:02:03 / ubiquiti" style="min-width:340px">
        <button class="btn" onclick="runLookup()">ค้นหา</button>
        <button class="btn sec" onclick="updateOUI()">อัปเดต IEEE OUI Cache</button>
      </div>
      <div class="status-msg" id="lookupMsg"></div>
      <div id="lookupResult"></div>
    </div>
  </section>

  <section id="tab-term" class="tab">
    <h2>🖧 Terminal & Cisco Tools</h2>
    <p class="sub">เครื่องมือที่ต้องใช้สิทธิ์ sudo หรือหน้าจอโต้ตอบ (เช่น Cisco IOS Toolkit, SCP/SFTP Server, Broadcast Monitor) จะเปิดใน Terminal ของ OS ให้ทันที</p>
    <div class="term-grid" id="termGrid"></div>
    <div class="status-msg" id="termMsg"></div>
  </section>

  <section id="tab-reports" class="tab">
    <h2>📄 Reports & Output Files</h2>
    <p class="sub">ไฟล์ทั้งหมดที่สร้างจาก NE_Scan ในโฟลเดอร์ output/</p>
    <div class="card">
      <div class="row">
        <button class="btn sec" onclick="loadReports()">รีเฟรชรายการ</button>
        <button class="btn danger" onclick="clearAllReports()">🧹 Clear Output ทั้งหมด</button>
      </div>
      <div class="status-msg" id="reportsMsg"></div>
      <div id="reportsList"></div>
    </div>
  </section>
</main>

<script>
const TOKEN = {json.dumps(token)};
const TERM_TOOLS = [
  ["main", "🧰 NE_Scan Interactive CLI", "เปิดเมนู CLI แบบเต็มรูปแบบ (0-9 / A-F)"],
  ["cisco", "🖧 Cisco IOS Toolkit", "จัดการ Cisco IOS/IOS-XE (SSH/Telnet/Baseline/Upgrade)"],
  ["scp-server", "📦 SCP/SFTP Server", "เซิร์ฟเวอร์ siraspaces สำหรับ Cisco copy scp://"],
  ["monitor", "🔭 Continuous Monitor", "เฝ้าระวังอุปกรณ์เข้า/ออกแบบ Real-time"],
  ["bcast", "📡 Broadcast Monitor (sudo)", "ตรวจจับ Broadcast Storm / ARP Flood"],
  ["net-dev", "🛜 Network Device Audit", "ตรวจ Router / Switch / Firewall"],
  ["win", "🪟 Windows Security Audit", "ตรวจ Hardening บน Windows"],
  ["sec", "🔒 Security & Privacy Monitor", "ตรวจ Webcam/Mic & Failed Logon (Windows)"]
];

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}})[c]);
}}

function switchTab(id) {{
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("active", b.dataset.tab === id));
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-" + id));
  if (id === "reports") loadReports();
  if (id === "map") loadInputs();
}}
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => switchTab(b.dataset.tab)));

async function apiPost(url, body) {{
  const res = await fetch(url, {{
    method: "POST",
    headers: {{ "Content-Type": "application/json", "X-NEScan-Token": TOKEN }},
    body: JSON.stringify(body || {{}})
  }});
  return res.json();
}}

async function pollJob(jobId, msgEl, onDone) {{
  msgEl.textContent = "⏳ กำลังทำงาน (Job " + jobId + ")...";
  while (true) {{
    await new Promise(r => setTimeout(r, 700));
    const res = await fetch("/api/jobs/" + jobId);
    const data = await res.json();
    if (data.status === "done") {{
      msgEl.textContent = "✅ เสร็จสิ้น (" + (data.finished_at || "") + ")";
      onDone(data.result);
      return;
    }}
    if (data.status === "error") {{
      msgEl.textContent = "❌ ผิดพลาด: " + (data.error || "Unknown error");
      return;
    }}
  }}
}}

async function loadStatus() {{
  const res = await fetch("/api/status");
  const s = await res.json();
  document.getElementById("statusCards").innerHTML = `
    <div class="card"><div class="stat-label">Local IP</div><div class="stat-val">${{esc(s.local_ip)}}</div><div class="stat-sub">${{esc(s.ip_scope)}}</div></div>
    <div class="card"><div class="stat-label">Default Subnet</div><div class="stat-val">${{esc(s.default_subnet)}}</div><div class="stat-sub">${{esc(s.os)}}</div></div>
    <div class="card"><div class="stat-label">OUI Database</div><div class="stat-val">${{(s.oui_builtin + s.oui_cached).toLocaleString()}}</div><div class="stat-sub">${{s.unique_vendors}} vendors (DB ${{esc(s.db_updated)}})</div></div>
    <div class="card"><div class="stat-label">IP Intelligence</div><div class="stat-val">${{s.special_ip_ranges + s.known_ip_services}}</div><div class="stat-sub">${{s.special_ip_ranges}} RFC · ${{s.known_ip_services}} services</div></div>
  `;
  document.getElementById("dashHint").textContent = "Output folder: " + s.output_dir;
  renderChannelSwitch(s.update_channel || "stable");
  if (!document.getElementById("netTarget").value) document.getElementById("netTarget").value = s.default_subnet;
  if (!document.getElementById("mapTarget").value) document.getElementById("mapTarget").value = s.default_subnet;
}}

let lastNetScanId = null;

async function startNetScan() {{
  const target = document.getElementById("netTarget").value.trim();
  const network_name = document.getElementById("netName").value.trim();
  const threads = parseInt(document.getElementById("netThreads").value || "100", 10);
  const save_csv = document.getElementById("netAutoSave").checked;
  const msg = document.getElementById("netMsg");
  const out = document.getElementById("netResult");
  out.innerHTML = "";
  const resp = await apiPost("/api/scan/network", {{ target, threads, save_csv, network_name }});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    lastNetScanId = r.scan_id;
    let rows = (r.results || []).map(h => `<tr><td>${{esc(h.ip)}}</td><td>${{esc(h.mac)}}</td><td>${{esc(h.vendor)}}</td><td>${{esc(h.os)}}</td><td>${{esc(h.device_type)}}</td><td>${{esc(h.hostname)}}</td></tr>`).join("");
    const savedBadge = r.file ? `· บันทึกแล้วที่ <a class="link" target="_blank" href="/files/${{encodeURIComponent(r.file)}}">${{esc(r.file)}}</a>` : "· (ยังไม่ได้บันทึก — กด Save เพื่อเก็บ CSV)";
    out.innerHTML = `<div class="row" style="margin-top:8px">
        <span>พบ <b>${{r.count}}</b> อุปกรณ์ ${{savedBadge}}</span>
        <input id="netSaveName" value="${{esc(r.network_name || network_name)}}" placeholder="ตั้งชื่อไฟล์ CSV (เช่น Office-LAN)">
        <button class="btn sec" onclick="saveNetScan()">💾 Save CSV</button>
      </div>
      <div id="netSaveMsg" class="status-msg"></div>
      <table><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>OS</th><th>Type</th><th>Hostname</th></tr></thead><tbody>${{rows || '<tr><td colspan="6">ไม่พบอุปกรณ์</td></tr>'}}</tbody></table>`;
  }});
}}

async function saveNetScan() {{
  if (!lastNetScanId) return;
  const network_name = (document.getElementById("netSaveName")?.value || "").trim();
  const msgEl = document.getElementById("netSaveMsg");
  const resp = await apiPost("/api/scan/network/save", {{ scan_id: lastNetScanId, network_name }});
  if (!resp.ok) {{ msgEl.textContent = "❌ " + (resp.error || "Save failed"); return; }}
  msgEl.innerHTML = `✅ บันทึก CSV แล้ว: <a class="link" target="_blank" href="${{esc(resp.url)}}">${{esc(resp.file)}}</a>`;
  loadInputs();
}}

async function startPortScan() {{
  const target = document.getElementById("portTarget").value.trim();
  const preset = document.getElementById("portPreset").value;
  const custom_ports = document.getElementById("portCustom").value.trim();
  const msg = document.getElementById("portMsg");
  const out = document.getElementById("portResult");
  out.innerHTML = "";
  const resp = await apiPost("/api/scan/port", {{ target, preset, custom_ports }});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    let rows = (r.results || []).map(p => `<tr><td>${{esc(p.port)}}</td><td>${{esc(p.state)}}</td><td>${{esc(p.service)}}</td><td>${{esc(p.banner || "-")}}</td></tr>`).join("");
    out.innerHTML = `<p>พบ <b>${{r.count}}</b> พอร์ตเปิด ${{r.file ? '· <a class="link" target="_blank" href="/files/' + encodeURIComponent(r.file) + '">' + esc(r.file) + '</a>' : ""}}</p>
      <table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr></thead><tbody>${{rows || '<tr><td colspan="4">ไม่พบพอร์ตเปิด</td></tr>'}}</tbody></table>`;
  }});
}}

async function startVulnScan() {{
  const target = document.getElementById("vulnTarget").value.trim();
  const msg = document.getElementById("vulnMsg");
  const out = document.getElementById("vulnResult");
  out.innerHTML = "";
  const resp = await apiPost("/api/scan/vuln", {{ target }});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    let rows = (r.findings || []).map(f => {{
      const cls = f.severity === "CRITICAL" ? "b-crit" : (f.severity === "HIGH" ? "b-high" : (f.severity === "MEDIUM" ? "b-med" : "b-ok"));
      return `<tr><td><span class="badge ${{cls}}">${{esc(f.severity)}}</span></td><td>${{esc(f.module)}}</td><td><b>${{esc(f.title)}}</b><br><span style="color:var(--muted)">${{esc(f.recommendation)}}</span></td></tr>`;
    }}).join("");
    out.innerHTML = `<p>พบ <b>${{r.count}}</b> รายการ ${{r.file ? '· <a class="link" target="_blank" href="/files/' + encodeURIComponent(r.file) + '">' + esc(r.file) + '</a>' : ""}}</p>
      <table><thead><tr><th>Severity</th><th>Module</th><th>Finding & Fix</th></tr></thead><tbody>${{rows || '<tr><td colspan="3">ไม่พบช่องโหว่</td></tr>'}}</tbody></table>`;
  }});
}}

async function loadInputs() {{
  const res = await fetch("/api/inputs");
  const data = await res.json();
  const sel = document.getElementById("mapInputFile");
  sel.innerHTML = (data.files || []).map(f => `<option value="${{esc(f.path)}}">${{esc(f.label)}}</option>`).join("") || '<option value="">(ไม่พบไฟล์ CSV/JSON)</option>';
}}

let lastMapResult = null;

function renderMapDevicesTable() {{
  const tbody = document.getElementById("mapDevBody");
  if (!tbody || !lastMapResult) return;
  const q = (document.getElementById("mapDevFilter")?.value || "").trim().toLowerCase();
  const filtered = (lastMapResult.devices || []).filter(d => {{
    if (!q) return true;
    const ports = (d.open_ports || []).map(p => `${{p.port}}/${{p.service}}`).join(" ");
    const hay = `${{d.ip}} ${{d.mac}} ${{d.mac_oui}} ${{d.vendor}} ${{d.device_type}} ${{d.hostname}} ${{d.os}} ${{ports}}`.toLowerCase();
    return hay.includes(q);
  }});
  tbody.innerHTML = filtered.map(d => {{
    const ports = (d.open_ports || []).map(p => `${{p.port}}/${{p.service}}`).join(", ") || "-";
    const vendBadge = d.vendor && d.vendor !== "Unknown"
      ? `<span class="badge b-ok">${{esc(d.vendor)}}</span>`
      : `<span class="badge b-high">Unknown</span>`;
    return `<tr>
      <td><b>${{esc(d.ip)}}</b></td>
      <td style="font-family:monospace;color:var(--yellow)">${{esc(d.mac || "N/A")}}</td>
      <td style="font-size:12px;color:var(--muted)">${{esc(d.mac_oui || "-")}}<br>${{esc(d.mac_type || "")}}</td>
      <td>${{vendBadge}}</td>
      <td>${{esc(d.device_type || d.role_label || "-")}}</td>
      <td>${{esc(d.hostname || "N/A")}}<br><span style="font-size:11.5px;color:var(--muted)">${{esc(d.os || "-")}}</span></td>
      <td style="font-size:12px">${{esc(ports)}}</td>
    </tr>`;
  }}).join("") || '<tr><td colspan="7">ไม่พบอุปกรณ์ตามเงื่อนไข</td></tr>';
}}

function renderMapOutput(r) {{
  lastMapResult = r;
  const out = document.getElementById("mapResult");
  const sum = r.summary || {{}};
  const byVendor = Object.entries(sum.by_vendor || {{}}).slice(0, 6)
    .map(([v, c]) => `<span class="badge b-med" style="margin-right:4px">${{esc(v)}} (${{c}})</span>`).join("");
  const savedInfo = r.saved && r.html_file
    ? `<span class="badge b-ok">บันทึกแล้ว</span> <a class="link" target="_blank" href="${{esc(r.html_url)}}">${{esc(r.html_file)}}</a>` +
      (r.json_file ? ` · <a class="link" target="_blank" href="/files/${{encodeURIComponent(r.json_file)}}">${{esc(r.json_file)}}</a>` : "") +
      (r.mermaid_file ? ` · <a class="link" target="_blank" href="/files/${{encodeURIComponent(r.mermaid_file)}}">${{esc(r.mermaid_file)}}</a>` : "")
    : `<span class="badge b-high">Preview (ยังไม่บันทึกลง output/)</span>`;

  out.innerHTML = `
    <div style="margin-top:10px;padding:12px;background:var(--panel2);border:1px solid var(--border);border-radius:10px">
      <div class="row" style="justify-content:space-between">
        <div>
          <b>แผนผังพร้อมใช้งาน (${{r.node_count}} nodes · ${{sum.total_devices ?? (r.devices || []).length}} อุปกรณ์)</b>
          ${{r.network_name ? `· เครือข่าย: <span class="badge b-ok">${{esc(r.network_name)}}</span>` : ""}}
          <div style="font-size:12.5px;color:var(--muted);margin-top:4px">
            MAC ทราบผู้ผลิต: <b>${{sum.mac_resolved_count ?? 0}}</b> / ${{sum.mac_total_count ?? 0}}
            · ไม่ทราบผู้ผลิต: <b>${{sum.mac_unknown_count ?? 0}}</b>
          </div>
          <div style="margin-top:6px">${{byVendor}}</div>
        </div>
        <div class="row" style="margin-bottom:0">
          <a class="btn" style="text-decoration:none" target="_blank" href="${{esc(r.html_url)}}">🌐 เปิดแผนผัง Interactive HTML ↗</a>
        </div>
      </div>
      <div class="row" style="margin-top:10px;margin-bottom:6px">
        <input id="mapSaveName" value="${{esc(r.network_name || "")}}" placeholder="ตั้งชื่อเครือข่ายก่อนบันทึก (เช่น BranchA-LAN)">
        <button class="btn sec" onclick="saveCurrentMap()">💾 Save ลง output/ (HTML + JSON + Mermaid)</button>
        <button class="btn sec" onclick="resolveMapMacsOnline()">🔎 ค้น MAC ที่ยังไม่ทราบผู้ผลิต (Online)</button>
      </div>
      <div id="mapSaveStatus" style="font-size:12.5px;margin-bottom:8px">${{savedInfo}}</div>
      <div class="row" style="margin-bottom:6px">
        <input id="mapDevFilter" placeholder="🔍 กรองตาม IP, MAC, Vendor, ประเภทอุปกรณ์..." oninput="renderMapDevicesTable()" style="min-width:290px">
      </div>
      <div style="max-height:360px;overflow:auto">
        <table>
          <thead><tr><th>IP Address</th><th>MAC Address</th><th>OUI / Type</th><th>Vendor (ของอะไร)</th><th>Device Type</th><th>Hostname / OS</th><th>Ports</th></tr></thead>
          <tbody id="mapDevBody"></tbody>
        </table>
      </div>
    </div>`;
  renderMapDevicesTable();
}}

async function startMapLive() {{
  const target = document.getElementById("mapTarget").value.trim();
  const network_name = document.getElementById("mapNetworkName").value.trim();
  const auto_save = document.getElementById("mapAutoSave").checked;
  const online_oui = document.getElementById("mapOnlineOui").checked;
  const msg = document.getElementById("mapMsg");
  const out = document.getElementById("mapResult");
  out.innerHTML = "";
  const resp = await apiPost("/api/map", {{ target, no_public_ip: true, network_name, auto_save, online_oui }});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    renderMapOutput(r);
    if (r.saved) loadInputs();
  }});
}}

async function startMapFromFile() {{
  const input_file = document.getElementById("mapInputFile").value;
  const network_name = document.getElementById("mapNetworkName").value.trim();
  const auto_save = document.getElementById("mapAutoSave").checked;
  const online_oui = document.getElementById("mapOnlineOui").checked;
  const msg = document.getElementById("mapMsg");
  const out = document.getElementById("mapResult");
  out.innerHTML = "";
  if (!input_file) {{ msg.textContent = "❌ กรุณาเลือกไฟล์"; return; }}
  const resp = await apiPost("/api/map", {{ input_file, network_name, auto_save, online_oui }});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    renderMapOutput(r);
    if (r.saved) loadInputs();
  }});
}}

async function saveCurrentMap() {{
  if (!lastMapResult || !lastMapResult.preview_id) return;
  const network_name = (document.getElementById("mapSaveName")?.value || "").trim();
  const st = document.getElementById("mapSaveStatus");
  st.textContent = "⏳ กำลังบันทึกไฟล์...";
  const resp = await apiPost("/api/map/save", {{ preview_id: lastMapResult.preview_id, network_name }});
  if (!resp.ok) {{ st.textContent = "❌ " + (resp.error || "Save failed"); return; }}
  lastMapResult = Object.assign({{}}, lastMapResult, resp);
  renderMapOutput(lastMapResult);
  loadInputs();
}}

async function resolveMapMacsOnline() {{
  if (!lastMapResult || !lastMapResult.preview_id) return;
  const st = document.getElementById("mapSaveStatus");
  st.textContent = "⏳ กำลังค้นหา MAC Address จากฐานข้อมูลและ Online OUI...";
  const resp = await apiPost("/api/map/resolve-macs", {{ preview_id: lastMapResult.preview_id, online_oui: true }});
  if (!resp.ok) {{ st.textContent = "❌ " + (resp.error || "Lookup failed"); return; }}
  lastMapResult.devices = resp.devices || lastMapResult.devices;
  lastMapResult.summary = resp.summary || lastMapResult.summary;
  renderMapOutput(lastMapResult);
  loadStatus();
}}

async function runLookup() {{
  const q = document.getElementById("lookupInput").value.trim();
  const msg = document.getElementById("lookupMsg");
  const out = document.getElementById("lookupResult");
  if (!q) return;
  msg.textContent = "⏳ กำลังค้นหา...";
  const res = await fetch("/api/lookup?q=" + encodeURIComponent(q));
  const data = await res.json();
  if (!data.ok) {{ msg.textContent = "❌ " + (data.error || "ไม่พบข้อมูล"); out.innerHTML = ""; return; }}
  msg.textContent = "✅ ประเภทคำค้น: " + data.type.toUpperCase();
  if (data.type === "vendor") {{
    const rows = data.data.matches.map(m => `<tr><td><b>${{esc(m.oui)}}</b></td><td>${{esc(m.vendor)}}</td></tr>`).join("");
    out.innerHTML = `<p>พบ <b>${{data.data.total}}</b> รายการ</p><table><thead><tr><th>OUI</th><th>Vendor</th></tr></thead><tbody>${{rows || '<tr><td colspan="2">ไม่พบ</td></tr>'}}</tbody></table>`;
  }} else {{
    const rows = Object.entries(data.data).map(([k,v]) => `<tr><th style="width:210px">${{esc(k)}}</th><td>${{esc(v)}}</td></tr>`).join("");
    out.innerHTML = `<table><tbody>${{rows}}</tbody></table>`;
  }}
}}
document.getElementById("lookupInput").addEventListener("keydown", e => {{ if (e.key === "Enter") runLookup(); }});

async function updateOUI() {{
  const msg = document.getElementById("lookupMsg");
  const resp = await apiPost("/api/update-oui", {{}});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    msg.textContent = "✅ อัปเดตสำเร็จ: " + r.count.toLocaleString() + " OUIs";
    loadStatus();
  }});
}}

function renderTerms() {{
  document.getElementById("termGrid").innerHTML = TERM_TOOLS.map(([k,t,d]) =>
    `<div class="term-card"><b>${{esc(t)}}</b><span style="font-size:12.5px;color:var(--muted)">${{esc(d)}}</span>
     <button class="btn sec" onclick="openTerm('${{k}}')">เปิดใน Terminal</button></div>`
  ).join("");
}}

async function openTerm(tool) {{
  const msg = document.getElementById("termMsg");
  const resp = await apiPost("/api/open-terminal", {{ tool }});
  msg.textContent = resp.ok ? "✅ เปิด " + resp.title + " แล้ว" : "❌ " + resp.error;
}}

async function loadReports() {{
  const res = await fetch("/api/reports");
  const data = await res.json();
  const rows = (data.files || []).map(f =>
    `<tr><td><a class="link" target="_blank" href="${{esc(f.url)}}">${{esc(f.name)}}</a></td><td>${{esc(f.ext)}}</td><td>${{(f.size/1024).toFixed(1)}} KB</td><td>${{esc(f.modified)}}</td><td><button class="btn danger" style="padding:3px 9px;font-size:12px" data-name="${{esc(f.name)}}" onclick="deleteReport(this.dataset.name)">ลบ</button></td></tr>`
  ).join("");
  document.getElementById("reportsList").innerHTML = `<table><thead><tr><th>File</th><th>Type</th><th>Size</th><th>Modified</th><th>Action</th></tr></thead><tbody>${{rows || '<tr><td colspan="5">ยังไม่มีไฟล์ผลลัพธ์</td></tr>'}}</tbody></table>`;
}}

async function deleteReport(name) {{
  const msg = document.getElementById("reportsMsg");
  const resp = await apiPost("/api/reports/delete", {{ name }});
  msg.textContent = resp.ok ? "✅ ลบไฟล์ " + name + " แล้ว" : "❌ " + (resp.error || "Delete failed");
  loadReports();
  loadInputs();
}}

async function clearAllReports() {{
  if (!confirm("ต้องการลบไฟล์ผลลัพธ์ทั้งหมดในโฟลเดอร์ output/ ใช่หรือไม่?")) return;
  const msg = document.getElementById("reportsMsg");
  const resp = await apiPost("/api/reports/clear", {{}});
  msg.textContent = resp.ok ? "✅ ล้างไฟล์ทั้งหมดแล้ว (" + resp.deleted_count + " ไฟล์)" : "❌ " + (resp.error || "Clear failed");
  loadReports();
  loadInputs();
}}

let currentUpdateChannel = {json.dumps(init_channel)};

function renderChannelSwitch(ch) {{
  currentUpdateChannel = ch === "beta" ? "beta" : "stable";
  document.getElementById("btnChanStable").className = "chan-btn" + (currentUpdateChannel === "stable" ? " active" : "");
  document.getElementById("btnChanBeta").className = "chan-btn" + (currentUpdateChannel === "beta" ? " active beta" : "");
}}

function requestChannelSwitch(target) {{
  if (target === currentUpdateChannel) return;
  if (target === "beta") {{
    document.getElementById("betaConfirmBox").style.display = "block";
    return;
  }}
  document.getElementById("betaConfirmBox").style.display = "none";
  setUpdateChannel("stable");
}}

function confirmSwitchBeta() {{
  document.getElementById("betaConfirmBox").style.display = "none";
  setUpdateChannel("beta");
}}

function cancelSwitchBeta() {{
  document.getElementById("betaConfirmBox").style.display = "none";
}}

async function setUpdateChannel(channel) {{
  const msg = document.getElementById("updateMsg");
  const resp = await apiPost("/api/update/channel", {{ channel }});
  if (!resp.ok) {{ msg.textContent = "❌ " + (resp.error || "Failed to update channel"); return; }}
  renderChannelSwitch(resp.update_channel);
  msg.textContent = "✅ เปลี่ยนช่องรับอัปเดตเป็น " + (resp.update_channel === "beta" ? "Beta (Pre-release)" : "Stable");
  await checkAppUpdate();
}}

async function checkAppUpdate() {{
  const msg = document.getElementById("updateMsg");
  msg.textContent = "⏳ กำลังตรวจสอบอัปเดตจาก GitHub...";
  const res = await fetch("/api/update/check");
  const d = await res.json();
  if (!d.ok) {{ msg.textContent = "❌ " + (d.error || "Check failed"); return; }}
  const chTag = "[" + esc(d.channel || currentUpdateChannel) + "]";
  const preTag = d.is_prerelease ? ' <span class="badge-beta">BETA</span>' : "";
  if (d.update_available) {{
    msg.innerHTML = "🆕 มีอัปเดตใหม่ " + chTag + ": <b>" + esc(d.latest_version) + "</b>" + preTag + " (" + esc(d.remote_commit || "-") + ") — ปัจจุบัน " + esc(d.current_version) + " (" + esc(d.local_commit || "non-git") + ")";
  }} else {{
    msg.innerHTML = "✅ เวอร์ชันล่าสุดแล้ว " + chTag + ": " + esc(d.current_version) + (d.local_commit ? " (" + esc(d.local_commit) + ")" : "");
  }}
}}

async function applyAppUpdate() {{
  const msg = document.getElementById("updateMsg");
  const resp = await apiPost("/api/update/apply", {{}});
  if (!resp.ok) {{ msg.textContent = "❌ " + resp.error; return; }}
  pollJob(resp.job_id, msg, r => {{
    msg.textContent = (r.ok ? "✅ " : "❌ ") + (r.message || r.error || "Done");
    if (r.ok) loadStatus();
  }});
}}

async function shutdownApp() {{
  await apiPost("/api/shutdown", {{}});
  document.body.innerHTML = '<div style="margin:auto;text-align:center;color:#8ea3c2;font-family:sans-serif"><h2>NE_Scan ปิดการทำงานแล้ว</h2><p>คุณสามารถปิดแท็บนี้ได้</p></div>';
}}

renderTerms();
loadStatus();
loadInputs();
</script>
</body>
</html>
"""


def is_loopback_host(host):
    """ตรวจสอบว่า host เป็น loopback address (127.0.0.1, ::1, localhost)"""
    h = str(host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h in ("127.0.0.1", "::1", "localhost")


def create_server(host="127.0.0.1", port=8765, token=None, allow_remote=False):
    """สร้าง ThreadingHTTPServer สำหรับ NE_Scan Local Web UI"""
    csrf_token = token or secrets.token_urlsafe(24)
    jobs = JobManager()

    class NEScanRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return  # Keep terminal clean

        def _send_bytes(self, status, data, content_type, extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for hdr_name, hdr_val in extra_headers.items():
                    self.send_header(hdr_name, hdr_val)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, status, payload):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8")

        def _check_host(self):
            if getattr(self.server, "allow_remote", False):
                return True
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not host_hdr:
                return False
            addr = getattr(self.server, "server_address", ("127.0.0.1", 8765))
            bound_host = str(addr[0]).strip().lower()
            bound_port = int(addr[1])
            allowed_names = {"127.0.0.1", "localhost", "[::1]"}
            is_unspecified = False
            if bound_host:
                try:
                    is_unspecified = ipaddress.ip_address(bound_host.strip("[]")).is_unspecified
                except ValueError:
                    is_unspecified = False
            if bound_host and not is_unspecified:
                allowed_names.add(
                    f"[{bound_host}]" if ":" in bound_host and not bound_host.startswith("[") else bound_host
                )
            allowed_hosts = {f"{name}:{bound_port}" for name in allowed_names}
            if bound_port == 80:
                allowed_hosts.update(allowed_names)
            return host_hdr in allowed_hosts

        def _read_json_body(self):
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return {}
            stripped_len = raw_len.strip()
            if not re.fullmatch(r"[0-9]+", stripped_len):
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length header"})
                return None
            length = int(stripped_len)
            if length > MAX_REQUEST_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "Payload Too Large"})
                return None
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            try:
                data = json.loads(raw)
                return data if isinstance(data, dict) else {}
            except ValueError:
                return {}

        def _check_csrf(self):
            sent = self.headers.get("X-NEScan-Token", "")
            return bool(sent) and secrets.compare_digest(sent, csrf_token)

        def do_GET(self):
            if not self._check_host():
                self._send_json(403, {"ok": False, "error": "Invalid Host header"})
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                html = build_dashboard_html(csrf_token).encode("utf-8")
                self._send_bytes(200, html, "text/html; charset=utf-8")
                return
            if path == "/api/status":
                self._send_json(200, get_system_status(active_jobs=jobs.active_count()))
                return
            if path == "/api/lookup":
                q = (qs.get("q") or [""])[0]
                self._send_json(200, perform_lookup(q))
                return
            if path == "/api/reports":
                self._send_json(200, {"files": list_output_files()})
                return
            if path == "/api/inputs":
                self._send_json(200, {"files": list_input_files()})
                return
            if path == "/api/update/check":
                self._send_json(200, _run_update_check_task())
                return
            if path.startswith("/api/jobs/"):
                job_id = path[len("/api/jobs/"):].strip()
                job = jobs.get_job(job_id)
                if job is None:
                    self._send_json(404, {"ok": False, "error": "Job not found"})
                else:
                    self._send_json(200, job)
                return
            if path.startswith("/preview/"):
                pid = path[len("/preview/"):].strip()
                topo = _get_preview(_TOPO_PREVIEWS, pid)
                if topo is None:
                    self._send_json(404, {"ok": False, "error": "Preview not found"})
                    return
                html = network_mapper.render_html_map_str(topo).encode("utf-8")
                self._send_bytes(
                    200,
                    html,
                    "text/html; charset=utf-8",
                    extra_headers={"Content-Security-Policy": REPORT_HTML_CSP},
                )
                return
            if path.startswith("/files/"):
                fname = path[len("/files/"):]
                fpath = safe_output_file(fname)
                if fpath is None:
                    self._send_json(404, {"ok": False, "error": "File not found"})
                    return
                ext = os.path.splitext(fpath)[1].lower()
                if ext not in ALLOWED_OUTPUT_EXTS:
                    self._send_json(403, {"ok": False, "error": "File type not allowed"})
                    return
                ctype = mimetypes.guess_type(fpath)[0] or "application/octet-stream"
                extra_headers = None
                if ext in (".html", ".htm"):
                    extra_headers = {"Content-Security-Policy": REPORT_HTML_CSP}
                with open(fpath, "rb") as f:
                    self._send_bytes(200, f.read(), ctype, extra_headers=extra_headers)
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self):
            if not self._check_host():
                self._send_json(403, {"ok": False, "error": "Invalid Host header"})
                return
            if not self._check_csrf():
                self._send_json(403, {"ok": False, "error": "Invalid CSRF token"})
                return
            path = urllib.parse.urlparse(self.path).path
            body = self._read_json_body()
            if body is None:
                return

            if path == "/api/scan/network":
                target = str(body.get("target", "")).strip()
                if not target:
                    self._send_json(400, {"ok": False, "error": "Target is required"})
                    return
                threads = body.get("threads", 100)
                save_csv = bool(body.get("save_csv", True))
                network_name = str(body.get("network_name", "")).strip()
                jid = jobs.start_job("network", lambda: _run_network_scan_task(target, threads, save_csv, network_name))
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/scan/network/save":
                scan_id = str(body.get("scan_id", "")).strip()
                if not scan_id:
                    self._send_json(400, {"ok": False, "error": "scan_id is required"})
                    return
                try:
                    res = _run_save_network_scan_task(scan_id, network_name=str(body.get("network_name", "")).strip())
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                return

            if path == "/api/scan/port":
                target = str(body.get("target", "")).strip()
                if not target:
                    self._send_json(400, {"ok": False, "error": "Target is required"})
                    return
                preset = str(body.get("preset", "quick"))
                custom_ports = str(body.get("custom_ports", ""))
                jid = jobs.start_job("port", lambda: _run_port_scan_task(target, preset, custom_ports))
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/scan/vuln":
                target = str(body.get("target", "")).strip()
                if not target:
                    self._send_json(400, {"ok": False, "error": "Target is required"})
                    return
                jid = jobs.start_job("vuln", lambda: _run_vuln_scan_task(target))
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/map":
                target = str(body.get("target", "")).strip()
                input_file = str(body.get("input_file", "")).strip()
                no_public_ip = bool(body.get("no_public_ip", True))
                network_name = str(body.get("network_name", "")).strip()
                auto_save = bool(body.get("auto_save", True))
                online_oui = bool(body.get("online_oui", False))
                if not target and not input_file:
                    self._send_json(400, {"ok": False, "error": "Target or input file is required"})
                    return
                if input_file:
                    try:
                        input_file = resolve_safe_input_file(input_file)
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                jid = jobs.start_job(
                    "map",
                    lambda: _run_map_task(
                        target,
                        input_file,
                        no_public_ip,
                        network_name=network_name,
                        auto_save=auto_save,
                        online_oui=online_oui,
                    ),
                )
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/map/save":
                preview_id = str(body.get("preview_id", "")).strip()
                if not preview_id:
                    self._send_json(400, {"ok": False, "error": "preview_id is required"})
                    return
                try:
                    res = _run_save_map_task(preview_id, network_name=str(body.get("network_name", "")).strip())
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                return

            if path == "/api/map/resolve-macs":
                preview_id = str(body.get("preview_id", "")).strip()
                if not preview_id:
                    self._send_json(400, {"ok": False, "error": "preview_id is required"})
                    return
                try:
                    res = _run_resolve_map_macs_task(preview_id, online_oui=bool(body.get("online_oui", True)))
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                return

            if path == "/api/reports/delete":
                fname = str(body.get("name", "")).strip()
                if not fname:
                    self._send_json(400, {"ok": False, "error": "File name is required"})
                    return
                res = _run_delete_output_file_task(fname)
                self._send_json(200 if res.get("ok") else 404, res)
                return

            if path == "/api/reports/clear":
                self._send_json(200, _run_clear_output_task())
                return

            if path == "/api/update-oui":
                jid = jobs.start_job("update_oui", _run_update_oui_task)
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/update/apply":
                jid = jobs.start_job("update_app", _run_update_apply_task)
                self._send_json(200, {"ok": True, "job_id": jid})
                return

            if path == "/api/update/channel":
                channel = str(body.get("channel", "")).strip().lower()
                if channel not in updater.VALID_CHANNELS:
                    self._send_json(400, {"ok": False, "error": "Invalid channel (must be stable or beta)"})
                    return
                self._send_json(200, _run_set_update_channel_task(channel))
                return

            if path == "/api/open-terminal":
                tool = str(body.get("tool", "")).strip()
                res = open_in_terminal(tool, use_sudo=bool(body.get("sudo", False)))
                self._send_json(200 if res.get("ok") else 400, res)
                return

            if path == "/api/shutdown":
                self._send_json(200, {"ok": True, "message": "Shutting down"})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    server = ThreadingHTTPServer((host, port), NEScanRequestHandler)
    server.csrf_token = csrf_token
    server.jobs = jobs
    server.allow_remote = bool(allow_remote)
    return server


def run_gui(host="127.0.0.1", port=8765, open_browser=True, allow_remote=False):
    """เปิด Local Web Dashboard พร้อมเปิด Browser อัตโนมัติ"""
    if not is_loopback_host(host) and not allow_remote:
        raise ValueError(
            f"Refusing to bind non-loopback host {host!r} without explicit allow_remote=True"
        )
    chosen_port = find_available_port(host=host, preferred=port)
    server = create_server(host=host, port=chosen_port, allow_remote=allow_remote)
    url = f"http://{host}:{chosen_port}/"
    state_path = os.path.join(ne_paths.DATA_DIR, "gui_server.state")
    try:
        os.makedirs(ne_paths.DATA_DIR, exist_ok=True)
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "pid": os.getpid(),
                    "host": host,
                    "port": chosen_port,
                    "url": url,
                    "version": ne_version.__version__,
                },
                fh,
            )
        if os.name == "posix":
            os.chmod(state_path, 0o600)
    except OSError:
        pass
    print(f"{ne_version.display_app_name()} {ne_version.format_version_banner()} Desktop UI running at {url}")
    print("Press Ctrl+C or click Quit in the dashboard to stop.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if os.path.isfile(state_path):
                with open(state_path, "r", encoding="utf-8") as fh:
                    cur = json.load(fh)
                if isinstance(cur, dict) and cur.get("pid") == os.getpid():
                    os.remove(state_path)
        except (OSError, ValueError):
            pass
        server.server_close()
    return chosen_port


def main(argv=None):
    parser = argparse.ArgumentParser(description="NE_Scan All-OS Local Desktop Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Preferred port (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="ไม่เปิด Browser อัตโนมัติ")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding to a non-loopback address (explicit opt-in)",
    )
    args = parser.parse_args(argv)
    if not is_loopback_host(args.host) and not args.allow_remote:
        parser.error("--host with a non-loopback address requires explicit --allow-remote")
    run_gui(
        host=args.host,
        port=args.port,
        open_browser=not args.no_open,
        allow_remote=args.allow_remote,
    )


if __name__ == "__main__":
    main()
