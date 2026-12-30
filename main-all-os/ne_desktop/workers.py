#!/usr/bin/env python3
"""
NE_Scan Desktop — In-Process Workers, Security Guards & Subprocess Controller
=============================================================================
เรียกใช้งานโค้ดสแกน/วิเคราะห์ของ NE_Scan โดยตรงในโปรเซสเดียวผ่าน QThreadPool
(ไม่มี HTTP Server, ไม่เปิดพอร์ต, และไม่เด้งเข้า Browser)
"""

from __future__ import annotations

from datetime import datetime
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import urllib.parse
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, Signal

import lookup_tool
import mac_ip_db
import main as ne_main
import ne_intel
import ne_paths
import ne_pdf
import ne_version
import net_device_audit
import network_mapper
import network_scanner
import port_scanner
import report_generator
import updater
import vuln_scanner
import windows_audit
from ne_toolkit.tools_ipam_dns import (
    dns_audit,
    dns_structure_analyzer,
    dns_whois_resolver,
    ip_address_manager,
    ping_monitor,
    traceroute_tool,
)
from ne_toolkit.tools_ops import (
    availability_monitor,
    cisco_type7_tool,
    config_compare,
    config_editor_viewer,
    netflow_realtime,
    snmp_trap_editor,
    snmp_trap_receiver_action,
    syslog_message_center,
    tftp_server_action,
    wake_on_lan,
)
from ne_toolkit.tools_snmp import (
    mib_scanner,
    mib_viewer,
    mib_walk,
    proxy_ping,
    remote_tcp_reset,
    snmp_health_monitor,
    snmp_mib_browser,
    snmp_oid_graph,
    snmp_sweep,
    subnet_list,
    switch_port_mapper,
    update_system_mibs,
)

ALLOWED_OUTPUT_EXTS = {".html", ".json", ".csv", ".mmd", ".txt", ".pdf"}

TERMINAL_TOOLS: dict[str, tuple[str, bool, str]] = {
    "main": ("main.py", False, "NE_Scan Interactive CLI"),
    "monitor": ("monitor.py", False, "Continuous Network Monitor"),
    "bcast": ("bcast_simple.py", True, "Broadcast Storm Monitor (sudo)"),
    "cisco": (os.path.join("extras", "CiscoIOS_v0.6", "main.py"), False, "Cisco IOS Toolkit"),
    "scp-server": (os.path.join("extras", "siraspaces", "scp_server.py"), False, "SCP/SFTP Server (siraspaces)"),
    "net-dev": ("net_device_audit.py", False, "Network Device Audit"),
    "toolkit": ("toolkit_cli.py", False, "NE_Scan Engineering Toolkit"),
    "win": ("windows_audit.py", False, "Windows Security Audit"),
    "sec": ("security_monitor.py", False, "Security & Privacy Monitor"),
}


class WorkerSignals(QObject):
    """สัญญาณแจ้งผลลัพธ์จาก background worker กลับมายัง UI thread"""

    finished = Signal(object)
    error = Signal(str)


class FunctionWorker(QRunnable):
    """รันฟังก์ชัน Python แบบไม่บล็อก UI ภายใน QThreadPool"""

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            res = self.fn(*self.args, **self.kwargs)
            self.signals.finished.emit(res)
        except Exception as exc:
            self.signals.error.emit(str(exc))


class ManagedProcessController(QObject):
    """ควบคุม subprocess ระยะยาว (เช่น SCP/SFTP Server, Continuous Monitor) พร้อมอ่าน log สด"""

    line_received = Signal(str)
    stopped = Signal(int)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._lock = threading.Lock()

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, script_relpath: str, extra_args: list[str] | None = None) -> bool:
        """เริ่มรันสคริปต์ย่อยใน NE_Scan และสตรีม stdout/stderr ผ่านสัญญาณ"""
        if self.is_running():
            return False
        script_path = os.path.join(ne_paths.get_bundle_dir(), script_relpath)
        if not os.path.isfile(script_path):
            script_path = os.path.join(ne_paths.SCRIPT_DIR, script_relpath)
        if not os.path.isfile(script_path):
            self.line_received.emit(f"❌ ไม่พบสคริปต์: {script_relpath}")
            return False

        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--run-module", script_relpath, *(extra_args or [])]
        else:
            cmd = [sys.executable, "-u", script_path, *(extra_args or [])]

        work_cwd = ne_paths.get_base_dir()
        os.makedirs(work_cwd, exist_ok=True)
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["NE_SCAN_HOME"] = work_cwd

        proc = subprocess.Popen(
            cmd,
            cwd=work_cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )
        with self._lock:
            self._proc = proc
        self._reader = threading.Thread(target=self._read_loop, args=(proc,), daemon=True)
        self._reader.start()
        return True

    def _read_loop(self, proc: subprocess.Popen[str]) -> None:
        stream = proc.stdout
        if stream is not None:
            try:
                for line in stream:
                    self.line_received.emit(line.rstrip("\r\n"))
            finally:
                stream.close()
        rc = proc.wait()
        with self._lock:
            if self._proc is proc:
                self._proc = None
        self.stopped.emit(int(rc))

    def stop(self, timeout: float = 2.0) -> None:
        """หยุด subprocess อย่างปลอดภัย (terminate -> wait -> kill fallback)"""
        with self._lock:
            proc = self._proc
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=timeout)
        reader = self._reader
        if reader is not None and reader.is_alive() and reader is not threading.current_thread():
            reader.join(timeout=timeout)
        if proc.stdout is not None and not proc.stdout.closed:
            proc.stdout.close()
        with self._lock:
            if self._proc is proc:
                self._proc = None


def _slugify_name(name: str) -> str:
    clean = str(name or "").strip()
    if not clean:
        return ""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", clean).strip("_-")
    return slug[:40]


def _parse_csv_list(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


def is_loopback_host(host: str) -> bool:
    """ตรวจสอบว่า host เป็น loopback address (127.0.0.1, ::1, localhost)"""
    h = str(host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h in ("127.0.0.1", "::1", "localhost")


def resolve_safe_input_file(input_file: str) -> str:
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


def safe_output_file(filename: str) -> str | None:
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


def resolve_safe_tftp_root(root_dir: str | None) -> str:
    """จำกัด TFTP root_dir ให้อยู่ภายใน DATA_DIR หรือ OUTPUT_DIR"""
    raw = str(root_dir or "").strip()
    if not raw:
        return os.path.join(ne_paths.DATA_DIR, "tftp_root")
    if "\x00" in raw:
        raise ValueError("Invalid TFTP root_dir path")
    real_target = os.path.realpath(raw)
    for base_dir in (ne_paths.DATA_DIR, ne_paths.OUTPUT_DIR):
        real_base = os.path.realpath(base_dir)
        try:
            if os.path.commonpath([real_base, real_target]) == real_base:
                return real_target
        except ValueError:
            continue
    raise ValueError("TFTP root_dir must reside inside data/ or output/ directory")


def validate_loopback_listen_ip(listen_ip: str | None) -> str:
    """บังคับให้ listener จากแอพ bind เฉพาะ loopback address เท่านั้น"""
    val = str(listen_ip or "").strip() or "127.0.0.1"
    if not is_loopback_host(val):
        raise ValueError("Listener must bind to a loopback host (127.0.0.1, ::1, localhost)")
    return val


def get_system_status() -> dict[str, Any]:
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
    }


def perform_lookup(
    query: str,
    subnet_mask: str = "",
    include_subnets: int = 0,
    resolve_ptr: bool = False,
    include_online: bool = False,
) -> dict[str, Any]:
    """ค้นหาข้อมูล IP / CIDR / VLSM / MAC / OUI / Vendor พร้อมจัดรูปแบบ KPI & Intel"""
    text = (query or "").strip()
    if not text:
        return {"ok": False, "error": "กรุณาระบุ IP, CIDR, MAC/OUI หรือชื่อ Vendor"}
    mask_str = str(subnet_mask or "").strip()
    qtype = "cidr" if (mask_str and "/" not in text) else lookup_tool.detect_query_type(text)
    if qtype == "cidr":
        info = mac_ip_db.calculate_subnet(
            text,
            subnet_mask=mask_str,
            include_subnets=int(include_subnets or 0),
            resolve_ptr=bool(resolve_ptr),
        )
        res = {"ok": info["valid"], "type": "cidr", "data": info}
    elif qtype == "ip":
        info = ne_intel.enrich_ip(
            text,
            include_online=bool(include_online),
            resolve_ptr=bool(resolve_ptr),
        )
        res = {"ok": info["valid"], "type": "ip", "data": info}
    elif qtype == "mac":
        padded = text
        if re.fullmatch(r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}", text):
            padded = text.replace("-", ":") + ":00:00:00"
        info = mac_ip_db.analyze_mac(padded)
        res = {"ok": info["valid"], "type": "mac", "data": info}
    else:
        matches, total = mac_ip_db.search_oui_by_vendor(text, limit=50)
        res = {
            "ok": True,
            "type": "vendor",
            "data": {
                "keyword": text,
                "total": total,
                "matches": [{"oui": p, "vendor": v} for p, v in matches],
            },
        }
    if res.get("ok"):
        res["display"] = ne_intel.format_lookup_display(res)
    return res


def export_port_scan_pdf_task(
    target: str,
    tcp_results: list[dict[str, Any]],
    udp_results: list[dict[str, Any]] | None = None,
    preset: str = "",
    output_path: str | None = None,
) -> dict[str, Any]:
    """ส่งออกผลสแกนพอร์ต TCP/UDP เป็นรายงาน PDF 1.4 ภายใน OUTPUT_DIR"""
    clean_target = (target or "target").strip()
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", clean_target).strip("._") or "target"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = output_path or f"port_scan_{safe_target}_{ts}.pdf"
    written = ne_pdf.export_port_scan_pdf(
        clean_target,
        tcp_results,
        fname,
        udp_results=udp_results,
        preset=preset,
    )
    return {"ok": True, "file": os.path.basename(written), "path": written}


def update_ipinfo_db_task() -> dict[str, Any]:
    """ดาวน์โหลดฐานข้อมูล IPinfo sample CSV (4 ไฟล์) ลง DATA_DIR/ipinfo_db/"""
    return ne_intel.download_ipinfo_databases()


def save_api_keys_task(ipinfo_token: str | None = None, virustotal_api_key: str | None = None) -> dict[str, Any]:
    """บันทึก API Keys ลง DATA_DIR/api_keys.json (gitignored, chmod 0600)"""
    path = ne_intel.save_api_keys(ipinfo_token=ipinfo_token, virustotal_api_key=virustotal_api_key)
    return {"ok": True, "path": path, **ne_intel.get_api_key_status()}


def get_api_key_status_task() -> dict[str, Any]:
    """ดึงสถานะและค่าที่ masked ของ API Keys ภายในเครื่อง"""
    return ne_intel.get_api_key_status()


def save_network_scan_csv(results: list[dict[str, Any]], network_name: str = "") -> dict[str, Any]:
    """บันทึกผลสแกนเครือข่ายเป็น CSV ลง OUTPUT_DIR"""
    clean_name = str(network_name or "").strip()
    slug = _slugify_name(clean_name)
    prefix = f"{slug}_" if slug else "network_scan_"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"{prefix}{ts}.csv"
    network_scanner.export_results(results, fname)
    return {"ok": True, "file": fname, "path": os.path.join(ne_paths.OUTPUT_DIR, fname), "network_name": clean_name}


def run_network_scan_task(
    target: str,
    threads: int = 100,
    save_csv: bool = True,
    network_name: str = "",
) -> dict[str, Any]:
    """รัน Network Scanner พร้อมตัวเลือกบันทึก CSV"""
    clean_target = (target or "").strip()
    if not clean_target:
        raise ValueError("Target is required")
    ips = network_scanner.parse_target(clean_target)
    if not ips:
        raise ValueError(f"Invalid target: {clean_target}")
    results = network_scanner.run_scan(ips, max_threads=max(1, min(int(threads or 100), 500)))
    file_name = None
    if save_csv:
        file_name = save_network_scan_csv(results, network_name=network_name)["file"]
    return {
        "target": clean_target,
        "network_name": str(network_name or "").strip(),
        "count": len(results),
        "results": results,
        "file": file_name,
    }


def run_port_scan_task(
    target: str,
    preset: str = "quick",
    custom_ports: str = "",
    include_udp: bool = False,
) -> dict[str, Any]:
    """รัน TCP/UDP Port Scanner"""
    clean_target = (target or "").strip()
    if not clean_target:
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
    results = port_scanner.run_port_scan(clean_target, ports, max_threads=100, timeout=1.0)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"port_scan_{ts}.json"
    port_scanner.export_results(clean_target, results, fname)
    payload: dict[str, Any] = {
        "target": clean_target,
        "preset": preset,
        "count": len(results),
        "results": results,
        "file": fname,
    }
    if include_udp:
        udp_results = port_scanner.run_udp_scan(clean_target, timeout=1.0)
        payload["udp_results"] = udp_results
        payload["udp_count"] = len(udp_results)
    return payload


def run_vuln_scan_task(target: str) -> dict[str, Any]:
    """รัน Vulnerability Scanner"""
    clean_target = (target or "").strip()
    if not clean_target:
        raise ValueError("Target IP is required")
    findings = vuln_scanner.run_full_scan(clean_target) or []
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"\.{2,}", ".", re.sub(r"[^A-Za-z0-9._-]", "_", clean_target)).strip("._") or "target"
    fname = f"vuln_report_{safe_target}_{ts}.json"
    vuln_scanner.export_report(clean_target, findings, 0.0, fname)
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return {"target": clean_target, "summary": counts, "count": len(findings), "findings": findings, "file": fname}


def run_quick_full_scan_task(target: str) -> dict[str, Any]:
    """รัน Port Scan (common) ตามด้วย Vulnerability Scan"""
    clean_target = (target or "").strip()
    if not clean_target:
        raise ValueError("Target IP is required")
    return {
        "target": clean_target,
        "port": run_port_scan_task(clean_target, preset="common"),
        "vuln": run_vuln_scan_task(clean_target),
    }


def run_net_device_audit_task(
    target: str,
    mode: str = "audit",
    port: int = 161,
    test_rw: bool = False,
    permute: bool = False,
    wordlist: list[str] | None = None,
) -> dict[str, Any]:
    """ตรวจสอบความปลอดภัยอุปกรณ์เครือข่าย (Management Ports + SNMP Audit/Dictionary)"""
    clean_target = (target or "").strip()
    if not clean_target:
        raise ValueError("Target IP is required")
    eff_mode = str(mode or "audit").strip().lower()
    if eff_mode == "dict":
        res = net_device_audit.snmp_dictionary_audit(
            clean_target,
            wordlist=wordlist,
            port=int(port),
            test_rw=bool(test_rw),
            permute=bool(permute),
        )
    else:
        eff_mode = "audit"
        res = net_device_audit.audit_network_device(clean_target)
    findings = res or []
    return {"target": clean_target, "mode": eff_mode, "count": len(findings), "findings": findings}


def run_windows_audit_task() -> dict[str, Any]:
    """ตรวจสอบ Windows Security Hardening (รองรับเฉพาะ Windows)"""
    sys_name = platform.system()
    if sys_name.lower() != "windows":
        return {
            "supported": False,
            "platform": sys_name,
            "checks": [],
            "summary": "Windows Hardening Audit รองรับเฉพาะระบบปฏิบัติการ Windows",
        }
    checks = [
        {"name": "Windows Version", **windows_audit.check_windows_version()},
        {"name": "SMBv1", **windows_audit.check_smbv1()},
        {"name": "Firewall", **windows_audit.check_firewall()},
        {"name": "UAC", **windows_audit.check_uac()},
        {"name": "RDP NLA", **windows_audit.check_rdp_nla()},
        {"name": "Windows Defender", **windows_audit.check_defender()},
    ]
    return {"supported": True, "platform": "Windows", "checks": checks}


def extract_map_devices(topo: dict[str, Any]) -> list[dict[str, Any]]:
    """ดึงรายการอุปกรณ์จริงจาก topology dict สำหรับตาราง MAC → Vendor"""
    nodes = [n for n in topo.get("nodes", []) if isinstance(n, dict) and not n.get("is_virtual")]
    rows: list[dict[str, Any]] = []
    for n in nodes:
        mac = n.get("mac", "N/A")
        mac_info = mac_ip_db.analyze_mac(mac) if mac and mac != "N/A" else {}
        rows.append(
            {
                "ip": n.get("ip", "-"),
                "mac": mac,
                "mac_oui": mac_info.get("oui", "-"),
                "mac_type": mac_info.get("address_type", "-"),
                "vendor": n.get("vendor", "Unknown"),
                "device_type": n.get("device_type") or n.get("role_label", "-"),
                "hostname": n.get("hostname", "N/A"),
                "os": n.get("os", "Unknown"),
                "rtt_ms": n.get("rtt_ms"),
                "open_ports": n.get("open_ports", []),
                "switch_port": n.get("switch_port", ""),
                "if_name": n.get("if_name", ""),
                "vlan": n.get("vlan", ""),
                "port_speed": n.get("port_speed", "-"),
            }
        )
    return rows


def save_topology_outputs(topo: dict[str, Any], network_name: str = "") -> dict[str, Any]:
    """บันทึกไฟล์ topology (HTML, JSON, Mermaid) ลง OUTPUT_DIR"""
    clean_name = str(network_name or "").strip()
    if clean_name and isinstance(topo, dict):
        topo.setdefault("meta", {})["network_name"] = clean_name
    slug = _slugify_name(clean_name or (topo.get("meta") or {}).get("network_name", ""))
    prefix = f"{slug}_" if slug else "network_map_"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_name = f"{prefix}{ts}.html"
    json_name = f"{prefix}{ts}.json"
    mmd_name = f"{prefix}{ts}.mmd"
    network_mapper.generate_html_map(topo, html_name)
    network_mapper.export_topology_json(topo, json_name)
    network_mapper.export_mermaid_file(topo, mmd_name)
    return {
        "html_file": html_name,
        "json_file": json_name,
        "mermaid_file": mmd_name,
        "output_dir": ne_paths.OUTPUT_DIR,
        "html_path": os.path.join(ne_paths.OUTPUT_DIR, html_name),
    }


def run_map_task(
    target: str = "",
    input_file: str = "",
    no_public_ip: bool = True,
    network_name: str = "",
    auto_save: bool = True,
    online_oui: bool = False,
    switch_ip: str = "",
    router_ip: str = "",
    snmp_community: str = "public",
) -> dict[str, Any]:
    """สร้าง Topology จากการสแกนสดหรือนำเข้าไฟล์ CSV/JSON พร้อมเสริม SNMP"""
    clean_name = str(network_name or "").strip()
    if input_file:
        safe_input = resolve_safe_input_file(input_file)
        hosts, meta, existing_topo = network_mapper.load_hosts_from_file(safe_input, online_oui=online_oui)
        if clean_name:
            meta["network_name"] = clean_name
        if existing_topo is not None:
            topo = existing_topo
            if clean_name and isinstance(topo, dict):
                topo.setdefault("meta", {})["network_name"] = clean_name
        else:
            topo = network_mapper.build_topology_data(hosts, meta=meta)
    else:
        clean_target = (target or "").strip()
        if not clean_target:
            raise ValueError("Target subnet or input file is required")
        topo = network_mapper.scan_targets_for_map(
            clean_target,
            scan_ports=True,
            max_threads=100,
            detect_public_ip=not no_public_ip,
            network_name=clean_name,
            online_oui=online_oui,
        )
        if topo is None:
            raise ValueError(f"Invalid target subnet: {clean_target}")

    sw_ip = str(switch_ip or "").strip()
    rt_ip = str(router_ip or "").strip()
    if (sw_ip or rt_ip) and isinstance(topo, dict):
        network_mapper.enrich_topology_snmp(
            topo,
            switch_ip=sw_ip,
            router_ip=rt_ip,
            community=str(snmp_community or "public").strip() or "public",
            include_switch_map=bool(sw_ip),
            include_routes=bool(rt_ip),
        )

    saved_files: dict[str, Any] = {}
    if auto_save:
        saved_files = save_topology_outputs(topo, network_name=clean_name)
    return {
        "topo": topo,
        "saved": bool(auto_save),
        "network_name": clean_name or (topo.get("meta") or {}).get("network_name", ""),
        "node_count": len(topo.get("nodes", [])),
        "devices": extract_map_devices(topo),
        **saved_files,
    }


def resolve_map_macs_task(topo: dict[str, Any], online_oui: bool = True) -> dict[str, Any]:
    """อัปเดตผู้ผลิตจาก MAC Address ของโหนดทั้งหมดใน Topology"""
    nodes = [n for n in topo.get("nodes", []) if isinstance(n, dict) and not n.get("is_virtual")]
    network_mapper.resolve_hosts_mac_vendors(nodes, online_oui=online_oui)
    return {"topo": topo, "devices": extract_map_devices(topo)}


def list_output_files() -> list[dict[str, Any]]:
    """แสดงรายการไฟล์ผลลัพธ์ใน OUTPUT_DIR เรียงจากใหม่ไปเก่า"""
    os.makedirs(ne_paths.OUTPUT_DIR, exist_ok=True)
    items: list[tuple[float, dict[str, Any]]] = []
    for name in os.listdir(ne_paths.OUTPUT_DIR):
        full = os.path.join(ne_paths.OUTPUT_DIR, name)
        if not os.path.isfile(full):
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_OUTPUT_EXTS:
            continue
        st = os.stat(full)
        items.append(
            (
                -st.st_mtime,
                {
                    "name": name,
                    "ext": ext,
                    "size": st.st_size,
                    "path": full,
                    "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                },
            )
        )
    items.sort(key=lambda pair: pair[0])
    return [row for _, row in items]


def delete_output_file(filename: str) -> dict[str, Any]:
    """ลบไฟล์ผลลัพธ์หนึ่งไฟล์ใน OUTPUT_DIR อย่างปลอดภัย"""
    fpath = safe_output_file(filename)
    if fpath is None:
        return {"ok": False, "error": "File not found"}
    os.remove(fpath)
    return {"ok": True, "deleted": filename}


def clear_output_files() -> dict[str, Any]:
    """ลบไฟล์ผลลัพธ์ทั้งหมดใน OUTPUT_DIR"""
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


def generate_html_report_task(filename: str) -> dict[str, Any]:
    """แปลงไฟล์ JSON ผลสแกนเป็นไฟล์ HTML Dashboard"""
    fpath = safe_output_file(filename)
    if fpath is None:
        raise ValueError("Report JSON file not found")
    if os.path.splitext(fpath)[1].lower() != ".json":
        raise ValueError("Only .json files can be converted to HTML reports")
    stem = os.path.splitext(os.path.basename(fpath))[0]
    out_file = os.path.join(ne_paths.OUTPUT_DIR, f"{stem}_report.html")
    generated = report_generator.generate_html_report(fpath, out_file)
    return {"ok": True, "source": os.path.basename(fpath), "file": os.path.basename(generated), "path": generated}


def run_toolkit_action(action: str, params: dict[str, Any]) -> dict[str, Any]:
    """ประมวลผลคำสั่ง ne_toolkit ทั้ง 24 รายการพร้อมตรวจความปลอดภัย"""
    act = str(action or "").strip().lower()
    if not act:
        raise ValueError("กรุณาระบุ action ที่ต้องการรัน")

    if act == "ping":
        res = ping_monitor(
            _parse_csv_list(params.get("targets") or params.get("target") or "127.0.0.1"),
            count=int(params.get("count", 4)),
            timeout_sec=float(params.get("timeout_sec", 1.0)),
        )
    elif act == "traceroute":
        res = traceroute_tool(
            str(params.get("target", "")),
            max_hops=int(params.get("max_hops", 20)),
            probes=int(params.get("probes", 2)),
        )
    elif act == "availability":
        res = availability_monitor(
            _parse_csv_list(params.get("targets") or params.get("target") or "127.0.0.1"),
            check_method=str(params.get("check_method", "tcp")),
            port=int(params.get("port", 80)),
            community=str(params.get("community", "public")),
            checks=int(params.get("checks", 2)),
        )
    elif act == "wol":
        res = wake_on_lan(
            str(params.get("mac", "")),
            broadcast_ip=str(params.get("broadcast_ip", "255.255.255.255")),
            port=int(params.get("port", 9)),
            repeat=max(1, min(int(params.get("repeat", 1)), 10)),
        )
    elif act == "type7":
        res = cisco_type7_tool(
            str(params.get("text", "")),
            action=str(params.get("mode", "decrypt")),
            salt=int(params.get("salt", 2)),
        )
    elif act == "mib_view":
        res = mib_viewer(
            str(params.get("query", "")),
            mib_name=str(params.get("mib_name", "")),
            limit=int(params.get("limit", 100)),
        )
    elif act == "mib_walk":
        res = mib_walk(
            str(params.get("target", "")),
            community=str(params.get("community", "public")),
            root_oid=str(params.get("root_oid", "1.3.6.1.2.1.1")),
            port=int(params.get("port", 161)),
            max_objects=max(1, min(int(params.get("max_objects", 200)), 2000)),
        )
    elif act == "snmp_browser":
        res = snmp_mib_browser(
            str(params.get("target", "")),
            str(params.get("oid", "1.3.6.1.2.1.1.1.0")),
            community=str(params.get("community", "public")),
            operation=str(params.get("operation", "get")),
            set_value=str(params.get("set_value", "")),
            value_type=str(params.get("value_type", "str")),
            port=int(params.get("port", 161)),
        )
    elif act == "mib_scan":
        res = mib_scanner(
            _parse_csv_list(params.get("targets") or params.get("target") or "127.0.0.1"),
            _parse_csv_list(params.get("mibs") or "SNMPv2-MIB,IF-MIB,IP-MIB,TCP-MIB,BRIDGE-MIB"),
            community=str(params.get("community", "public")),
            port=int(params.get("port", 161)),
        )
    elif act == "sysmib":
        res = update_system_mibs(
            str(params.get("target", "")),
            community=str(params.get("community", "private")),
            action=str(params.get("mode", "get")),
            sys_contact=str(params.get("sys_contact", "")),
            sys_name=str(params.get("sys_name", "")),
            sys_location=str(params.get("sys_location", "")),
            port=int(params.get("port", 161)),
        )
    elif act == "snmp_sweep":
        res = snmp_sweep(
            str(params.get("target", "")),
            communities=_parse_csv_list(params.get("communities") or "public,private"),
            port=int(params.get("port", 161)),
        )
    elif act == "switch_map":
        vlans = [int(v) for v in _parse_csv_list(params.get("vlans")) if v.isdigit()]
        res = switch_port_mapper(
            str(params.get("switch_ip", "")),
            community=str(params.get("community", "public")),
            router_ip=str(params.get("router_ip", "")),
            port=int(params.get("port", 161)),
            cisco_vlan_indexing=bool(params.get("cisco_vlan_indexing", False)),
            vlans=vlans,
        )
    elif act == "subnets":
        res = subnet_list(
            str(params.get("target", "")),
            community=str(params.get("community", "public")),
            port=int(params.get("port", 161)),
        )
    elif act == "tcp_reset":
        res = remote_tcp_reset(
            str(params.get("target", "127.0.0.1")),
            community=str(params.get("community", "private")),
            action=str(params.get("mode", "list")),
            local_ip=str(params.get("local_ip", "")),
            local_port=int(params.get("local_port", 0) or 0),
            remote_ip=str(params.get("remote_ip", "")),
            remote_port=int(params.get("remote_port", 0) or 0),
            port=int(params.get("port", 161)),
        )
    elif act == "proxy_ping":
        res = proxy_ping(
            str(params.get("router_ip", "")),
            str(params.get("destination_ip", "")),
            community=str(params.get("community", "private")),
            count=int(params.get("count", 5)),
            port=int(params.get("port", 161)),
        )
    elif act == "health":
        res = snmp_health_monitor(
            _parse_csv_list(params.get("targets") or params.get("target") or "127.0.0.1"),
            community=str(params.get("community", "public")),
            port=int(params.get("port", 161)),
        )
    elif act == "oid_graph":
        res = snmp_oid_graph(
            str(params.get("target", "")),
            str(params.get("oid", "1.3.6.1.2.1.1.3.0")),
            community=str(params.get("community", "public")),
            samples=int(params.get("samples", 3)),
            interval_sec=float(params.get("interval_sec", 0.2)),
            port=int(params.get("port", 161)),
        )
    elif act == "dns_whois":
        res = dns_whois_resolver(
            str(params.get("query", "")),
            record_type=str(params.get("record_type", "A")),
            dns_server=str(params.get("dns_server", "")),
            include_whois=bool(params.get("include_whois", True)),
        )
    elif act == "dns_struct":
        res = dns_structure_analyzer(
            str(params.get("domain", "")),
            dns_server=str(params.get("dns_server", "")),
        )
    elif act == "dns_audit":
        res = dns_audit(
            str(params.get("domain", "")),
            dns_server=str(params.get("dns_server", "")),
        )
    elif act == "ipam":
        res = ip_address_manager(
            str(params.get("mode", "list")),
            subnet=str(params.get("subnet", "")),
            ip_address=str(params.get("ip_address", "")),
            mac_address=str(params.get("mac_address", "")),
            hostname=str(params.get("hostname", "")),
            notes=str(params.get("notes", "")),
            unused_days=max(1, int(params.get("unused_days", 30))),
        )
    elif act == "cfg_compare":
        res = config_compare(
            str(params.get("running_config", "")),
            str(params.get("startup_config", "")),
        )
    elif act == "cfg_edit":
        res = config_editor_viewer(
            str(params.get("mode", "inspect")),
            config_text=str(params.get("config_text", "")),
            device_name=str(params.get("device_name", "device")),
            find_text=str(params.get("find_text", "")),
            replace_text=str(params.get("replace_text", "")),
            archive_id=(int(params["archive_id"]) if params.get("archive_id") else None),
        )
    elif act == "syslog":
        res = syslog_message_center(
            str(params.get("mode", "query")),
            listen_ip=validate_loopback_listen_ip(params.get("listen_ip", "127.0.0.1")),
            port=int(params.get("port", 1514)),
            duration_sec=max(0.05, min(float(params.get("duration_sec", 0.3)), 5.0)),
            target=str(params.get("target", "")),
            message=str(params.get("message", "")),
            protocol=str(params.get("protocol", "udp")),
            search=str(params.get("search", "")),
        )
    elif act == "traps":
        res = snmp_trap_receiver_action(
            str(params.get("mode", "query")),
            listen_ip=validate_loopback_listen_ip(params.get("listen_ip", "127.0.0.1")),
            port=int(params.get("port", 1162)),
            duration_sec=max(0.05, min(float(params.get("duration_sec", 0.3)), 5.0)),
            community_filter=str(params.get("community", "")),
        )
    elif act == "send_trap":
        res = snmp_trap_editor(
            str(params.get("target", "127.0.0.1")),
            port=int(params.get("port", 1162)),
            community=str(params.get("community", "public")),
            version=str(params.get("version", "2c")),
            template=str(params.get("template", "link_down")),
            message=str(params.get("message", "")),
        )
    elif act == "netflow":
        res = netflow_realtime(
            str(params.get("mode", "query")),
            listen_ip=validate_loopback_listen_ip(params.get("listen_ip", "127.0.0.1")),
            port=int(params.get("port", 2055)),
            duration_sec=max(0.05, min(float(params.get("duration_sec", 0.3)), 5.0)),
            filter_ip=str(params.get("filter_ip", "")),
            filter_protocol=str(params.get("filter_protocol", "")),
        )
    elif act == "tftp":
        res = tftp_server_action(
            str(params.get("mode", "status")),
            root_dir=resolve_safe_tftp_root(params.get("root_dir")),
            listen_ip=validate_loopback_listen_ip(params.get("listen_ip", "127.0.0.1")),
            port=int(params.get("port", 1069)),
            duration_sec=max(0.05, min(float(params.get("duration_sec", 0.3)), 5.0)),
            host=str(params.get("host", "127.0.0.1")),
            filename=str(params.get("filename", "")),
            content=str(params.get("content", "")),
        )
    else:
        raise ValueError(f"Unknown toolkit action: {act}")
    return {"ok": True, "action": act, **res}


def open_in_terminal(tool_key: str, use_sudo: bool = False) -> dict[str, Any]:
    """เปิดเครื่องมือที่ต้องใช้สิทธิ์ sudo หรือ interactive SSH ใน Terminal ของ OS"""
    entry = TERMINAL_TOOLS.get(tool_key)
    if entry is None:
        return {"ok": False, "error": f"Unknown tool: {tool_key}"}
    rel_script, default_sudo, title = entry
    want_sudo = bool(use_sudo or default_sudo)
    py_exe = sys.executable or "python3"
    work_cwd = ne_paths.get_base_dir()
    system = platform.system().lower()

    if getattr(sys, "frozen", False):
        launch_args = ["--run-module", rel_script]
    else:
        script_path = os.path.join(ne_paths.SCRIPT_DIR, rel_script)
        if not os.path.exists(script_path):
            return {"ok": False, "error": f"Script not found: {rel_script}"}
        launch_args = [script_path]

    if system == "darwin":
        sudo_prefix = "sudo " if want_sudo else ""
        arg_str = " ".join(shlex.quote(p) for p in launch_args)
        shell_cmd = f"cd {shlex.quote(work_cwd)} && {sudo_prefix}{shlex.quote(py_exe)} {arg_str}"
        osa_cmd = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.Popen(
            [
                "osascript",
                "-e",
                f'tell application "Terminal" to do script "{osa_cmd}"',
                "-e",
                'tell application "Terminal" to activate',
            ]
        )
        return {"ok": True, "title": title, "mode": "Terminal.app"}

    if system == "windows":
        arg_str = " ".join(f'"{p}"' for p in launch_args)
        cmd = f'start "{title}" cmd /k "{py_exe}" {arg_str}'
        subprocess.Popen(cmd, shell=True, cwd=work_cwd)  # nosec B602
        return {"ok": True, "title": title, "mode": "CMD"}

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
            return {"ok": True, "title": title, "mode": term_cmd[0]}
    return {"ok": False, "error": "No supported terminal emulator found"}
