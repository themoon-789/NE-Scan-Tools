#!/usr/bin/env python3
"""
NE_Scan — Network Topology Mapper & Scanner
===========================================
สแกนอุปกรณ์ในเครือข่ายและสร้างแผนผัง Network Topology แบบอัตโนมัติ
รองรับการแสดงผลทั้ง:
  - Terminal ASCII/Unicode Topology Tree
  - Interactive HTML5/SVG Network Map (ใช้งาน Offline 100%, Pan/Zoom/Drag/Export)
  - Mermaid Diagram (.mmd) และ JSON Topology

Zero External Dependencies (Pure Python Standard Library)
Cross-Platform: macOS, Windows 11, Linux

Usage:
    python3 network_mapper.py
    python3 network_mapper.py -t 192.168.1.0/24
    python3 network_mapper.py -t 192.168.1.0/24,192.168.2.0/24 --trace
    python3 network_mapper.py -i hik.csv -o topology.html
"""

import argparse
import collections
import concurrent.futures
import csv
import glob
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
from ne_paths import out_path, find_inputs
import mac_ip_db
import ne_sources
import ne_tls
from ne_toolkit.net_utils import normalize_mac
from ne_toolkit.tools_snmp import subnet_list, switch_port_mapper

try:
    from ne_version import APP_VERSION
except Exception:
    APP_VERSION = "2.7.1"

try:
    import network_scanner as ns
except Exception:
    ns = None


# ─── Terminal Colors ────────────────────────────────────────────────


class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    MAGENTA = '\033[35m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'


# ─── Port & Role Definitions ────────────────────────────────────────

KEY_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    161: "SNMP",
    443: "HTTPS",
    445: "SMB",
    515: "LPD",
    554: "RTSP",
    631: "IPP",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "Hikvision/HTTP",
    8080: "HTTP-Alt",
    8291: "Winbox",
    8443: "HTTPS-Alt",
    9100: "JetDirect",
    37777: "Dahua-NVR",
}

FALLBACK_PROBE_PORTS = (80, 443, 554, 8000, 37777, 8080, 445, 22, 139, 8291)

RISKY_PORTS = {
    21, 23, 139, 161, 445, 554, 1433, 3306,
    3389, 5432, 5900, 6379, 9200, 27017,
}

ROLE_META = {
    "gateway":     {"label": "Gateway / Firewall", "icon": "🌐", "color": "#58a6ff", "order": 0},
    "network":     {"label": "Network Device",     "icon": "🛜", "color": "#ffa657", "order": 1},
    "server":      {"label": "Server / NAS / VM",  "icon": "🖥️", "color": "#3fb950", "order": 2},
    "camera":      {"label": "IP Camera / NVR",    "icon": "📹", "color": "#bc8cff", "order": 3},
    "workstation": {"label": "Workstation / PC",   "icon": "💻", "color": "#79c0ff", "order": 4},
    "printer":     {"label": "Printer",            "icon": "🖨️", "color": "#d29922", "order": 5},
    "mobile":      {"label": "Mobile / IoT",       "icon": "📱", "color": "#39d353", "order": 6},
    "unknown":     {"label": "Other Device",       "icon": "❓", "color": "#8b949e", "order": 7},
}


# ─── Fallback / Reuse Helpers from network_scanner ──────────────────

def _lookup_vendor(mac, online=False):
    if ns is not None and hasattr(ns, "lookup_vendor"):
        vendor = ns.lookup_vendor(mac)
        if vendor and vendor != "Unknown":
            return vendor
    vendor = mac_ip_db.lookup_vendor(mac)
    if vendor == "Unknown" and online:
        vendor = mac_ip_db.lookup_vendor_online(mac)
    return vendor


def sanitize_network_name(name):
    """แปลงชื่อเครือข่ายให้เป็นชื่อไฟล์ที่ปลอดภัย (คงตัวอักษรไทย/อังกฤษ/ตัวเลข/-/_)"""
    text = re.sub(r"\s+", "_", str(name or "").strip())
    text = re.sub(r"[^\w\-.]", "_", text, flags=re.UNICODE)
    text = re.sub(r"_+", "_", text).strip("._-")
    return text[:64]


def resolve_hosts_mac_vendors(hosts, online_oui=False):
    """จับคู่ MAC Address ของทุกโฮสต์เข้ากับฐานข้อมูล OUI/Vendor และ Device Type"""
    for h in hosts:
        mac = normalize_mac(h.get("mac", "N/A"))
        h["mac"] = mac
        mac_info = mac_ip_db.analyze_mac(mac)
        h["mac_oui"] = mac_info["oui"]
        h["mac_type"] = mac_info["address_type"]
        vendor = str(h.get("vendor") or "Unknown").strip() or "Unknown"
        if vendor == "Unknown" and mac != "N/A":
            vendor = _lookup_vendor(mac, online=online_oui)
        h["vendor"] = vendor
        dtype = str(h.get("device_type") or "").strip()
        port_nums = [p["port"] for p in _normalize_ports_list(h.get("open_ports"))]
        if not dtype or dtype == "❓ Unknown Device" or dtype.lower().startswith("device (") or dtype.lower().startswith("📦 device ("):
            if vendor != "Unknown":
                h["device_type"] = _detect_device_type(h.get("hostname", "N/A"), vendor, port_nums)
            elif not dtype:
                h["device_type"] = "❓ Unknown Device"
    return hosts


def _detect_device_type(hostname, vendor, open_ports=None):
    if ns is not None and hasattr(ns, "detect_device_type"):
        return ns.detect_device_type(hostname, vendor, open_ports)
    return f"📦 Device ({vendor})" if vendor and vendor != "Unknown" else "❓ Unknown Device"


def _detect_windows_version(ip_str):
    if ns is not None and hasattr(ns, "detect_windows_version"):
        return ns.detect_windows_version(ip_str)
    return "Windows"


def _get_local_ip():
    if ns is not None and hasattr(ns, "get_local_ip"):
        return ns.get_local_ip()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _get_hostname(ip_str):
    if ns is not None and hasattr(ns, "get_hostname"):
        return ns.get_hostname(ip_str)
    try:
        return socket.gethostbyaddr(ip_str)[0]
    except Exception:
        return "N/A"


def _get_mac_single(ip_str):
    if ns is not None and hasattr(ns, "get_mac_address"):
        return ns.get_mac_address(ip_str)
    return "N/A"


def _parse_single_target(target_input):
    if ns is not None and hasattr(ns, "parse_target"):
        return ns.parse_target(target_input)
    target_input = target_input.strip()
    if "/" in target_input:
        try:
            net = ipaddress.ip_network(target_input, strict=False)
            return [str(ip) for ip in net.hosts()]
        except ValueError:
            return []
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", target_input):
        return [target_input]
    return []


def normalize_mac(mac_str):
    """ปรับรูปแบบ MAC Address เป็น XX:XX:XX:XX:XX:XX ตัวพิมพ์ใหญ่ (รองรับ Cisco dot / hex ล้วน)"""
    mac = mac_ip_db.normalize_mac(mac_str)
    if mac in ("N/A", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return "N/A"
    return mac


def ip_sort_key(ip_str):
    """Key สำหรับเรียงลำดับ IPv4 ตามตัวเลข"""
    try:
        return tuple(int(p) for p in str(ip_str).split("."))
    except Exception:
        return (999, 999, 999, 999)


def get_subnet_24(ip_str):
    """คืนค่า /24 subnet string จาก IPv4"""
    parts = str(ip_str).split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "Unknown"


def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


def print_banner():
    print(f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║     🗺️  NE Scan — Network Topology Mapper & Scanner                  ║
║     สแกนอุปกรณ์และสร้างแผนผังเครือข่าย (ASCII · Interactive HTML)    ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝
{Colors.RESET}""")


# ─── Local Network & Gateway Discovery ──────────────────────────────

def _is_valid_public_ip(ip_str):
    """ตรวจสอบว่าเป็น IPv4/IPv6 Public IP จริง (ไม่ใช่ Private/Loopback/Link-Local/Multicast/Reserved)"""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


def get_public_ip_info(timeout=2.5, allow_http=False):
    """ดึงข้อมูล Public IP (WAN IP, ISP, Location) จากภายนอกแบบปลอดภัย (รองรับทั้งออนไลน์และออฟไลน์)"""
    headers = {"User-Agent": f"NE_Scan/{APP_VERSION}"}

    def _fetch(url):
        req = urllib.request.Request(url, headers=headers)
        kwargs = {"timeout": timeout}
        if url.lower().startswith("https://"):
            kwargs["context"] = ne_tls.create_ssl_context()
        with urllib.request.urlopen(req, **kwargs) as resp:
            return resp.read().decode("utf-8", errors="ignore").strip()

    # 1. ipinfo.io (HTTPS JSON)
    try:
        raw = _fetch(ne_sources.IPINFO_JSON_URL)
        data = json.loads(raw)
        ip = str(data.get("ip", "")).strip()
        if _is_valid_public_ip(ip):
            loc = ", ".join(filter(None, [data.get("city"), data.get("region"), data.get("country")]))
            return {
                "ip": ip,
                "isp": data.get("org") or None,
                "location": loc or None,
                "source": "ipinfo.io",
            }
    except Exception:
        pass

    # 2. ip-api.com (opt-in HTTP JSON fallback; disabled by default to avoid plaintext HTTP)
    if allow_http:
        try:
            raw = _fetch("http://ip-api.com/json/?fields=status,query,isp,org,as,city,country")
            data = json.loads(raw)
            if data.get("status") == "success":
                ip = str(data.get("query", "")).strip()
                if _is_valid_public_ip(ip):
                    isp = data.get("isp") or data.get("org") or data.get("as") or None
                    loc = ", ".join(filter(None, [data.get("city"), data.get("country")]))
                    return {
                        "ip": ip,
                        "isp": isp,
                        "location": loc or None,
                        "source": "ip-api.com",
                    }
        except Exception:
            pass

    # 3. api.ipify.org (HTTPS only)
    try:
        ip = _fetch(ne_sources.IPIFY_API_URL)
        if _is_valid_public_ip(ip):
            return {"ip": ip, "isp": None, "location": None, "source": "ipify.org"}
    except Exception:
        pass

    # 5. DNS fallback via OpenDNS resolver
    system = platform.system().lower()
    dns_cmds = (
        [["nslookup", "myip.opendns.com", "resolver1.opendns.com"]]
        if system == "windows"
        else [
            ["dig", "+short", "myip.opendns.com", "@resolver1.opendns.com"],
            ["nslookup", "myip.opendns.com", "resolver1.opendns.com"],
        ]
    )
    for cmd in dns_cmds:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
            for m in re.finditer(r"(\d{1,3}(?:\.\d{1,3}){3})", out):
                cand = m.group(1)
                if cand not in ("208.67.222.222", "208.67.220.220") and _is_valid_public_ip(cand):
                    return {"ip": cand, "isp": None, "location": None, "source": "opendns"}
        except Exception:
            pass

    return {"ip": None, "isp": None, "location": None, "source": None}


def get_local_network_info(detect_public_ip=False):
    """ดึงข้อมูลเครื่องปัจจุบัน: Local IP, Local MAC, Default Gateway, Interface, Subnet และ Public IP"""
    local_ip = _get_local_ip()
    gateway_ip = None
    interface = None
    local_mac = "N/A"
    system = platform.system().lower()

    try:
        if system == "darwin":
            out = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True, text=True, timeout=3
            ).stdout
            gw_m = re.search(r"gateway:\s+(\d{1,3}(?:\.\d{1,3}){3})", out)
            if_m = re.search(r"interface:\s+(\S+)", out)
            if gw_m:
                gateway_ip = gw_m.group(1)
            if if_m:
                interface = if_m.group(1)
            if interface:
                if_out = subprocess.run(
                    ["ifconfig", interface],
                    capture_output=True, text=True, timeout=3
                ).stdout
                mac_m = re.search(r"ether\s+([0-9a-fA-F:]{11,17})", if_out)
                if mac_m:
                    local_mac = normalize_mac(mac_m.group(1))

        elif system == "linux":
            out = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=3
            ).stdout
            gw_m = re.search(r"default\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})", out)
            if_m = re.search(r"dev\s+(\S+)", out)
            if gw_m:
                gateway_ip = gw_m.group(1)
            if if_m:
                interface = if_m.group(1)

            if not gateway_ip and os.path.exists("/proc/net/route"):
                with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[1:]:
                        cols = line.strip().split()
                        if len(cols) >= 3 and cols[1] == "00000000":
                            hex_gw = cols[2]
                            octets = [str(int(hex_gw[i:i + 2], 16)) for i in range(6, -1, -2)]
                            gateway_ip = ".".join(octets)
                            interface = interface or cols[0]
                            break

            if interface:
                link_out = subprocess.run(
                    ["ip", "link", "show", interface],
                    capture_output=True, text=True, timeout=3
                ).stdout
                mac_m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", link_out)
                if mac_m:
                    local_mac = normalize_mac(mac_m.group(1))

        elif system == "windows":
            ps_gw = (
                "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Sort-Object RouteMetric | Select-Object -First 1 -Property NextHop,InterfaceAlias | ConvertTo-Json"
            )
            out = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_gw],
                capture_output=True, text=True, timeout=5
            ).stdout.strip()
            if out:
                try:
                    info = json.loads(out)
                    if isinstance(info, list) and info:
                        info = info[0]
                    if isinstance(info, dict):
                        gateway_ip = info.get("NextHop") or None
                        interface = info.get("InterfaceAlias") or None
                except Exception:
                    pass

            if not gateway_ip:
                rt = subprocess.run(
                    ["route", "print", "0.0.0.0"],  # nosec B104
                    capture_output=True, text=True, timeout=4
                ).stdout
                m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})", rt)
                if m:
                    gateway_ip = m.group(1)

            if interface:
                ps_mac = "(Get-NetAdapter -Name $env:NE_IFACE -ErrorAction SilentlyContinue).MacAddress"
                mac_out = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_mac],
                    capture_output=True, text=True, timeout=4,
                    env={**os.environ, "NE_IFACE": str(interface)},
                ).stdout.strip()
                if mac_out:
                    local_mac = normalize_mac(mac_out.splitlines()[0])
    except Exception:
        pass

    subnet_cidr = get_subnet_24(local_ip) if local_ip != "127.0.0.1" else "192.168.1.0/24"
    pub = get_public_ip_info() if detect_public_ip else {"ip": None, "isp": None, "location": None}
    return {
        "local_ip": local_ip,
        "local_mac": local_mac,
        "gateway_ip": gateway_ip,
        "interface": interface or "N/A",
        "subnet_cidr": subnet_cidr,
        "public_ip": pub.get("ip"),
        "public_isp": pub.get("isp"),
        "public_location": pub.get("location"),
    }


def trace_upstream_hops(dest="8.8.8.8", max_hops=4, timeout=6):
    """ค้นหาเส้นทาง Upstream Hops (Traceroute แบบสั้น) เพื่อแสดงโครงสร้าง WAN"""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "500", dest]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "1", dest]

    hops = []
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = res.stdout or ""
        for line in output.splitlines():
            m = re.match(r"^\s*(\d+)\s+(.*)$", line)
            if not m:
                continue
            hop_num = int(m.group(1))
            rest = m.group(2)
            ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", rest)
            if not ip_m:
                continue
            hop_ip = ip_m.group(1)
            rtt_m = re.search(r"([\d\.]+)\s*ms", rest, re.IGNORECASE)
            rtt_ms = round(float(rtt_m.group(1)), 2) if rtt_m else None
            hops.append({"hop": hop_num, "ip": hop_ip, "rtt_ms": rtt_ms})
    except Exception:
        return []
    return hops


# ─── Multi-Stage Host Discovery & Probing ───────────────────────────

def ping_with_rtt(ip_str, timeout=1):
    """Ping ไปยัง host พร้อมดึงค่า RTT (ms) และ TTL ในคำสั่งเดียว"""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip_str]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip_str]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip_str]

    try:
        result = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 2
        )
        if result.returncode != 0:
            return False, None, None
        output = result.stdout.decode("utf-8", errors="ignore")
        rtt_ms = None
        rtt_m = re.search(r"time[=<]\s*([\d\.]+)\s*ms", output, re.IGNORECASE)
        if rtt_m:
            rtt_ms = round(float(rtt_m.group(1)), 2)
        ttl = None
        ttl_m = re.search(r"ttl[=\s](\d+)", output, re.IGNORECASE)
        if ttl_m:
            ttl = int(ttl_m.group(1))
        return True, rtt_ms, ttl
    except Exception:
        return False, None, None


def get_arp_table():
    """อ่านตาราง ARP ของระบบครั้งเดียว คืน dict {ip: mac}"""
    arp_map = {}
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            mac_m = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
            if ip_m and mac_m:
                ip = ip_m.group(1)
                mac = normalize_mac(mac_m.group(0))
                if mac != "N/A":
                    arp_map[ip] = mac
    except Exception:
        pass
    return arp_map


def probe_key_ports(ip_str, ports=None, timeout=0.25):
    """สแกน TCP พอร์ตสำคัญแบบเร็วเพื่อช่วยระบุบทบาทอุปกรณ์และบริการ"""
    port_list = list(ports) if ports is not None else sorted(KEY_PORTS.keys())
    open_ports = []

    def _check(p):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip_str, p)) == 0:
                    return p
        except Exception:
            pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(port_list))) as ex:
        for res in ex.map(_check, port_list):
            if res is not None:
                open_ports.append({
                    "port": res,
                    "service": KEY_PORTS.get(res, "Unknown"),
                    "risky": res in RISKY_PORTS,
                })

    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def _os_from_ttl(ip_str, ttl):
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return _detect_windows_version(ip_str)
    if ttl <= 255:
        return "Network Device"
    return "Unknown"


def scan_host_for_map(ip_str, scan_ports=True):
    """สแกน host 1 เครื่องแบบ 3 ชั้น (Ping+RTT+TTL → TCP Fallback → ARP)"""
    online, rtt_ms, ttl = ping_with_rtt(ip_str, timeout=1)

    if not online:
        for p in FALLBACK_PROBE_PORTS:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.2)
                    if s.connect_ex((ip_str, p)) == 0:
                        online = True
                        break
            except Exception:
                pass

    mac = _get_mac_single(ip_str)
    mac = normalize_mac(mac)

    if not online and mac != "N/A":
        online = True

    if not online:
        return None

    hostname = _get_hostname(ip_str)
    vendor = _lookup_vendor(mac)
    open_ports = probe_key_ports(ip_str) if scan_ports else []
    port_nums = [p["port"] for p in open_ports]

    os_guess = _os_from_ttl(ip_str, ttl)
    if os_guess == "Unknown":
        if 445 in port_nums or 3389 in port_nums:
            os_guess = _detect_windows_version(ip_str)
        elif 8291 in port_nums:
            os_guess = "RouterOS"
        elif 554 in port_nums or 8000 in port_nums or 37777 in port_nums:
            os_guess = "Embedded Linux (Camera)"

    device_type = _detect_device_type(hostname, vendor, port_nums)

    return {
        "ip": ip_str,
        "mac": mac,
        "hostname": hostname,
        "vendor": vendor,
        "device_type": device_type,
        "os": os_guess,
        "rtt_ms": rtt_ms,
        "ttl": ttl,
        "open_ports": open_ports,
        "status": "Online",
    }


# ─── Role Classification ────────────────────────────────────────────

def _normalize_ports_list(raw_ports):
    """แปลง open_ports จากรูปแบบ int list หรือ dict list ให้เป็นมาตรฐาน"""
    normalized = []
    if not raw_ports:
        return normalized
    for item in raw_ports:
        if isinstance(item, dict) and "port" in item:
            p = int(item["port"])
            normalized.append({
                "port": p,
                "service": item.get("service") or KEY_PORTS.get(p, "Unknown"),
                "risky": bool(item.get("risky", p in RISKY_PORTS)),
            })
        elif isinstance(item, (int, str)) and str(item).isdigit():
            p = int(item)
            normalized.append({
                "port": p,
                "service": KEY_PORTS.get(p, "Unknown"),
                "risky": p in RISKY_PORTS,
            })
    normalized.sort(key=lambda x: x["port"])
    return normalized


def classify_role(host, gateway_ip=None, local_ip=None):
    """จัดหมวดหมู่บทบาทอุปกรณ์ในแผนผังเครือข่าย คืน (role, label, icon)"""
    ip = str(host.get("ip", "")).strip()
    vendor = str(host.get("vendor", "") or "").lower()
    hostname = str(host.get("hostname", "") or "").lower()
    if hostname == "n/a":
        hostname = ""
    dtype = str(host.get("device_type", "") or "").lower()
    os_name = str(host.get("os", "") or "").lower()
    ports = {p["port"] for p in _normalize_ports_list(host.get("open_ports"))}

    firewall_vendors = (
        "fortinet", "palo alto", "sophos", "checkpoint", "watchguard", "pfsense", "opnsense"
    )
    net_vendors = (
        "cisco", "mikrotik", "ubiquiti", "meraki", "tp-link", "d-link", "netgear",
        "aruba", "juniper", "zyxel", "ruijie", "linksys", "ruckus", "extreme", "brocade",
    )
    cam_vendors = (
        "hikvision", "hilook", "ezviz", "dahua", "axis", "uniview",
        "reolink", "amcrest", "haiyingzhilian", "vivotek", "hanwha", "bosch",
    )
    server_vendors = (
        "dell", "ibm", "supermicro", "vmware", "virtualbox", "qemu", "kvm",
        "xen", "docker", "synology", "qnap", "oracle", "sun", "hewlett",
    )
    printer_vendors = ("epson", "canon", "brother", "samsung print", "xerox", "ricoh", "kyocera", "zebra")
    mobile_vendors = ("samsung", "xiaomi", "huawei", "oppo", "oneplus", "vivo", "realme", "raspberry")

    # 1. Explicit Gateway
    if gateway_ip and ip == gateway_ip:
        return "gateway", ROLE_META["gateway"]["label"], ROLE_META["gateway"]["icon"]

    # 2. Firewall / Gateway vendor on .1 / .254 or explicit gateway keyword
    last_octet = ip.split(".")[-1] if "." in ip else ""
    if any(k in vendor for k in firewall_vendors):
        if last_octet in ("1", "254") or not gateway_ip:
            return "gateway", ROLE_META["gateway"]["label"], ROLE_META["gateway"]["icon"]
        return "network", ROLE_META["network"]["label"], ROLE_META["network"]["icon"]

    if any(k in hostname for k in ("gateway", "gw-", "gw.", "firewall", "fw-", "fortigate")):
        if last_octet in ("1", "254"):
            return "gateway", ROLE_META["gateway"]["label"], ROLE_META["gateway"]["icon"]
        return "network", ROLE_META["network"]["label"], ROLE_META["network"]["icon"]

    # 3. IP Camera / NVR / DVR
    if (
        any(k in vendor for k in cam_vendors)
        or any(k in dtype for k in ("camera", "ipcam", "nvr", "dvr", "cctv"))
        or any(k in hostname for k in ("ipcam", "camera", "nvr", "dvr", "hik", "dahua", "cam-"))
        or bool(ports & {554, 8000, 37777})
    ):
        return "camera", ROLE_META["camera"]["label"], ROLE_META["camera"]["icon"]

    # 4. Network Infrastructure (Router / Switch / AP)
    if (
        any(k in vendor for k in net_vendors)
        or any(k in dtype for k in ("router", "switch", "gateway", "firewall", "access point"))
        or any(k in hostname for k in ("router", "switch", "sw-", "sw.", "ap-", "ap.", "wifi", "mikrotik", "unifi"))
        or 8291 in ports
        or "network device" in os_name
        or "routeros" in os_name
    ):
        if last_octet in ("1", "254") and not gateway_ip:
            return "gateway", ROLE_META["gateway"]["label"], ROLE_META["gateway"]["icon"]
        return "network", ROLE_META["network"]["label"], ROLE_META["network"]["icon"]

    # 5. Printer
    if (
        any(k in vendor for k in printer_vendors)
        or "printer" in dtype
        or any(k in hostname for k in ("printer", "print", "prn", "epson", "canon", "brother"))
        or bool(ports & {515, 631, 9100})
    ):
        return "printer", ROLE_META["printer"]["label"], ROLE_META["printer"]["icon"]

    # 6. Server / NAS / VM / Docker
    if (
        any(k in vendor for k in server_vendors)
        or any(k in dtype for k in ("server", "virtual machine", "docker", "nas"))
        or any(k in hostname for k in ("server", "srv", "nas", "storage", "esxi", "vcenter", "dc-", "ad-", "proxmox"))
        or bool(ports & {1433, 3306, 5432, 6379, 9200, 27017})
        or "server" in os_name
    ):
        return "server", ROLE_META["server"]["label"], ROLE_META["server"]["icon"]

    # 7. Mobile / IoT
    if (
        any(k in vendor for k in mobile_vendors)
        or any(k in dtype for k in ("mobile", "iot", "raspberry"))
        or any(k in hostname for k in ("iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "esp-", "tuya"))
    ):
        return "mobile", ROLE_META["mobile"]["label"], ROLE_META["mobile"]["icon"]

    # 8. Workstation / PC / Mac
    if (
        any(k in vendor for k in ("apple", "intel", "realtek", "asus", "asustek", "microsoft", "lenovo", "acer", "hp"))
        or any(k in dtype for k in ("pc", "laptop", "mac", "apple", "workstation"))
        or "windows" in os_name
        or bool(ports & {445, 3389, 5900})
        or (local_ip and ip == local_ip)
    ):
        return "workstation", ROLE_META["workstation"]["label"], ROLE_META["workstation"]["icon"]

    return "unknown", ROLE_META["unknown"]["label"], ROLE_META["unknown"]["icon"]


# ─── Load Existing Scan Files (CSV / JSON) ──────────────────────────

def load_hosts_from_file(filepath, online_oui=False):
    """โหลดข้อมูลโฮสต์จากไฟล์ CSV หรือ JSON ของ NE_Scan และค้นหา MAC Vendor ให้ครบถ้วน"""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"ไม่พบไฟล์: {filepath}")

    ext = os.path.splitext(filepath)[1].lower()
    hosts = []
    extra_meta = {"source": os.path.basename(filepath)}

    if ext == ".csv":
        with open(filepath, "r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ip = (row.get("IP Address") or row.get("ip") or row.get("IP") or "").strip()
                if not ip or not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
                    continue
                mac = normalize_mac(row.get("MAC Address") or row.get("mac") or "N/A")
                hostname = (row.get("Hostname") or row.get("hostname") or "N/A").strip() or "N/A"
                vendor = (row.get("Vendor") or row.get("vendor") or "Unknown").strip() or "Unknown"
                dtype = (row.get("Device Type") or row.get("device_type") or "").strip()
                os_val = (row.get("OS") or row.get("os") or "Unknown").strip() or "Unknown"
                hosts.append({
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname,
                    "vendor": vendor,
                    "device_type": dtype,
                    "os": os_val,
                    "rtt_ms": None,
                    "open_ports": [],
                    "status": (row.get("Status") or row.get("status") or "Online").strip(),
                })
        resolve_hosts_mac_vendors(hosts, online_oui=online_oui)
        return hosts, extra_meta, None

    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Existing Topology JSON (enrich MAC vendors on non-virtual nodes)
    if isinstance(data, dict) and (data.get("type") == "topology" or ("nodes" in data and "edges" in data)):
        real_nodes = [n for n in data.get("nodes", []) if not n.get("is_virtual")]
        resolve_hosts_mac_vendors(real_nodes, online_oui=online_oui)
        return None, extra_meta, data

    # 2. subnet_scan_*.json ({subnet, scan_time, results: [...]})
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        if data.get("subnet"):
            extra_meta["targets"] = [data["subnet"]]
        if data.get("scan_time"):
            extra_meta["scan_time"] = data["scan_time"]
        raw_list = data["results"]

    # 3. network_scanner.py list JSON
    elif isinstance(data, list):
        raw_list = data

    # 4. monitor_baseline.json ({ip: {mac, hostname, os, ...}})
    elif isinstance(data, dict):
        raw_list = []
        for k, v in data.items():
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", str(k)) and isinstance(v, dict):
                entry = dict(v)
                entry["ip"] = k
                raw_list.append(entry)
    else:
        raw_list = []

    for item in raw_list:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip", "")).strip()
        if not ip or not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
            continue
        mac = normalize_mac(item.get("mac", "N/A"))
        hostname = str(item.get("hostname", "N/A") or "N/A").strip()
        vendor = str(item.get("vendor", "Unknown") or "Unknown").strip()
        open_ports = _normalize_ports_list(item.get("open_ports"))
        dtype = str(item.get("device_type", "") or "").strip()
        hosts.append({
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "vendor": vendor,
            "device_type": dtype,
            "os": str(item.get("os", "Unknown") or "Unknown").strip(),
            "rtt_ms": item.get("rtt_ms"),
            "open_ports": open_ports,
            "status": item.get("status", "Online"),
        })

    resolve_hosts_mac_vendors(hosts, online_oui=online_oui)
    return hosts, extra_meta, None


# ─── Topology Graph Builder ─────────────────────────────────────────

def build_topology_data(hosts, meta=None, upstream_hops=None):
    """สร้างโครงสร้างข้อมูล Network Topology (nodes, edges, summary, meta)"""
    meta = dict(meta or {})
    upstream_hops = list(upstream_hops or [])

    local_ip = meta.get("local_ip")
    gateway_ip = meta.get("gateway_ip")
    public_ip = meta.get("public_ip")
    if public_ip in (None, "", "N/A"):
        public_ip = None
    public_isp = meta.get("public_isp")
    if public_isp in (None, "", "N/A"):
        public_isp = None
    public_location = meta.get("public_location")
    if public_location in (None, "", "N/A"):
        public_location = None

    host_by_ip = {}
    for h in hosts:
        ip = str(h.get("ip", "")).strip()
        if not ip:
            continue
        host_by_ip[ip] = dict(h)

    sorted_ips = sorted(host_by_ip.keys(), key=ip_sort_key)
    subnets = sorted({get_subnet_24(ip) for ip in sorted_ips}, key=lambda s: ip_sort_key(s.split("/")[0]))

    # Infer gateway if loaded from another subnet file
    if gateway_ip and subnets and get_subnet_24(gateway_ip) not in subnets and meta.get("source"):
        gateway_ip = None

    if not gateway_ip and sorted_ips:
        for ip in sorted_ips:
            last = ip.split(".")[-1]
            if last in ("1", "254"):
                role_guess, _, _ = classify_role(host_by_ip[ip], gateway_ip=None, local_ip=local_ip)
                if role_guess in ("gateway", "network"):
                    gateway_ip = ip
                    break
        if not gateway_ip:
            for ip in sorted_ips:
                if ip.endswith(".1"):
                    gateway_ip = ip
                    break
        if not gateway_ip:
            for ip in sorted_ips:
                role_guess, _, _ = classify_role(host_by_ip[ip], gateway_ip=None, local_ip=local_ip)
                if role_guess in ("gateway", "network"):
                    gateway_ip = ip
                    break

    nodes = []
    edges = []

    internet_id = "wan_internet"
    nodes.append({
        "id": internet_id,
        "ip": public_ip or "Internet / WAN",
        "mac": "-",
        "hostname": public_location or "External Network",
        "vendor": public_isp or "WAN",
        "os": "-",
        "device_type": "☁️ Public WAN / Internet" if public_ip else "☁️ Internet / WAN",
        "role": "wan",
        "role_label": "Public IP / WAN" if public_ip else "Internet / WAN",
        "icon": "☁️",
        "subnet": "WAN",
        "rtt_ms": None,
        "open_ports": [],
        "risky_ports": [],
        "is_local": False,
        "is_gateway": False,
        "is_virtual": True,
        "status": "Online",
    })

    gw_node_id = None
    if gateway_ip:
        gw_node_id = f"host_{gateway_ip.replace('.', '_')}"
    elif subnets:
        primary_base = ".".join(subnets[0].split(".")[:3])
        gateway_ip = f"{primary_base}.1"
        gw_node_id = f"host_{gateway_ip.replace('.', '_')}"

    prev_id = internet_id
    filtered_hops = [h for h in upstream_hops if h.get("ip") and h.get("ip") != gateway_ip]
    for hop in reversed(filtered_hops):
        hop_id = f"hop_{hop['hop']}_{hop['ip'].replace('.', '_')}"
        nodes.append({
            "id": hop_id,
            "ip": hop["ip"],
            "mac": "-",
            "hostname": f"Upstream Hop #{hop['hop']}",
            "vendor": "ISP / Upstream Router",
            "os": "Network Device",
            "device_type": "🛰️ Upstream Router",
            "role": "upstream",
            "role_label": "Upstream Hop",
            "icon": "🛰️",
            "subnet": "WAN",
            "rtt_ms": hop.get("rtt_ms"),
            "open_ports": [],
            "risky_ports": [],
            "is_local": False,
            "is_gateway": False,
            "is_virtual": True,
            "status": "Online",
        })
        edges.append({"source": prev_id, "target": hop_id, "kind": "wan"})
        prev_id = hop_id

    if gateway_ip and gateway_ip not in host_by_ip:
        nodes.append({
            "id": gw_node_id,
            "ip": gateway_ip,
            "mac": "N/A",
            "hostname": "Default Gateway",
            "vendor": "Gateway",
            "os": "Network Device",
            "device_type": "🌐 Default Gateway",
            "role": "gateway",
            "role_label": ROLE_META["gateway"]["label"],
            "icon": ROLE_META["gateway"]["icon"],
            "subnet": get_subnet_24(gateway_ip),
            "rtt_ms": None,
            "open_ports": [],
            "risky_ports": [],
            "is_local": False,
            "is_gateway": True,
            "is_virtual": True,
            "status": "Inferred",
        })

    if gw_node_id:
        edges.append({"source": prev_id, "target": gw_node_id, "kind": "uplink"})

    by_role = collections.Counter()
    by_vendor = collections.Counter()
    by_os = collections.Counter()
    risky_host_count = 0
    total_open_ports = 0
    mac_total_count = 0
    mac_resolved_count = 0
    mac_unknown_count = 0

    for ip in sorted_ips:
        h = host_by_ip[ip]
        open_ports = _normalize_ports_list(h.get("open_ports"))
        risky_ports = [p for p in open_ports if p["risky"]]
        is_local = bool(local_ip and ip == local_ip)
        is_gw = bool(gateway_ip and ip == gateway_ip)

        mac = normalize_mac(h.get("mac", "N/A"))
        mac_info = mac_ip_db.analyze_mac(mac)
        vendor = str(h.get("vendor") or "Unknown").strip() or "Unknown"
        if vendor == "Unknown" and mac != "N/A":
            vendor = _lookup_vendor(mac)

        enriched = dict(h)
        enriched["mac"] = mac
        enriched["vendor"] = vendor
        role, role_label, icon = classify_role(enriched, gateway_ip=gateway_ip, local_ip=local_ip)
        if is_gw:
            role = "gateway"
            role_label = ROLE_META["gateway"]["label"]
            icon = ROLE_META["gateway"]["icon"]

        os_name = str(h.get("os") or "Unknown")
        subnet = get_subnet_24(ip)
        node_id = f"host_{ip.replace('.', '_')}"
        dtype_val = str(h.get("device_type") or "").strip()
        if not dtype_val or dtype_val == "❓ Unknown Device":
            dtype_val = _detect_device_type(h.get("hostname", "N/A"), vendor, [p["port"] for p in open_ports]) if vendor != "Unknown" else f"{icon} {role_label}"

        if mac != "N/A":
            mac_total_count += 1
            if vendor != "Unknown":
                mac_resolved_count += 1
            else:
                mac_unknown_count += 1

        node = {
            "id": node_id,
            "ip": ip,
            "mac": mac,
            "mac_oui": h.get("mac_oui") or mac_info["oui"],
            "mac_type": h.get("mac_type") or mac_info["address_type"],
            "hostname": str(h.get("hostname") or "N/A"),
            "vendor": vendor,
            "os": os_name,
            "device_type": dtype_val,
            "role": role,
            "role_label": role_label,
            "icon": icon,
            "subnet": subnet,
            "rtt_ms": h.get("rtt_ms"),
            "open_ports": open_ports,
            "risky_ports": risky_ports,
            "is_local": is_local,
            "is_gateway": is_gw,
            "is_virtual": False,
            "status": str(h.get("status") or "Online"),
        }
        nodes.append(node)

        by_role[role] += 1
        by_vendor[vendor] += 1
        by_os[os_name] += 1
        total_open_ports += len(open_ports)
        if risky_ports:
            risky_host_count += 1

        if not is_gw and gw_node_id:
            edges.append({"source": gw_node_id, "target": node_id, "kind": "lan"})

    meta_out = {
        "network_name": str(meta.get("network_name") or "").strip(),
        "scan_time": meta.get("scan_time") or datetime.now().isoformat(),
        "targets": meta.get("targets") or subnets,
        "subnets": subnets,
        "local_ip": local_ip or "N/A",
        "local_mac": meta.get("local_mac") or "N/A",
        "gateway_ip": gateway_ip or "N/A",
        "public_ip": public_ip or "N/A",
        "public_isp": public_isp or "N/A",
        "public_location": public_location or "N/A",
        "interface": meta.get("interface") or "N/A",
        "duration_seconds": round(float(meta.get("duration_seconds", 0.0)), 2),
        "source": meta.get("source") or "Live Network Scan",
    }

    summary = {
        "total_devices": len(sorted_ips),
        "subnet_count": len(subnets),
        "subnets": subnets,
        "by_role": dict(by_role),
        "by_vendor": dict(by_vendor.most_common(15)),
        "by_os": dict(by_os),
        "risky_host_count": risky_host_count,
        "total_open_ports": total_open_ports,
        "mac_total_count": mac_total_count,
        "mac_resolved_count": mac_resolved_count,
        "mac_unknown_count": mac_unknown_count,
    }

    return {
        "type": "topology",
        "version": "1.0",
        "meta": meta_out,
        "upstream_hops": upstream_hops,
        "nodes": nodes,
        "edges": edges,
        "summary": summary,
    }


# ─── Scan Orchestrator ──────────────────────────────────────────────

def scan_targets_for_map(
    target_specs,
    scan_ports=True,
    max_threads=100,
    trace=False,
    detect_public_ip=True,
    network_name="",
    online_oui=False,
):
    """สแกนเป้าหมาย 1 หรือหลาย Subnet แล้วคืนข้อมูล Topology พร้อมใช้งาน"""
    net_info = get_local_network_info(detect_public_ip=detect_public_ip)

    if isinstance(target_specs, str):
        raw_parts = [p.strip() for p in target_specs.split(",") if p.strip()]
    else:
        raw_parts = [str(p).strip() for p in target_specs if str(p).strip()]

    target_ips = []
    seen = set()
    for part in raw_parts:
        for ip in _parse_single_target(part):
            if ip not in seen:
                seen.add(ip)
                target_ips.append(ip)

    if not target_ips:
        print(f"  {Colors.RED}❌ ไม่พบ IP เป้าหมายที่ถูกต้อง{Colors.RESET}")
        return None

    total = len(target_ips)
    print(f"\n{Colors.CYAN}{Colors.BOLD}  🔍 กำลังสแกน {total} hosts เพื่อสร้างแผนผัง Network...{Colors.RESET}")
    print(f"  {Colors.DIM}Targets : {', '.join(raw_parts)}")
    print(f"  Gateway : {net_info['gateway_ip'] or 'Auto-detect'}  |  "
          f"Local IP: {net_info['local_ip']}  |  Port Probe: {'ON' if scan_ports else 'OFF'}{Colors.RESET}")
    if detect_public_ip:
        if net_info.get("public_ip"):
            isp_s = f" ({net_info['public_isp']})" if net_info.get("public_isp") else ""
            print(f"  {Colors.DIM}Public IP: {net_info['public_ip']}{isp_s}{Colors.RESET}")
        else:
            print(f"  {Colors.DIM}Public IP: Offline / N/A{Colors.RESET}")
    print()

    start_time = time.time()
    discovered = []
    scanned = 0

    worker_count = max(1, min(max_threads, total))
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
        future_map = {executor.submit(scan_host_for_map, ip, scan_ports): ip for ip in target_ips}
        for future in concurrent.futures.as_completed(future_map):
            scanned += 1
            res = future.result()
            if res:
                discovered.append(res)
                rtt_str = f"{res['rtt_ms']}ms" if res.get("rtt_ms") is not None else "-"
                ports_cnt = len(res.get("open_ports", []))
                port_badge = f" {Colors.CYAN}[{ports_cnt} ports]{Colors.RESET}" if ports_cnt else ""
                print(
                    f"  {Colors.GREEN}✓{Colors.RESET} [{scanned}/{total}] "
                    f"{Colors.GREEN}{res['ip']:<15}{Colors.RESET} "
                    f"{Colors.YELLOW}{res['mac']:<17}{Colors.RESET} "
                    f"{Colors.DIM}{rtt_str:<8}{Colors.RESET} "
                    f"{res['device_type']}{port_badge}"
                )
            elif total >= 20 and scanned % max(1, total // 10) == 0:
                pct = int((scanned / total) * 100)
                print(f"  {Colors.DIM}  [{scanned}/{total}] ({pct}%) scanning...{Colors.RESET}")

    arp_table = get_arp_table()
    for host in discovered:
        ip = host["ip"]
        if host["mac"] == "N/A":
            if ip == net_info["local_ip"] and net_info["local_mac"] != "N/A":
                host["mac"] = net_info["local_mac"]
            elif ip in arp_table:
                host["mac"] = arp_table[ip]
    resolve_hosts_mac_vendors(discovered, online_oui=online_oui)

    upstream_hops = []
    if trace:
        print(f"\n  {Colors.CYAN}🛰️  กำลังตรวจสอบเส้นทาง Upstream (Traceroute)...{Colors.RESET}")
        upstream_hops = trace_upstream_hops()
        if upstream_hops:
            print(f"  {Colors.GREEN}✓ พบ {len(upstream_hops)} upstream hops{Colors.RESET}")
        else:
            print(f"  {Colors.DIM}  ไม่พบข้อมูล traceroute (อาจไม่มีอินเทอร์เน็ตหรือไม่มีคำสั่ง traceroute){Colors.RESET}")

    elapsed = time.time() - start_time
    print(f"\n  {Colors.GREEN}✅ สแกนเสร็จสิ้นใน {elapsed:.1f}s — พบ {len(discovered)}/{total} อุปกรณ์ออนไลน์{Colors.RESET}")

    meta = {
        "network_name": str(network_name or "").strip(),
        "scan_time": datetime.now().isoformat(),
        "targets": raw_parts,
        "local_ip": net_info["local_ip"],
        "local_mac": net_info["local_mac"],
        "gateway_ip": net_info["gateway_ip"],
        "public_ip": net_info.get("public_ip"),
        "public_isp": net_info.get("public_isp"),
        "public_location": net_info.get("public_location"),
        "interface": net_info["interface"],
        "duration_seconds": elapsed,
        "source": "Live Network Scan",
    }
    return build_topology_data(discovered, meta=meta, upstream_hops=upstream_hops)


# ─── Terminal ASCII / Unicode Tree Renderer ─────────────────────────

def print_ascii_topology(topo):
    """แสดงแผนผัง Network Topology แบบ Unicode Tree บน Terminal"""
    meta = topo.get("meta", {})
    nodes = topo.get("nodes", [])
    summary = topo.get("summary", {})
    upstream = [n for n in nodes if n.get("role") == "upstream"]
    gw_nodes = [n for n in nodes if n.get("is_gateway")]
    device_nodes = [n for n in nodes if not n.get("is_virtual") and not n.get("is_gateway")]

    print(f"\n{Colors.CYAN}{Colors.BOLD}{'═' * 76}{Colors.RESET}")
    print(f"  {Colors.CYAN}{Colors.BOLD}🗺️  NETWORK TOPOLOGY MAP{Colors.RESET}  "
          f"{Colors.DIM}({summary.get('total_devices', 0)} devices · "
          f"{summary.get('subnet_count', 0)} subnet(s) · {meta.get('source', '')}){Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{'═' * 76}{Colors.RESET}\n")

    pub_ip = meta.get("public_ip")
    if pub_ip and pub_ip != "N/A":
        extras = [v for v in (meta.get("public_isp"), meta.get("public_location")) if v and v != "N/A"]
        extra_str = f" {Colors.DIM}({' · '.join(extras)}){Colors.RESET}" if extras else ""
        print(f"  {Colors.BLUE}{Colors.BOLD}☁️  Internet / WAN{Colors.RESET} — Public IP: {Colors.CYAN}{Colors.BOLD}{pub_ip}{Colors.RESET}{extra_str}")
    else:
        print(f"  {Colors.BLUE}{Colors.BOLD}☁️  Internet / WAN{Colors.RESET}")

    indent = "  "
    for hop in upstream:
        rtt_s = f" {Colors.DIM}({hop['rtt_ms']}ms){Colors.RESET}" if hop.get("rtt_ms") is not None else ""
        print(f"{indent}└─ {Colors.MAGENTA}🛰️  {hop['ip']}{Colors.RESET} {Colors.DIM}[{hop['hostname']}]{Colors.RESET}{rtt_s}")
        indent += "   "

    if gw_nodes:
        gw = gw_nodes[0]
        gw_mac = f" [{gw['mac']}]" if gw.get("mac") and gw["mac"] != "N/A" else ""
        gw_vend = f" ({gw['vendor']})" if gw.get("vendor") and gw["vendor"] != "Unknown" else ""
        gw_rtt = f" {gw['rtt_ms']}ms" if gw.get("rtt_ms") is not None else ""
        gw_tag = f" {Colors.DIM}(Inferred){Colors.RESET}" if gw.get("is_virtual") else ""
        gw_ports = _format_ports_cli(gw.get("open_ports", []))
        print(
            f"{indent}└─ {Colors.CYAN}{Colors.BOLD}🌐 Gateway: {gw['ip']}{Colors.RESET}"
            f"{Colors.YELLOW}{gw_mac}{Colors.RESET}{Colors.BOLD}{gw_vend}{Colors.RESET}"
            f"{Colors.DIM}{gw_rtt}{Colors.RESET}{gw_tag}{gw_ports}"
        )
    base_indent = indent + "   "

    by_subnet = collections.defaultdict(list)
    for n in device_nodes:
        by_subnet[n.get("subnet", "Unknown")].append(n)

    subnets = sorted(by_subnet.keys(), key=lambda s: ip_sort_key(s.split("/")[0]))
    multi_subnet = len(subnets) > 1

    for s_idx, subnet in enumerate(subnets):
        s_is_last = (s_idx == len(subnets) - 1)
        s_devices = by_subnet[subnet]

        if multi_subnet:
            s_branch = "└─" if s_is_last else "├─"
            print(f"{base_indent}{s_branch} {Colors.BOLD}{Colors.BLUE}📂 Subnet {subnet}{Colors.RESET} {Colors.DIM}({len(s_devices)} hosts){Colors.RESET}")
            role_indent = base_indent + ("   " if s_is_last else "│  ")
        else:
            role_indent = base_indent

        by_role = collections.defaultdict(list)
        for d in s_devices:
            by_role[d.get("role", "unknown")].append(d)

        ordered_roles = sorted(by_role.keys(), key=lambda r: ROLE_META.get(r, {}).get("order", 99))
        for r_idx, role in enumerate(ordered_roles):
            r_is_last = (r_idx == len(ordered_roles) - 1)
            r_branch = "└──" if r_is_last else "├──"
            r_meta = ROLE_META.get(role, ROLE_META["unknown"])
            r_hosts = sorted(by_role[role], key=lambda x: ip_sort_key(x["ip"]))

            print(
                f"{role_indent}{r_branch} {Colors.BOLD}{r_meta['icon']} {r_meta['label']}{Colors.RESET} "
                f"{Colors.DIM}({len(r_hosts)}){Colors.RESET}"
            )
            child_indent = role_indent + ("    " if r_is_last else "│   ")

            for h_idx, h in enumerate(r_hosts):
                h_branch = "└─" if h_idx == len(r_hosts) - 1 else "├─"
                ip_col = f"{Colors.GREEN}{h['ip']:<15}{Colors.RESET}"
                mac_col = f"{Colors.YELLOW}{h['mac']:<17}{Colors.RESET}" if h["mac"] != "N/A" else f"{Colors.DIM}{'N/A':<17}{Colors.RESET}"
                vend_short = (h["vendor"] if h["vendor"] != "Unknown" else "-")[:16]
                vend_col = f"{Colors.CYAN}{vend_short:<16}{Colors.RESET}"
                host_short = (h["hostname"] if h["hostname"] != "N/A" else h.get("os", "-"))[:18]
                host_col = f"{Colors.DIM}{host_short:<18}{Colors.RESET}"
                rtt_col = f" {Colors.DIM}{h['rtt_ms']}ms{Colors.RESET}" if h.get("rtt_ms") is not None else ""
                local_badge = f" {Colors.YELLOW}{Colors.BOLD}★ THIS MACHINE{Colors.RESET}" if h.get("is_local") else ""
                sw_badge = (
                    f" {Colors.BLUE}[{h.get('if_name') or h.get('switch_port')}/V{h.get('vlan', '?')}]{Colors.RESET}"
                    if (h.get("switch_port") or h.get("vlan"))
                    else ""
                )
                ports_col = _format_ports_cli(h.get("open_ports", []))
                print(f"{child_indent}{h_branch} {ip_col} {mac_col} {vend_col} {host_col}{rtt_col}{sw_badge}{ports_col}{local_badge}")

    print(f"\n{Colors.CYAN}{'─' * 76}{Colors.RESET}")
    role_parts = []
    for r_key, r_info in sorted(ROLE_META.items(), key=lambda kv: kv[1]["order"]):
        cnt = summary.get("by_role", {}).get(r_key, 0)
        if cnt:
            role_parts.append(f"{r_info['icon']} {r_info['label']}: {Colors.BOLD}{cnt}{Colors.RESET}")
    if role_parts:
        print(f"  {Colors.BOLD}สรุปประเภทอุปกรณ์:{Colors.RESET} " + "  |  ".join(role_parts))

    top_vendors = list(summary.get("by_vendor", {}).items())[:6]
    if top_vendors:
        v_str = ", ".join(f"{v} ({c})" for v, c in top_vendors)
        print(f"  {Colors.BOLD}Top Vendors     :{Colors.RESET} {Colors.DIM}{v_str}{Colors.RESET}")

    risky_items = []
    for n in nodes:
        if n.get("risky_ports"):
            p_txt = ", ".join(f"{p['port']}/{p['service']}" for p in n["risky_ports"])
            risky_items.append(f"{n['ip']} → {p_txt}")
    if risky_items:
        print(f"  {Colors.RED}{Colors.BOLD}⚠️  Risky Ports  :{Colors.RESET} พบ {len(risky_items)} เครื่องเปิดพอร์ตที่ควรตรวจสอบ")
        for item in risky_items[:8]:
            print(f"     {Colors.RED}• {item}{Colors.RESET}")
        if len(risky_items) > 8:
            print(f"     {Colors.DIM}... และอีก {len(risky_items) - 8} เครื่อง{Colors.RESET}")
    print(f"{Colors.CYAN}{'─' * 76}{Colors.RESET}\n")


def _format_ports_cli(open_ports):
    if not open_ports:
        return ""
    parts = []
    for p in open_ports[:6]:
        if p.get("risky"):
            parts.append(f"{Colors.RED}{p['port']}{Colors.RESET}")
        else:
            parts.append(f"{Colors.CYAN}{p['port']}{Colors.RESET}")
    suffix = f"+{len(open_ports) - 6}" if len(open_ports) > 6 else ""
    return f" [{','.join(parts)}{suffix}]"


# ─── Mermaid Diagram Exporter ───────────────────────────────────────

def _mmd_safe_label(text):
    return str(text or "").replace('"', "'").replace("\n", " ").strip()


def generate_mermaid(topo):
    """สร้างโค้ด Mermaid Flowchart (graph TD) จากข้อมูล Topology"""
    nodes = topo.get("nodes", [])
    wan_nodes = [n for n in nodes if n.get("role") == "wan"]
    gw_nodes = [n for n in nodes if n.get("is_gateway")]
    upstream = [n for n in nodes if n.get("role") == "upstream"]
    devices = [n for n in nodes if not n.get("is_virtual") and not n.get("is_gateway")]

    wan_label = "☁️ Internet / WAN"
    if wan_nodes:
        wn = wan_nodes[0]
        if wn.get("ip") and wn["ip"] != "Internet / WAN":
            vend = f" ({wn['vendor']})" if wn.get("vendor") and wn["vendor"] != "WAN" else ""
            wan_label = _mmd_safe_label(f"☁️ WAN: {wn['ip']}{vend}")

    lines = [
        "graph TD",
        f'    wan_internet(("{wan_label}"))',
    ]

    prev_id = "wan_internet"
    for hop in upstream:
        hid = hop["id"]
        lbl = _mmd_safe_label(f"🛰️ {hop['ip']} ({hop['hostname']})")
        lines.append(f'    {hid}["{lbl}"]')
        lines.append(f"    {prev_id} --> {hid}")
        prev_id = hid

    gw_id = None
    if gw_nodes:
        gw = gw_nodes[0]
        gw_id = gw["id"]
        gw_vend = f" ({gw['vendor']})" if gw.get("vendor") and gw["vendor"] != "Unknown" else ""
        lbl = _mmd_safe_label(f"🌐 Gateway {gw['ip']}{gw_vend}")
        lines.append(f'    {gw_id}{{"{lbl}"}}')
        lines.append(f"    {prev_id} ==> {gw_id}")

    by_subnet = collections.defaultdict(list)
    for d in devices:
        by_subnet[d.get("subnet", "LAN")].append(d)

    for s_idx, (subnet, s_devs) in enumerate(sorted(by_subnet.items(), key=lambda kv: ip_sort_key(kv[0].split("/")[0]))):
        sg_sub_id = f"sub_{s_idx}"
        lines.append(f'    subgraph {sg_sub_id}["Subnet {subnet} ({len(s_devs)} hosts)"]')

        by_role = collections.defaultdict(list)
        for d in s_devs:
            by_role[d.get("role", "unknown")].append(d)

        for role in sorted(by_role.keys(), key=lambda r: ROLE_META.get(r, {}).get("order", 99)):
            r_meta = ROLE_META.get(role, ROLE_META["unknown"])
            r_devs = sorted(by_role[role], key=lambda x: ip_sort_key(x["ip"]))
            hub_id = f"hub_{s_idx}_{role}"
            lines.append(f'        {hub_id}["{r_meta["icon"]} {r_meta["label"]} ({len(r_devs)})"]')
            if gw_id:
                lines.append(f"        {gw_id} --> {hub_id}")
            for d in r_devs:
                did = d["id"]
                sub = d["vendor"] if d["vendor"] != "Unknown" else (d["hostname"] if d["hostname"] != "N/A" else "")
                port_s = ""
                if d.get("open_ports"):
                    p_nums = ",".join(str(p["port"]) for p in d["open_ports"][:4])
                    port_s = f" [{p_nums}]"
                label = _mmd_safe_label(f"{d['ip']}{' - ' + sub if sub else ''}{port_s}")
                lines.append(f'        {did}["{label}"]')
                lines.append(f"        {hub_id} --- {did}")
        lines.append("    end")

    lines.extend([
        "",
        "    classDef wan fill:#1f6feb,stroke:#58a6ff,color:#fff",
        "    classDef gateway fill:#1f3a5f,stroke:#58a6ff,color:#e6edf3,stroke-width:2px",
        "    classDef network fill:#3d2b14,stroke:#ffa657,color:#e6edf3",
        "    classDef server fill:#163822,stroke:#3fb950,color:#e6edf3",
        "    classDef camera fill:#2d1f47,stroke:#bc8cff,color:#e6edf3",
        "    classDef workstation fill:#162d47,stroke:#79c0ff,color:#e6edf3",
        "    classDef printer fill:#3d3012,stroke:#d29922,color:#e6edf3",
        "    classDef mobile fill:#123828,stroke:#39d353,color:#e6edf3",
        "    classDef unknown fill:#21262d,stroke:#8b949e,color:#e6edf3",
        "    class wan_internet wan",
    ])
    for n in nodes:
        role = n.get("role")
        if role in ("gateway", "network", "server", "camera", "workstation", "printer", "mobile", "unknown"):
            lines.append(f"    class {n['id']} {role}")

    return "\n".join(lines) + "\n"


# ─── Self-Contained Interactive HTML5/SVG Network Map ───────────────

HTML_MAP_TEMPLATE = r"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NE Scan — Interactive Network Topology Map</title>
<style>
  :root {
    --bg: #0d1117;
    --bg2: #161b22;
    --bg3: #1c2128;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --green: #3fb950;
    --red: #f85149;
    --yellow: #d29922;
    --blue: #58a6ff;
    --cyan: #79c0ff;
    --purple: #bc8cff;
    --orange: #ffa657;
    --teal: #39d353;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; background: var(--bg); color: var(--text); font-family: var(--font-sans); font-size: 13px; overflow: hidden; }

  .app { display: flex; flex-direction: column; height: 100vh; width: 100vw; }

  .topbar {
    background: linear-gradient(135deg, #161d2b 0%, #0d1117 100%);
    border-bottom: 1px solid var(--border);
    padding: 10px 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand h1 { font-size: 17px; font-weight: 700; color: var(--cyan); letter-spacing: 0.2px; }
  .brand .meta { font-size: 11px; color: var(--muted); display: flex; gap: 12px; flex-wrap: wrap; margin-top: 2px; }
  .brand .meta strong { color: var(--text); font-family: var(--font-mono); }

  .kpis { display: flex; gap: 8px; flex-wrap: wrap; }
  .kpi {
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 5px 11px;
    display: flex;
    align-items: baseline;
    gap: 6px;
  }
  .kpi .v { font-size: 16px; font-weight: 700; font-family: var(--font-mono); }
  .kpi .l { font-size: 10px; color: var(--muted); text-transform: uppercase; }
  .kpi.k-total .v { color: var(--green); }
  .kpi.k-cam .v { color: var(--purple); }
  .kpi.k-net .v { color: var(--orange); }
  .kpi.k-srv .v { color: var(--blue); }
  .kpi.k-risk .v { color: var(--red); }

  .toolbar {
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
    padding: 8px 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }
  .tool-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  .btn {
    background: var(--bg3);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    transition: border-color 0.15s, background 0.15s;
    user-select: none;
  }
  .btn:hover { border-color: var(--blue); background: #222933; }
  .btn.active { background: rgba(88, 166, 255, 0.18); border-color: var(--blue); color: var(--cyan); font-weight: 600; }

  .search-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    color: var(--text);
    font-size: 12px;
    width: 210px;
    outline: none;
  }
  .search-box:focus { border-color: var(--blue); }

  .filterbar {
    background: var(--bg);
    border-bottom: 1px solid var(--border);
    padding: 6px 16px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    border: 1px solid var(--border);
    background: var(--bg2);
    color: var(--text);
    cursor: pointer;
    user-select: none;
    transition: opacity 0.15s, border-color 0.15s;
  }
  .chip .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .chip.off { opacity: 0.35; text-decoration: line-through; }
  .chip .cnt { font-family: var(--font-mono); color: var(--muted); font-size: 10px; }

  .workspace { display: flex; flex: 1; min-height: 0; position: relative; overflow: hidden; }

  .canvas-wrap {
    flex: 1;
    position: relative;
    overflow: hidden;
    background:
      radial-gradient(circle at 20% 20%, rgba(88,166,255,0.04), transparent 45%),
      radial-gradient(circle at 80% 80%, rgba(188,140,255,0.04), transparent 45%),
      var(--bg);
    background-image:
      linear-gradient(rgba(48,54,61,0.22) 1px, transparent 1px),
      linear-gradient(90deg, rgba(48,54,61,0.22) 1px, transparent 1px);
    background-size: 28px 28px;
    cursor: grab;
  }
  .canvas-wrap.panning { cursor: grabbing; }
  svg#topoSvg { width: 100%; height: 100%; display: block; user-select: none; }

  .hint-bar {
    position: absolute;
    left: 12px;
    bottom: 10px;
    background: rgba(22, 27, 34, 0.88);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 11px;
    color: var(--muted);
    pointer-events: none;
  }

  .inspector {
    width: 320px;
    background: var(--bg2);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    flex-shrink: 0;
  }
  .inspector.hidden { display: none; }
  .insp-head {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .insp-title { font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 8px; color: var(--cyan); }
  .insp-body { padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; }
  .insp-empty { padding: 28px 18px; text-align: center; color: var(--muted); line-height: 1.6; }

  .field-grid { display: grid; grid-template-columns: 92px 1fr; gap: 8px; font-size: 12px; align-items: start; }
  .field-k { color: var(--muted); }
  .field-v { color: var(--text); font-family: var(--font-mono); word-break: break-all; }
  .field-v.ip { color: var(--green); font-weight: 600; }
  .field-v.mac { color: var(--yellow); }

  .port-list { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 4px; }
  .port-pill {
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 4px;
    background: rgba(63, 185, 80, 0.14);
    border: 1px solid rgba(63, 185, 80, 0.35);
    color: var(--green);
  }
  .port-pill.risky {
    background: rgba(248, 81, 73, 0.16);
    border-color: rgba(248, 81, 73, 0.45);
    color: var(--red);
    font-weight: 600;
  }

  .copy-row { display: flex; gap: 6px; margin-top: 4px; }

  .table-panel {
    position: absolute;
    inset: 0;
    background: var(--bg);
    overflow: auto;
    padding: 16px;
    display: none;
    z-index: 10;
  }
  .table-panel.open { display: block; }
  table.inv-table { width: 100%; border-collapse: collapse; background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  table.inv-table th {
    background: var(--bg3);
    color: var(--muted);
    font-size: 11px;
    text-transform: uppercase;
    padding: 9px 12px;
    text-align: left;
    cursor: pointer;
    user-select: none;
    border-bottom: 1px solid var(--border);
  }
  table.inv-table th:hover { color: var(--cyan); }
  table.inv-table td {
    padding: 8px 12px;
    border-top: 1px solid var(--border);
    font-family: var(--font-mono);
    font-size: 12px;
  }
  table.inv-table tr:hover td { background: var(--bg3); cursor: pointer; }
  .role-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: 4px;
    font-family: var(--font-sans);
    font-size: 11px;
    border: 1px solid var(--border);
  }

  .toast {
    position: fixed;
    right: 20px;
    bottom: 20px;
    background: #1f6feb;
    color: #fff;
    padding: 8px 14px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 600;
    box-shadow: 0 6px 20px rgba(0,0,0,0.45);
    opacity: 0;
    transform: translateY(10px);
    transition: opacity 0.2s, transform 0.2s;
    pointer-events: none;
    z-index: 99;
  }
  .toast.show { opacity: 1; transform: translateY(0); }

  .node-g { cursor: pointer; }
  .node-g.dimmed { opacity: 0.18; }
  .node-g.selected rect.node-box,
  .node-g.selected circle.node-box { stroke: #ffffff !important; stroke-width: 2.5px !important; filter: drop-shadow(0 0 8px rgba(88,166,255,0.75)); }
  .edge-path { fill: none; stroke: #3b4452; stroke-width: 1.5; transition: stroke 0.15s, opacity 0.15s; }
  .edge-path.wan { stroke: #58a6ff; stroke-dasharray: 6 4; stroke-width: 2; }
  .edge-path.uplink { stroke: #58a6ff; stroke-width: 2.2; }
  .edge-path.highlight { stroke: #79c0ff !important; stroke-width: 2.8 !important; opacity: 1 !important; }
  .edge-path.dimmed { opacity: 0.12; }
  .cluster-box { fill: rgba(22, 27, 34, 0.72); stroke: #30363d; stroke-width: 1.2; rx: 12; }

  @media (max-width: 900px) {
    .inspector { position: absolute; right: 0; top: 0; bottom: 0; z-index: 20; box-shadow: -8px 0 24px rgba(0,0,0,0.6); }
  }
</style>
</head>
<body>
<div class="app">
  <div class="topbar">
    <div class="brand">
      <div>
        <h1 id="mapHeading">🗺️ NE Scan — Network Topology Map</h1>
        <div class="meta" id="metaLine"></div>
      </div>
    </div>
    <div class="kpis" id="kpiBar"></div>
  </div>

  <div class="toolbar">
    <div class="tool-group">
      <button class="btn active" id="btnTree" onclick="setLayout('tree')">🌳 Tree (โครงสร้าง)</button>
      <button class="btn" id="btnRadial" onclick="setLayout('radial')">🕸️ Radial (แผนผังดาว)</button>
      <button class="btn" id="btnCluster" onclick="setLayout('cluster')">🧩 Cluster (จัดกลุ่ม)</button>
      <button class="btn" id="btnTable" onclick="toggleTable()">📋 ตารางอุปกรณ์</button>
    </div>
    <div class="tool-group">
      <input type="text" id="searchInput" class="search-box" placeholder="🔍 ค้นหา IP, MAC, Vendor, Port..." oninput="applyFilter()">
      <button class="btn" onclick="zoomBy(1.2)" title="Zoom In">➕</button>
      <button class="btn" onclick="zoomBy(0.83)" title="Zoom Out">➖</button>
      <button class="btn" onclick="fitView()" title="Fit to Screen">⊡ Fit</button>
      <button class="btn" onclick="resetPositions()" title="Reset Layout">↺ Reset</button>
      <button class="btn" onclick="downloadSVG()">⬇ SVG</button>
      <button class="btn" onclick="downloadPNG()">⬇ PNG</button>
      <button class="btn" onclick="copyMermaid()">📋 Mermaid</button>
    </div>
  </div>

  <div class="filterbar" id="filterBar"></div>

  <div class="workspace">
    <div class="canvas-wrap" id="canvasWrap">
      <svg id="topoSvg" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <filter id="glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="2.5" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>
        <g id="viewport">
          <g id="clustersLayer"></g>
          <g id="edgesLayer"></g>
          <g id="nodesLayer"></g>
        </g>
      </svg>
      <div class="hint-bar">🖱️ ลากพื้นหลังเพื่อเลื่อน (Pan) · Scroll เพื่อซูม · ลากอุปกรณ์เพื่อจัดตำแหน่งเอง · คลิกอุปกรณ์เพื่อดูรายละเอียด</div>
      <div class="table-panel" id="tablePanel"></div>
    </div>

    <aside class="inspector" id="inspector">
      <div class="insp-head">
        <div class="insp-title" id="inspTitle">🔎 รายละเอียดอุปกรณ์</div>
        <button class="btn" onclick="clearSelection()" style="padding:2px 7px;font-size:11px">✕</button>
      </div>
      <div id="inspContent" class="insp-empty">
        คลิกที่อุปกรณ์ใดก็ได้บนแผนผัง<br>เพื่อดูข้อมูล IP, MAC, Vendor, OS,<br>Latency และ Open Ports
      </div>
    </aside>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const TOPO = __TOPO_JSON__;
const MERMAID_TEXT = __MERMAID_JSON__;

const ROLE_COLORS = {
  wan: "#58a6ff",
  upstream: "#bc8cff",
  gateway: "#58a6ff",
  network: "#ffa657",
  server: "#3fb950",
  camera: "#bc8cff",
  workstation: "#79c0ff",
  printer: "#d29922",
  mobile: "#39d353",
  unknown: "#8b949e",
  hub: "#485468"
};

const ROLE_INFO = {
  gateway:     { label: "Gateway / Firewall", icon: "🌐", order: 0 },
  network:     { label: "Network Device",     icon: "🛜", order: 1 },
  server:      { label: "Server / NAS / VM",  icon: "🖥️", order: 2 },
  camera:      { label: "IP Camera / NVR",    icon: "📹", order: 3 },
  workstation: { label: "Workstation / PC",   icon: "💻", order: 4 },
  printer:     { label: "Printer",            icon: "🖨️", order: 5 },
  mobile:      { label: "Mobile / IoT",       icon: "📱", order: 6 },
  unknown:     { label: "Other Device",       icon: "❓", order: 7 }
};

let currentLayout = "tree";
let hiddenRoles = new Set();
let collapsedHubs = new Set();
let selectedId = null;
let tableOpen = false;
let sortCol = "ip";
let sortAsc = true;

let viewNodes = [];
let viewEdges = [];
let viewClusters = [];
let nodePos = {};
let customPos = {};

let panX = 0, panY = 0, scale = 1;
let isPanning = false, panStartX = 0, panStartY = 0;
let dragNodeId = null, dragOffX = 0, dragOffY = 0, dragMoved = false;

const svg = document.getElementById("topoSvg");
const viewport = document.getElementById("viewport");
const clustersLayer = document.getElementById("clustersLayer");
const edgesLayer = document.getElementById("edgesLayer");
const nodesLayer = document.getElementById("nodesLayer");
const canvasWrap = document.getElementById("canvasWrap");

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 2200);
}

function ipNum(ip) {
  const p = String(ip || "").split(".").map(Number);
  if (p.length !== 4 || p.some(isNaN)) return 0;
  return (((p[0] * 256 + p[1]) * 256 + p[2]) * 256) + p[3];
}

function shortText(str, maxLen) {
  const s = String(str || "");
  return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
}

function initHeader() {
  const meta = TOPO.meta || {};
  const sum = TOPO.summary || {};
  const heading = document.getElementById("mapHeading");
  if (heading && meta.network_name) {
    heading.textContent = "🗺️ NE Scan — " + meta.network_name;
    document.title = "NE Scan — " + meta.network_name;
  }
  const metaLine = document.getElementById("metaLine");
  metaLine.innerHTML = "";
  const items = [];
  if (meta.network_name) items.push(["Network", meta.network_name]);
  if (meta.public_ip && meta.public_ip !== "N/A") items.push(["Public IP", meta.public_ip]);
  items.push(
    ["Gateway", meta.gateway_ip || "-"],
    ["Subnets", (meta.subnets || []).join(", ") || "-"],
    ["Source", meta.source || "-"],
    ["Time", (meta.scan_time || "").slice(0, 19).replace("T", " ")]
  );
  items.forEach(([k, v]) => {
    const sp = document.createElement("span");
    sp.textContent = k + ": ";
    const st = document.createElement("strong");
    st.textContent = v;
    sp.appendChild(st);
    metaLine.appendChild(sp);
  });

  const byRole = sum.by_role || {};
  const kpiBar = document.getElementById("kpiBar");
  kpiBar.innerHTML = "";
  const kpis = [
    ["k-total", sum.total_devices || 0, "Devices"],
    ["k-net", (byRole.gateway || 0) + (byRole.network || 0), "Net/GW"],
    ["k-cam", byRole.camera || 0, "Cameras"],
    ["k-srv", byRole.server || 0, "Servers"],
    ["k-risk", sum.risky_host_count || 0, "Risky Hosts"]
  ];
  kpis.forEach(([cls, val, lbl]) => {
    const d = document.createElement("div");
    d.className = "kpi " + cls;
    const vEl = document.createElement("span");
    vEl.className = "v";
    vEl.textContent = String(val);
    const lEl = document.createElement("span");
    lEl.className = "l";
    lEl.textContent = lbl;
    d.appendChild(vEl);
    d.appendChild(lEl);
    kpiBar.appendChild(d);
  });
}

function initFilters() {
  const sum = TOPO.summary || {};
  const byRole = sum.by_role || {};
  const bar = document.getElementById("filterBar");
  bar.innerHTML = "";
  const lbl = document.createElement("span");
  lbl.style.color = "var(--muted)";
  lbl.style.fontSize = "11px";
  lbl.textContent = "ตัวกรองประเภท:";
  bar.appendChild(lbl);

  Object.keys(ROLE_INFO).sort((a, b) => ROLE_INFO[a].order - ROLE_INFO[b].order).forEach(role => {
    const cnt = byRole[role] || 0;
    if (!cnt) return;
    const info = ROLE_INFO[role];
    const chip = document.createElement("div");
    chip.className = "chip" + (hiddenRoles.has(role) ? " off" : "");
    chip.onclick = () => {
      if (hiddenRoles.has(role)) hiddenRoles.delete(role);
      else hiddenRoles.add(role);
      initFilters();
      rebuildAndRender(false);
    };
    const dot = document.createElement("span");
    dot.className = "dot";
    dot.style.background = ROLE_COLORS[role];
    const txt = document.createElement("span");
    txt.textContent = info.icon + " " + info.label;
    const c = document.createElement("span");
    c.className = "cnt";
    c.textContent = "(" + cnt + ")";
    chip.appendChild(dot);
    chip.appendChild(txt);
    chip.appendChild(c);
    bar.appendChild(chip);
  });
}

function getVisibleBaseNodes() {
  return (TOPO.nodes || []).filter(n => {
    if (n.is_virtual || n.is_gateway) return true;
    return !hiddenRoles.has(n.role);
  });
}

function computeTreeLayout() {
  viewNodes = [];
  viewEdges = [];
  viewClusters = [];
  nodePos = {};

  const all = getVisibleBaseNodes();
  const wan = all.find(n => n.role === "wan");
  const upstream = all.filter(n => n.role === "upstream");
  const gw = all.find(n => n.is_gateway);
  const devices = all.filter(n => !n.is_virtual && !n.is_gateway);

  let topY = 50;
  const topChain = [];
  if (wan) topChain.push(wan);
  upstream.forEach(u => topChain.push(u));
  if (gw) topChain.push(gw);

  const groups = [];
  const subMap = new Map();
  devices.forEach(d => {
    const s = d.subnet || "LAN";
    if (!subMap.has(s)) subMap.set(s, []);
    subMap.get(s).push(d);
  });
  const sortedSubs = Array.from(subMap.keys()).sort((a, b) => ipNum(a.split("/")[0]) - ipNum(b.split("/")[0]));
  const multiSub = sortedSubs.length > 1;

  sortedSubs.forEach((sub, sIdx) => {
    const roleMap = new Map();
    subMap.get(sub).forEach(d => {
      if (!roleMap.has(d.role)) roleMap.set(d.role, []);
      roleMap.get(d.role).push(d);
    });
    Array.from(roleMap.keys())
      .sort((a, b) => (ROLE_INFO[a]?.order ?? 99) - (ROLE_INFO[b]?.order ?? 99))
      .forEach(role => {
        const list = roleMap.get(role).sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
        groups.push({
          hubId: `hub_${sIdx}_${role}`,
          subnet: sub,
          role,
          label: (multiSub ? `[${sub}] ` : "") + (ROLE_INFO[role]?.label || role),
          icon: ROLE_INFO[role]?.icon || "📦",
          items: list
        });
      });
  });

  const cardW = 178, cardH = 68, gapX = 16, gapY = 16, groupPad = 24;
  const topChainHeight = topChain.length * 108;
  const hubY = topY + topChainHeight + 20;

  let curX = 60;
  const groupCenters = [];

  groups.forEach(g => {
    const collapsed = collapsedHubs.has(g.hubId);
    const cols = collapsed ? 1 : Math.min(4, Math.max(1, Math.ceil(Math.sqrt(g.items.length))));
    const gWidth = Math.max(196, cols * cardW + (cols - 1) * gapX);
    const hubX = curX + gWidth / 2;

    const hubNode = {
      id: g.hubId,
      ip: g.label,
      vendor: `${g.items.length} อุปกรณ์` + (collapsed ? " (คลิกเพื่อขยาย)" : " (คลิกเพื่อย่อ)"),
      role: g.role,
      icon: g.icon,
      is_hub: true,
      is_virtual: true,
      count: g.items.length,
      subnet: g.subnet
    };
    viewNodes.push(hubNode);
    nodePos[g.hubId] = { x: hubX, y: hubY, w: 190, h: 48 };
    if (gw) viewEdges.push({ source: gw.id, target: g.hubId, kind: "uplink" });

    if (!collapsed) {
      const startY = hubY + 90;
      const rows = Math.ceil(g.items.length / cols);
      const boxH = rows * cardH + (rows - 1) * gapY + 26;
      viewClusters.push({
        x: curX - 12,
        y: startY - 38,
        w: gWidth + 24,
        h: boxH + 14,
        title: `${g.icon} ${g.label} (${g.items.length})`,
        color: ROLE_COLORS[g.role] || "#30363d"
      });

      g.items.forEach((d, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        const cx = curX + col * (cardW + gapX) + cardW / 2;
        const cy = startY + row * (cardH + gapY) + cardH / 2;
        viewNodes.push(d);
        nodePos[d.id] = { x: cx, y: cy, w: cardW, h: cardH };
        viewEdges.push({ source: g.hubId, target: d.id, kind: "lan" });
      });
    }

    groupCenters.push(hubX);
    curX += gWidth + groupPad + 28;
  });

  const centerX = groupCenters.length
    ? (groupCenters[0] + groupCenters[groupCenters.length - 1]) / 2
    : 420;

  topChain.forEach((n, idx) => {
    const ny = topY + idx * 108;
    const w = n.is_gateway ? 215 : 185;
    const h = n.is_gateway ? 68 : 52;
    viewNodes.push(n);
    nodePos[n.id] = { x: centerX, y: ny, w, h };
    if (idx > 0) {
      viewEdges.push({ source: topChain[idx - 1].id, target: n.id, kind: idx === 1 ? "wan" : "uplink" });
    }
  });
}

function computeRadialLayout() {
  viewNodes = [];
  viewEdges = [];
  viewClusters = [];
  nodePos = {};

  const all = getVisibleBaseNodes();
  const wan = all.find(n => n.role === "wan");
  const upstream = all.filter(n => n.role === "upstream");
  const gw = all.find(n => n.is_gateway);
  const devices = all.filter(n => !n.is_virtual && !n.is_gateway);

  const cx = 600, cy = 480;
  if (gw) {
    viewNodes.push(gw);
    nodePos[gw.id] = { x: cx, y: cy, w: 215, h: 68 };
  }

  const chain = [...upstream].reverse();
  if (wan) chain.push(wan);
  let prevId = gw ? gw.id : null;
  chain.forEach((n, i) => {
    const ny = cy - 160 - i * 95;
    viewNodes.push(n);
    nodePos[n.id] = { x: cx, y: ny, w: 175, h: 50 };
    if (prevId) viewEdges.push({ source: n.id, target: prevId, kind: "wan" });
    prevId = n.id;
  });

  const inner = devices.filter(d => d.role === "network" || d.role === "server")
    .sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
  const outer = devices.filter(d => d.role !== "network" && d.role !== "server")
    .sort((a, b) => {
      const ro = (ROLE_INFO[a.role]?.order ?? 99) - (ROLE_INFO[b.role]?.order ?? 99);
      return ro !== 0 ? ro : ipNum(a.ip) - ipNum(b.ip);
    });

  const placeRing = (items, minRadius, startAngle) => {
    if (!items.length) return minRadius;
    const minChord = 200;
    const radius = Math.max(minRadius, (items.length * minChord) / (2 * Math.PI));
    const step = (2 * Math.PI) / items.length;
    items.forEach((d, i) => {
      const ang = startAngle + i * step;
      const x = cx + Math.cos(ang) * radius;
      const y = cy + Math.sin(ang) * radius;
      viewNodes.push(d);
      nodePos[d.id] = { x, y, w: 176, h: 66 };
      if (gw) viewEdges.push({ source: gw.id, target: d.id, kind: "lan" });
    });
    return radius;
  };

  let nextR = 235;
  if (inner.length) {
    const r1 = placeRing(inner, nextR, 0.25);
    nextR = r1 + 195;
  }

  const maxPerRing = 26;
  for (let i = 0; i < outer.length; i += maxPerRing) {
    const slice = outer.slice(i, i + maxPerRing);
    const r = placeRing(slice, nextR, 0.12 + (i / maxPerRing) * 0.15);
    nextR = r + 190;
  }
}

function computeClusterLayout() {
  viewNodes = [];
  viewEdges = [];
  viewClusters = [];
  nodePos = {};

  const all = getVisibleBaseNodes();
  const wan = all.find(n => n.role === "wan");
  const upstream = all.filter(n => n.role === "upstream");
  const gw = all.find(n => n.is_gateway);
  const devices = all.filter(n => !n.is_virtual && !n.is_gateway);

  const cardW = 178, cardH = 68, gapX = 14, gapY = 16;
  const maxCols = 6;
  const baseX = 60;
  let curY = 180;

  const subMap = new Map();
  devices.forEach(d => {
    const s = d.subnet || "LAN";
    if (!subMap.has(s)) subMap.set(s, []);
    subMap.get(s).push(d);
  });

  let maxRight = 820;
  const sortedSubs = Array.from(subMap.keys()).sort((a, b) => ipNum(a.split("/")[0]) - ipNum(b.split("/")[0]));

  sortedSubs.forEach(sub => {
    const roleMap = new Map();
    subMap.get(sub).forEach(d => {
      if (!roleMap.has(d.role)) roleMap.set(d.role, []);
      roleMap.get(d.role).push(d);
    });
    const roles = Array.from(roleMap.keys()).sort((a, b) => (ROLE_INFO[a]?.order ?? 99) - (ROLE_INFO[b]?.order ?? 99));

    roles.forEach(role => {
      const list = roleMap.get(role).sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
      const cols = Math.min(maxCols, Math.max(1, list.length));
      const rows = Math.ceil(list.length / cols);
      const boxW = Math.max(260, cols * cardW + (cols - 1) * gapX + 32);
      const boxH = rows * cardH + (rows - 1) * gapY + 54;
      maxRight = Math.max(maxRight, baseX + boxW);

      const info = ROLE_INFO[role] || { icon: "📦", label: role };
      viewClusters.push({
        x: baseX,
        y: curY,
        w: boxW,
        h: boxH,
        title: `${info.icon} ${info.label} — ${sub} (${list.length})`,
        color: ROLE_COLORS[role] || "#30363d"
      });

      list.forEach((d, idx) => {
        const c = idx % cols;
        const r = Math.floor(idx / cols);
        const x = baseX + 16 + c * (cardW + gapX) + cardW / 2;
        const y = curY + 42 + r * (cardH + gapY) + cardH / 2;
        viewNodes.push(d);
        nodePos[d.id] = { x, y, w: cardW, h: cardH };
      });

      curY += boxH + 22;
    });
  });

  const topNodes = [];
  if (wan) topNodes.push(wan);
  upstream.forEach(u => topNodes.push(u));
  if (gw) topNodes.push(gw);

  const midX = baseX + (maxRight - baseX) / 2;
  const totalTopW = topNodes.length * 220;
  const startTopX = midX - totalTopW / 2 + 110;
  topNodes.forEach((n, idx) => {
    const x = startTopX + idx * 220;
    const y = 78;
    viewNodes.push(n);
    nodePos[n.id] = { x, y, w: n.is_gateway ? 205 : 175, h: n.is_gateway ? 60 : 50 };
    if (idx > 0) viewEdges.push({ source: topNodes[idx - 1].id, target: n.id, kind: idx === 1 ? "wan" : "uplink" });
  });
}

function getPos(id) {
  return customPos[id] || nodePos[id] || { x: 0, y: 0, w: 160, h: 56 };
}

function edgePathD(p1, p2, kind) {
  if (currentLayout === "tree" && kind !== "radial") {
    const midY = (p1.y + p2.y) / 2;
    return `M ${p1.x} ${p1.y} C ${p1.x} ${midY}, ${p2.x} ${midY}, ${p2.x} ${p2.y}`;
  }
  return `M ${p1.x} ${p1.y} L ${p2.x} ${p2.y}`;
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}

function renderSVG() {
  clustersLayer.innerHTML = "";
  edgesLayer.innerHTML = "";
  nodesLayer.innerHTML = "";

  viewClusters.forEach(cl => {
    const g = svgEl("g");
    g.appendChild(svgEl("rect", {
      x: cl.x, y: cl.y, width: cl.w, height: cl.h,
      class: "cluster-box",
      style: `stroke:${cl.color};stroke-opacity:0.45`
    }));
    const t = svgEl("text", {
      x: cl.x + 14, y: cl.y + 22,
      fill: cl.color, "font-size": 12, "font-weight": 700
    });
    t.textContent = cl.title;
    g.appendChild(t);
    clustersLayer.appendChild(g);
  });

  viewEdges.forEach((e, idx) => {
    const p1 = getPos(e.source);
    const p2 = getPos(e.target);
    const path = svgEl("path", {
      d: edgePathD(p1, p2, e.kind),
      class: "edge-path " + (e.kind || "lan"),
      "data-source": e.source,
      "data-target": e.target,
      id: "edge_" + idx
    });
    edgesLayer.appendChild(path);
  });

  viewNodes.forEach(n => {
    const p = getPos(n.id);
    const color = ROLE_COLORS[n.role] || ROLE_COLORS.unknown;
    const g = svgEl("g", {
      class: "node-g" + (selectedId === n.id ? " selected" : ""),
      transform: `translate(${p.x}, ${p.y})`,
      "data-id": n.id
    });

    const rx = n.role === "wan" ? 26 : (n.is_hub ? 22 : 10);
    const fill = n.is_gateway ? "#14263d" : (n.is_hub ? "#1a2230" : (n.role === "wan" ? "#12294a" : "#161b22"));
    const rect = svgEl("rect", {
      x: -p.w / 2, y: -p.h / 2, width: p.w, height: p.h, rx,
      fill, stroke: color, "stroke-width": n.is_gateway ? 2.2 : 1.4,
      class: "node-box"
    });
    g.appendChild(rect);

    if (!n.is_virtual && !n.is_hub) {
      g.appendChild(svgEl("rect", {
        x: -p.w / 2, y: -p.h / 2 + 6, width: 4, height: p.h - 12, rx: 2, fill: color
      }));
    }

    const iconEl = svgEl("text", {
      x: -p.w / 2 + 18, y: 5, "font-size": n.is_gateway ? 20 : 17, "text-anchor": "middle"
    });
    iconEl.textContent = n.icon || "📦";
    g.appendChild(iconEl);

    const showMacLine = (!n.is_virtual && !n.is_hub) || n.is_gateway;
    const titleEl = svgEl("text", {
      x: -p.w / 2 + 34, y: showMacLine ? -12 : -5,
      fill: n.is_gateway ? "#79c0ff" : "#e6edf3",
      "font-size": n.is_gateway ? 12.5 : 11.5,
      "font-weight": 700,
      "font-family": n.is_hub || n.role === "wan" ? "var(--font-sans)" : "var(--font-mono)"
    });
    titleEl.textContent = shortText(n.ip, 19);
    g.appendChild(titleEl);

    if (showMacLine) {
      const hasMac = n.mac && n.mac !== "N/A" && n.mac !== "-";
      const macEl = svgEl("text", {
        x: -p.w / 2 + 34, y: 4,
        fill: hasMac ? "#d29922" : "#6e7681",
        "font-size": 9.8,
        "font-family": "var(--font-mono)"
      });
      macEl.textContent = hasMac ? n.mac : "MAC: N/A";
      g.appendChild(macEl);
    }

    let subText = n.vendor && n.vendor !== "Unknown" ? n.vendor : (n.hostname && n.hostname !== "N/A" ? n.hostname : n.role_label || "");
    if (!n.is_virtual && n.rtt_ms != null) subText = shortText(subText, 14) + " · " + n.rtt_ms + "ms";
    const subEl = svgEl("text", {
      x: -p.w / 2 + 34, y: showMacLine ? 20 : 12,
      fill: "#8b949e", "font-size": 10
    });
    subEl.textContent = shortText(subText, 23);
    g.appendChild(subEl);

    if (n.risky_ports && n.risky_ports.length > 0) {
      const bx = p.w / 2 - 12, by = -p.h / 2 + 10;
      g.appendChild(svgEl("circle", { cx: bx, cy: by, r: 8, fill: "#f85149" }));
      const bt = svgEl("text", { x: bx, y: by + 3.5, fill: "#fff", "font-size": 10, "font-weight": 700, "text-anchor": "middle" });
      bt.textContent = "!";
      g.appendChild(bt);
    } else if (n.is_local) {
      const bx = p.w / 2 - 22, by = -p.h / 2 + 4;
      g.appendChild(svgEl("rect", { x: bx - 14, y: by, width: 32, height: 14, rx: 4, fill: "#d29922" }));
      const bt = svgEl("text", { x: bx + 2, y: by + 10, fill: "#0d1117", "font-size": 8.5, "font-weight": 700, "text-anchor": "middle" });
      bt.textContent = "YOU";
      g.appendChild(bt);
    }

    g.addEventListener("mousedown", (ev) => {
      ev.stopPropagation();
      dragNodeId = n.id;
      dragMoved = false;
      const pt = clientToWorld(ev.clientX, ev.clientY);
      const cur = getPos(n.id);
      dragOffX = cur.x - pt.x;
      dragOffY = cur.y - pt.y;
    });
    g.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (dragMoved) return;
      if (n.is_hub) {
        if (collapsedHubs.has(n.id)) collapsedHubs.delete(n.id);
        else collapsedHubs.add(n.id);
        rebuildAndRender(false);
        return;
      }
      selectNode(n.id);
    });

    nodesLayer.appendChild(g);
  });

  applyFilter();
  updateTransform();
}

function updateEdgesForNode(id) {
  const paths = edgesLayer.querySelectorAll(`path[data-source="${id}"], path[data-target="${id}"]`);
  paths.forEach(p => {
    const s = p.getAttribute("data-source");
    const t = p.getAttribute("data-target");
    const kind = p.classList.contains("wan") ? "wan" : (p.classList.contains("uplink") ? "uplink" : "lan");
    p.setAttribute("d", edgePathD(getPos(s), getPos(t), kind));
  });
}

function updateTransform() {
  viewport.setAttribute("transform", `translate(${panX}, ${panY}) scale(${scale})`);
}

function clientToWorld(cx, cy) {
  const rect = svg.getBoundingClientRect();
  return { x: (cx - rect.left - panX) / scale, y: (cy - rect.top - panY) / scale };
}

function zoomBy(factor, cx, cy) {
  const rect = svg.getBoundingClientRect();
  const px = cx !== undefined ? cx - rect.left : rect.width / 2;
  const py = cy !== undefined ? cy - rect.top : rect.height / 2;
  const newScale = Math.min(3.5, Math.max(0.15, scale * factor));
  const ratio = newScale / scale;
  panX = px - (px - panX) * ratio;
  panY = py - (py - panY) * ratio;
  scale = newScale;
  updateTransform();
}

function fitView() {
  const bbox = viewport.getBBox();
  if (!bbox || bbox.width === 0 || bbox.height === 0) return;
  const rect = svg.getBoundingClientRect();
  const pad = 44;
  const sx = (rect.width - pad * 2) / bbox.width;
  const sy = (rect.height - pad * 2) / bbox.height;
  scale = Math.min(1.15, Math.max(0.18, Math.min(sx, sy)));
  panX = (rect.width - bbox.width * scale) / 2 - bbox.x * scale;
  panY = (rect.height - bbox.height * scale) / 2 - bbox.y * scale;
  updateTransform();
}

function setLayout(mode) {
  currentLayout = mode;
  customPos = {};
  ["btnTree", "btnRadial", "btnCluster"].forEach(id => document.getElementById(id).classList.remove("active"));
  const mapBtn = { tree: "btnTree", radial: "btnRadial", cluster: "btnCluster" };
  if (mapBtn[mode]) document.getElementById(mapBtn[mode]).classList.add("active");
  if (tableOpen) toggleTable(false);
  rebuildAndRender(true);
}

function resetPositions() {
  customPos = {};
  collapsedHubs.clear();
  rebuildAndRender(true);
}

function rebuildAndRender(doFit) {
  if (currentLayout === "tree") computeTreeLayout();
  else if (currentLayout === "radial") computeRadialLayout();
  else computeClusterLayout();
  renderSVG();
  if (doFit) requestAnimationFrame(fitView);
  if (tableOpen) renderTable();
}

function selectNode(id) {
  selectedId = id;
  const node = viewNodes.find(n => n.id === id);
  document.querySelectorAll(".node-g").forEach(el => {
    el.classList.toggle("selected", el.getAttribute("data-id") === id);
  });

  const parentMap = {};
  viewEdges.forEach(e => { parentMap[e.target] = e.source; });
  const pathNodes = new Set([id]);
  let cur = id;
  for (let i = 0; i < 8 && parentMap[cur]; i++) {
    cur = parentMap[cur];
    pathNodes.add(cur);
  }
  edgesLayer.querySelectorAll(".edge-path").forEach(p => {
    const s = p.getAttribute("data-source");
    const t = p.getAttribute("data-target");
    const onPath = pathNodes.has(s) && pathNodes.has(t);
    p.classList.toggle("highlight", onPath);
  });

  renderInspector(node);
}

function clearSelection() {
  selectedId = null;
  document.querySelectorAll(".node-g.selected").forEach(el => el.classList.remove("selected"));
  edgesLayer.querySelectorAll(".edge-path.highlight").forEach(el => el.classList.remove("highlight"));
  const c = document.getElementById("inspContent");
  c.className = "insp-empty";
  c.innerHTML = "คลิกที่อุปกรณ์ใดก็ได้บนแผนผัง<br>เพื่อดูข้อมูล IP, MAC, Vendor, OS,<br>Latency และ Open Ports";
}

function renderInspector(n) {
  const c = document.getElementById("inspContent");
  if (!n) { clearSelection(); return; }
  c.className = "insp-body";
  c.innerHTML = "";

  const head = document.createElement("div");
  head.style.display = "flex";
  head.style.alignItems = "center";
  head.style.gap = "8px";
  const ico = document.createElement("span");
  ico.style.fontSize = "24px";
  ico.textContent = n.icon || "📦";
  const txtWrap = document.createElement("div");
  const hIp = document.createElement("div");
  hIp.style.fontFamily = "var(--font-mono)";
  hIp.style.fontWeight = "700";
  hIp.style.fontSize = "15px";
  hIp.style.color = "var(--green)";
  hIp.textContent = n.ip;
  const hRole = document.createElement("div");
  hRole.style.fontSize = "11px";
  hRole.style.color = "var(--muted)";
  hRole.textContent = n.role_label || n.role;
  txtWrap.appendChild(hIp);
  txtWrap.appendChild(hRole);
  head.appendChild(ico);
  head.appendChild(txtWrap);
  c.appendChild(head);

  const grid = document.createElement("div");
  grid.className = "field-grid";
  const rows = [
    ["IP Address", n.ip, "ip"],
    ["MAC Address", n.mac || "N/A", "mac"],
    ["Vendor", n.vendor || "Unknown", ""],
    ["MAC OUI / Type", (n.mac_oui && n.mac_oui !== "N/A" ? n.mac_oui + " · " : "") + (n.mac_type || "-"), ""],
    ["Device Type", n.device_type || "-", ""],
    ["Hostname", n.hostname || "N/A", ""],
    ["OS", n.os || "Unknown", ""],
    ["Subnet", n.subnet || "-", ""],
    ["Latency", n.rtt_ms != null ? n.rtt_ms + " ms" : "-", ""],
    ["Status", n.status || "Online", ""]
  ];
  if (n.switch_port || n.if_name) rows.push(["Switch Port", (n.if_name || "-") + (n.switch_port ? " (#" + n.switch_port + ")" : ""), ""]);
  if (n.vlan) rows.push(["VLAN", String(n.vlan), ""]);
  if (n.port_speed && n.port_speed !== "-") rows.push(["Port Speed", n.port_speed, ""]);
  rows.forEach(([k, v, cls]) => {
    const dk = document.createElement("div");
    dk.className = "field-k";
    dk.textContent = k;
    const dv = document.createElement("div");
    dv.className = "field-v " + cls;
    dv.textContent = String(v);
    grid.appendChild(dk);
    grid.appendChild(dv);
  });
  c.appendChild(grid);

  const pSec = document.createElement("div");
  const pTitle = document.createElement("div");
  pTitle.style.color = "var(--muted)";
  pTitle.style.fontSize = "11px";
  pTitle.style.marginBottom = "4px";
  const ports = n.open_ports || [];
  pTitle.textContent = `Open Ports (${ports.length})`;
  pSec.appendChild(pTitle);

  const pList = document.createElement("div");
  pList.className = "port-list";
  if (!ports.length) {
    const em = document.createElement("span");
    em.style.color = "var(--muted)";
    em.style.fontSize = "11px";
    em.textContent = "ไม่มีข้อมูลพอร์ตเปิด (หรือข้ามการสแกนพอร์ต)";
    pList.appendChild(em);
  } else {
    ports.forEach(p => {
      const pill = document.createElement("span");
      pill.className = "port-pill" + (p.risky ? " risky" : "");
      pill.textContent = `${p.port}/${p.service}` + (p.risky ? " ⚠" : "");
      pList.appendChild(pill);
    });
  }
  pSec.appendChild(pList);
  c.appendChild(pSec);

  const hasCopyableIp = !n.is_virtual || (n.role === "wan" && n.ip && n.ip !== "Internet / WAN");
  if (hasCopyableIp) {
    const copyRow = document.createElement("div");
    copyRow.className = "copy-row";
    const bIp = document.createElement("button");
    bIp.className = "btn";
    bIp.textContent = "📋 Copy IP";
    bIp.onclick = () => copyText(n.ip, "คัดลอก IP: " + n.ip);
    copyRow.appendChild(bIp);

    if (n.mac && n.mac !== "N/A" && n.mac !== "-") {
      const bMac = document.createElement("button");
      bMac.className = "btn";
      bMac.textContent = "📋 Copy MAC";
      bMac.onclick = () => copyText(n.mac, "คัดลอก MAC: " + n.mac);
      copyRow.appendChild(bMac);
    }
    c.appendChild(copyRow);
  }
}

function applyFilter() {
  const q = (document.getElementById("searchInput").value || "").trim().toLowerCase();
  const matched = new Set();
  viewNodes.forEach(n => {
    if (!q) { matched.add(n.id); return; }
    const portStr = (n.open_ports || []).map(p => `${p.port} ${p.service}`).join(" ");
    const hay = `${n.ip} ${n.mac} ${n.vendor} ${n.hostname} ${n.device_type} ${n.os} ${n.role_label} ${portStr}`.toLowerCase();
    if (hay.includes(q)) matched.add(n.id);
  });

  document.querySelectorAll(".node-g").forEach(el => {
    const id = el.getAttribute("data-id");
    el.classList.toggle("dimmed", q.length > 0 && !matched.has(id));
  });
  edgesLayer.querySelectorAll(".edge-path").forEach(p => {
    const s = p.getAttribute("data-source");
    const t = p.getAttribute("data-target");
    p.classList.toggle("dimmed", q.length > 0 && !matched.has(s) && !matched.has(t));
  });
  if (tableOpen) renderTable();
}

function toggleTable(forceState) {
  tableOpen = forceState !== undefined ? forceState : !tableOpen;
  document.getElementById("tablePanel").classList.toggle("open", tableOpen);
  document.getElementById("btnTable").classList.toggle("active", tableOpen);
  if (tableOpen) renderTable();
}

function renderTable() {
  const panel = document.getElementById("tablePanel");
  const q = (document.getElementById("searchInput").value || "").trim().toLowerCase();
  let rows = (TOPO.nodes || []).filter(n => !n.is_virtual && !hiddenRoles.has(n.role));
  if (q) {
    rows = rows.filter(n => {
      const portStr = (n.open_ports || []).map(p => `${p.port} ${p.service}`).join(" ");
      const hay = `${n.ip} ${n.mac} ${n.vendor} ${n.hostname} ${n.device_type} ${n.os} ${portStr}`.toLowerCase();
      return hay.includes(q);
    });
  }
  rows.sort((a, b) => {
    let va = a[sortCol], vb = b[sortCol];
    if (sortCol === "ip") { va = ipNum(a.ip); vb = ipNum(b.ip); }
    else if (sortCol === "rtt_ms") { va = a.rtt_ms ?? 99999; vb = b.rtt_ms ?? 99999; }
    else { va = String(va || "").toLowerCase(); vb = String(vb || "").toLowerCase(); }
    if (va < vb) return sortAsc ? -1 : 1;
    if (va > vb) return sortAsc ? 1 : -1;
    return 0;
  });

  panel.innerHTML = "";
  const tbl = document.createElement("table");
  tbl.className = "inv-table";
  const thead = document.createElement("thead");
  const trH = document.createElement("tr");
  const cols = [
    ["ip", "IP Address"],
    ["mac", "MAC Address"],
    ["role", "Role"],
    ["vendor", "Vendor"],
    ["hostname", "Hostname"],
    ["os", "OS"],
    ["rtt_ms", "RTT"],
    ["open_ports", "Open Ports"]
  ];
  cols.forEach(([key, label]) => {
    const th = document.createElement("th");
    th.textContent = label + (sortCol === key ? (sortAsc ? " ▲" : " ▼") : "");
    th.onclick = () => {
      if (sortCol === key) sortAsc = !sortAsc;
      else { sortCol = key; sortAsc = true; }
      renderTable();
    };
    trH.appendChild(th);
  });
  thead.appendChild(trH);
  tbl.appendChild(thead);

  const tbody = document.createElement("tbody");
  rows.forEach(n => {
    const tr = document.createElement("tr");
    tr.onclick = () => { selectNode(n.id); };

    const tdIp = document.createElement("td");
    tdIp.style.color = "var(--green)";
    tdIp.textContent = n.ip + (n.is_local ? " ★" : "");

    const tdMac = document.createElement("td");
    tdMac.style.color = "var(--yellow)";
    tdMac.textContent = n.mac || "N/A";

    const tdRole = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = "role-tag";
    tag.style.color = ROLE_COLORS[n.role] || "#e6edf3";
    tag.style.borderColor = ROLE_COLORS[n.role] || "#30363d";
    tag.textContent = (n.icon || "") + " " + (n.role_label || n.role);
    tdRole.appendChild(tag);

    const tdVend = document.createElement("td");
    tdVend.textContent = n.vendor || "Unknown";

    const tdHost = document.createElement("td");
    tdHost.style.color = "var(--muted)";
    tdHost.textContent = n.hostname || "N/A";

    const tdOs = document.createElement("td");
    tdOs.style.color = "var(--cyan)";
    tdOs.textContent = n.os || "Unknown";

    const tdRtt = document.createElement("td");
    tdRtt.textContent = n.rtt_ms != null ? n.rtt_ms + " ms" : "-";

    const tdPorts = document.createElement("td");
    const pArr = n.open_ports || [];
    tdPorts.textContent = pArr.length ? pArr.map(p => `${p.port}(${p.service})`).join(", ") : "-";
    if (n.risky_ports && n.risky_ports.length) tdPorts.style.color = "var(--red)";

    [tdIp, tdMac, tdRole, tdVend, tdHost, tdOs, tdRtt, tdPorts].forEach(td => tr.appendChild(td));
    tbody.appendChild(tr);
  });
  tbl.appendChild(tbody);
  panel.appendChild(tbl);
}

function copyText(text, msg) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(msg)).catch(() => fallbackCopy(text, msg));
  } else {
    fallbackCopy(text, msg);
  }
}

function fallbackCopy(text, msg) {
  const ta = document.createElement("textarea");
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); showToast(msg); } catch (e) {}
  document.body.removeChild(ta);
}

function copyMermaid() {
  copyText(MERMAID_TEXT, "📋 คัดลอก Mermaid Diagram แล้ว!");
}

function buildStandaloneSVG() {
  const bbox = viewport.getBBox();
  const pad = 40;
  const w = Math.max(400, Math.ceil(bbox.width + pad * 2));
  const h = Math.max(300, Math.ceil(bbox.height + pad * 2));
  const clone = svg.cloneNode(true);
  clone.setAttribute("width", w);
  clone.setAttribute("height", h);
  clone.setAttribute("viewBox", `${bbox.x - pad} ${bbox.y - pad} ${w} ${h}`);
  const vp = clone.querySelector("#viewport");
  if (vp) vp.setAttribute("transform", "");
  const bg = svgEl("rect", { x: bbox.x - pad, y: bbox.y - pad, width: w, height: h, fill: "#0d1117" });
  clone.insertBefore(bg, clone.firstChild);
  const style = svgEl("style");
  style.textContent = `
    text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .edge-path { fill: none; stroke: #3b4452; stroke-width: 1.5; }
    .edge-path.wan { stroke: #58a6ff; stroke-dasharray: 6 4; stroke-width: 2; }
    .edge-path.uplink { stroke: #58a6ff; stroke-width: 2.2; }
    .cluster-box { fill: rgba(22, 27, 34, 0.72); stroke: #30363d; stroke-width: 1.2; rx: 12; }
  `;
  clone.insertBefore(style, clone.firstChild);
  const ser = new XMLSerializer().serializeToString(clone);
  return { svgStr: ser, width: w, height: h };
}

function _exportBaseName() {
  const raw = (TOPO.meta && TOPO.meta.network_name) ? String(TOPO.meta.network_name).trim() : "";
  const safe = raw.replace(/\s+/g, "_").replace(/[^A-Za-z0-9._\-\u0E00-\u0E7F]/g, "_").replace(/^_+|_+$/g, "");
  return safe || "network_topology";
}

function downloadSVG() {
  const { svgStr } = buildStandaloneSVG();
  const blob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = _exportBaseName() + ".svg";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
  showToast("⬇ ดาวน์โหลด SVG แล้ว");
}

function downloadPNG() {
  const { svgStr, width, height } = buildStandaloneSVG();
  const img = new Image();
  const blob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  img.onload = () => {
    const scaleFactor = Math.min(2, 4096 / Math.max(width, height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(width * scaleFactor);
    canvas.height = Math.round(height * scaleFactor);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#0d1117";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.scale(scaleFactor, scaleFactor);
    ctx.drawImage(img, 0, 0);
    URL.revokeObjectURL(url);
    const a = document.createElement("a");
    a.href = canvas.toDataURL("image/png");
    a.download = _exportBaseName() + ".png";
    a.click();
    showToast("⬇ ดาวน์โหลด PNG แล้ว");
  };
  img.src = url;
}

canvasWrap.addEventListener("mousedown", (ev) => {
  if (ev.target.closest(".node-g") || tableOpen) return;
  isPanning = true;
  canvasWrap.classList.add("panning");
  panStartX = ev.clientX - panX;
  panStartY = ev.clientY - panY;
});

window.addEventListener("mousemove", (ev) => {
  if (dragNodeId) {
    const pt = clientToWorld(ev.clientX, ev.clientY);
    const base = getPos(dragNodeId);
    const nx = pt.x + dragOffX;
    const ny = pt.y + dragOffY;
    if (Math.abs(nx - base.x) > 2 || Math.abs(ny - base.y) > 2) dragMoved = true;
    customPos[dragNodeId] = { ...base, x: nx, y: ny };
    const g = nodesLayer.querySelector(`.node-g[data-id="${dragNodeId}"]`);
    if (g) g.setAttribute("transform", `translate(${nx}, ${ny})`);
    updateEdgesForNode(dragNodeId);
    return;
  }
  if (!isPanning) return;
  panX = ev.clientX - panStartX;
  panY = ev.clientY - panStartY;
  updateTransform();
});

window.addEventListener("mouseup", () => {
  isPanning = false;
  dragNodeId = null;
  canvasWrap.classList.remove("panning");
});

canvasWrap.addEventListener("wheel", (ev) => {
  if (tableOpen) return;
  ev.preventDefault();
  zoomBy(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX, ev.clientY);
}, { passive: false });

window.addEventListener("resize", () => { if (!tableOpen) fitView(); });

initHeader();
initFilters();
rebuildAndRender(true);
</script>
</body>
</html>
"""


def render_html_map_str(topo):
    """สร้าง HTML string ของแผนผัง Interactive HTML5/SVG Network Topology Map"""
    mermaid_str = generate_mermaid(topo)
    safe_topo_json = json.dumps(topo, ensure_ascii=False).replace("</", "<\\/")
    safe_mmd_json = json.dumps(mermaid_str, ensure_ascii=False).replace("</", "<\\/")

    html_out = HTML_MAP_TEMPLATE.replace("__TOPO_JSON__", safe_topo_json)
    return html_out.replace("__MERMAID_JSON__", safe_mmd_json)


def generate_html_map(topo, output_file):
    """สร้างไฟล์ Interactive HTML5/SVG Network Topology Map (Offline 100%)"""
    output_file = out_path(output_file)
    parent = os.path.dirname(output_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    html_out = render_html_map_str(topo)
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_out)
    return output_file


def export_topology_json(topo, filename):
    filename = out_path(filename)
    parent = os.path.dirname(filename)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(topo, f, indent=2, ensure_ascii=False)
    return filename


def enrich_topology_snmp(
    topo,
    *,
    switch_ip="",
    router_ip="",
    community="public",
    port=161,
    include_switch_map=True,
    include_routes=True,
    client=None,
):
    """เสริมข้อมูล Topology ด้วย Switch Port/VLAN (BRIDGE/Q-BRIDGE-MIB) และ Router Subnets"""
    if not topo or not isinstance(topo, dict):
        return topo
    meta = topo.setdefault("meta", {})
    nodes = topo.get("nodes", [])
    gw_ip = router_ip.strip() or (meta.get("gateway_ip") or "")

    if include_switch_map and switch_ip.strip():
        try:
            sw_res = switch_port_mapper(
                switch_ip.strip(),
                community=community,
                router_ip=gw_ip,
                port=port,
                cisco_vlan_indexing=True,
                client=client,
            )
            mappings = sw_res.get("rows", [])
            meta["switch_mappings"] = mappings
            by_mac = {}
            by_ip = {}
            for m in mappings:
                try:
                    by_mac[normalize_mac(m["mac"])] = m
                except Exception:
                    pass
                if m.get("ip"):
                    by_ip[m["ip"]] = m
            for node in nodes:
                hit = None
                if node.get("mac") and node["mac"] != "N/A":
                    try:
                        hit = by_mac.get(normalize_mac(node["mac"]))
                    except Exception:
                        hit = None
                if hit is None and node.get("ip"):
                    hit = by_ip.get(node["ip"])
                if hit is not None:
                    node["switch_port"] = hit.get("switch_port")
                    node["if_name"] = hit.get("if_name", "")
                    node["vlan"] = hit.get("vlan", "")
                    node["port_speed"] = hit.get("speed", "-")
        except Exception as exc:
            meta["switch_map_error"] = str(exc)

    if include_routes and gw_ip:
        try:
            rt_res = subnet_list(gw_ip, community=community, port=port, client=client)
            meta["routes"] = rt_res.get("rows", [])
        except Exception as exc:
            meta["routes_error"] = str(exc)

    return topo


def export_mermaid_file(topo, filename):
    filename = out_path(filename)
    parent = os.path.dirname(filename)
    if parent:
        os.makedirs(parent, exist_ok=True)
    content = generate_mermaid(topo)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(content)
    return filename


# ─── Interactive Menu & CLI ─────────────────────────────────────────

def _save_and_present(topo, html_path=None, json_path=None, mermaid_path=None, open_browser=True):
    """แสดง ASCII Topology + บันทึกไฟล์ HTML/JSON/Mermaid + เปิด Browser"""
    print_ascii_topology(topo)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_net = sanitize_network_name((topo.get("meta") or {}).get("network_name"))
    prefix = f"{safe_net}_" if safe_net else "network_map_"
    html_file = out_path(html_path or f"{prefix}{ts}.html")
    generate_html_map(topo, html_file)
    print(f"  {Colors.GREEN}✅ สร้างแผนผัง Interactive HTML : {Colors.BOLD}{html_file}{Colors.RESET}")

    if json_path is not False:
        j_file = out_path(json_path or f"{prefix}{ts}.json")
        export_topology_json(topo, j_file)
        print(f"  {Colors.GREEN}✅ บันทึกข้อมูล Topology JSON : {Colors.BOLD}{j_file}{Colors.RESET}")

    if mermaid_path:
        mermaid_path = out_path(mermaid_path)
        export_mermaid_file(topo, mermaid_path)
        print(f"  {Colors.GREEN}✅ สร้างไฟล์ Mermaid Diagram  : {Colors.BOLD}{mermaid_path}{Colors.RESET}")

    if open_browser:
        try:
            webbrowser.open(f"file://{os.path.abspath(html_file)}")
            print(f"  {Colors.DIM}🌐 กำลังเปิดแผนผังใน Web Browser...{Colors.RESET}")
        except Exception:
            pass


def save_outputs(topo, html_out=None, json_out=None, mermaid_out=None, open_browser=True):
    """บันทึกผลลัพธ์ Topology Map (HTML/JSON/Mermaid) และแสดงผลบน Terminal/Browser"""
    _save_and_present(
        topo,
        html_path=html_out,
        json_path=json_out,
        mermaid_path=mermaid_out,
        open_browser=open_browser,
    )


def _pick_scan_file():
    """เลือกไฟล์ CSV/JSON ในโฟลเดอร์ปัจจุบันเพื่อนำมาสร้างแผนผัง"""
    files = find_inputs("*.json", "*.csv")
    if not files:
        print(f"\n  {Colors.YELLOW}⚠️  ไม่พบไฟล์ .json หรือ .csv ในโฟลเดอร์ปัจจุบัน{Colors.RESET}")
        manual = input(f"  {Colors.BOLD}ระบุ path ของไฟล์ (หรือกด Enter เพื่อยกเลิก): {Colors.RESET}").strip()
        return manual or None

    print(f"\n  {Colors.BOLD}📂 พบไฟล์ผลสแกน:{Colors.RESET}")
    for idx, fname in enumerate(files, 1):
        size = os.path.getsize(fname)
        print(f"    {Colors.CYAN}[{idx}]{Colors.RESET} {fname} {Colors.DIM}({size:,} bytes){Colors.RESET}")
    print(f"    {Colors.DIM}[0] ยกเลิก หรือพิมพ์ path ไฟล์เอง{Colors.RESET}")

    pick = input(f"\n  {Colors.BOLD}เลือกไฟล์ [1-{len(files)}]: {Colors.RESET}").strip()
    if not pick or pick == "0":
        return None
    if pick.isdigit():
        i = int(pick) - 1
        if 0 <= i < len(files):
            return files[i]
    return pick


def interactive_menu():
    net_info = get_local_network_info(detect_public_ip=True)
    pub_disp = net_info.get("public_ip") or "Offline / ไม่พบการเชื่อมต่อ"
    pub_extra = " · ".join(v for v in (net_info.get("public_isp"), net_info.get("public_location")) if v)
    if pub_extra and net_info.get("public_ip"):
        pub_disp = f"{pub_disp} ({pub_extra})"
    while True:
        print(f"""
{Colors.BOLD}  📡 ข้อมูลเครือข่ายปัจจุบัน:{Colors.RESET}
  {Colors.DIM}├─{Colors.RESET} Public IP : {Colors.MAGENTA}{pub_disp}{Colors.RESET}
  {Colors.DIM}├─{Colors.RESET} Local IP  : {Colors.GREEN}{net_info['local_ip']}{Colors.RESET}  (MAC: {Colors.YELLOW}{net_info['local_mac']}{Colors.RESET})
  {Colors.DIM}├─{Colors.RESET} Gateway   : {Colors.CYAN}{net_info['gateway_ip'] or 'Auto-detect'}{Colors.RESET}  (Interface: {net_info['interface']})
  {Colors.DIM}└─{Colors.RESET} Subnet    : {Colors.BLUE}{net_info['subnet_cidr']}{Colors.RESET}

{Colors.BOLD}  🎯 เลือกโหมดการทำงาน:{Colors.RESET}
  {Colors.CYAN}┌──────────────────────────────────────────────────────────────────┐{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[1]{Colors.RESET} 🌐 สแกน Subnet ปัจจุบัน + สร้างแผนผัง ({net_info['subnet_cidr']})
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[2]{Colors.RESET} 🧭 ระบุ Subnet / Range เอง (รองรับหลาย Subnet คั่นด้วย ,)
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[3]{Colors.RESET} ⚡ สแกนแบบเร็ว (Fast Mode — ข้ามการสแกน Port)
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[4]{Colors.RESET} 📂 สร้างแผนผังจากไฟล์ผลสแกนเดิม (.json / .csv)
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[0]{Colors.RESET} ❌ ออกจากโปรแกรม
  {Colors.CYAN}└──────────────────────────────────────────────────────────────────┘{Colors.RESET}
""")
        choice = input(f"  {Colors.BOLD}เลือก [{Colors.CYAN}0-4{Colors.RESET}{Colors.BOLD}]: {Colors.RESET}").strip()

        if choice == "0":
            print(f"\n{Colors.CYAN}  👋 ออกจาก Network Topology Mapper เรียบร้อย{Colors.RESET}\n")
            break

        elif choice == "1":
            trace_ans = input(f"  {Colors.BOLD}เพิ่มการตรวจสอบเส้นทาง Upstream (Traceroute)? [y/N]: {Colors.RESET}").strip().lower()
            topo = scan_targets_for_map(net_info["subnet_cidr"], scan_ports=True, trace=(trace_ans == "y"))
            if topo:
                mmd_ans = input(f"  {Colors.BOLD}Export Mermaid Diagram (.mmd) ด้วยหรือไม่? [y/N]: {Colors.RESET}").strip().lower()
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                _save_and_present(topo, mermaid_path=(f"network_map_{ts}.mmd" if mmd_ans == "y" else None))

        elif choice == "2":
            print(f"\n  {Colors.DIM}ตัวอย่าง: 192.168.1.0/24  หรือ  192.168.1.0/24, 192.168.101.0/24  หรือ  10.0.0.1-50{Colors.RESET}")
            target = input(f"  {Colors.BOLD}Target(s): {Colors.RESET}").strip()
            if not target:
                continue
            ports_ans = input(f"  {Colors.BOLD}สแกนพอร์ตสำคัญด้วยหรือไม่? [Y/n]: {Colors.RESET}").strip().lower()
            trace_ans = input(f"  {Colors.BOLD}เพิ่ม Traceroute Upstream Hops? [y/N]: {Colors.RESET}").strip().lower()
            topo = scan_targets_for_map(target, scan_ports=(ports_ans != "n"), trace=(trace_ans == "y"))
            if topo:
                mmd_ans = input(f"  {Colors.BOLD}Export Mermaid Diagram (.mmd) ด้วยหรือไม่? [y/N]: {Colors.RESET}").strip().lower()
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                _save_and_present(topo, mermaid_path=(f"network_map_{ts}.mmd" if mmd_ans == "y" else None))

        elif choice == "3":
            target = input(f"  {Colors.BOLD}Subnet [{net_info['subnet_cidr']}]: {Colors.RESET}").strip() or net_info["subnet_cidr"]
            topo = scan_targets_for_map(target, scan_ports=False, trace=False)
            if topo:
                _save_and_present(topo)

        elif choice == "4":
            fpath = _pick_scan_file()
            if not fpath:
                continue
            try:
                hosts, extra_meta, existing_topo = load_hosts_from_file(fpath)
                if existing_topo is not None:
                    topo = existing_topo
                else:
                    if not hosts:
                        print(f"  {Colors.YELLOW}⚠️  ไม่พบข้อมูลอุปกรณ์ในไฟล์ {fpath}{Colors.RESET}")
                        continue
                    topo = build_topology_data(hosts, meta=extra_meta)
                mmd_ans = input(f"  {Colors.BOLD}Export Mermaid Diagram (.mmd) ด้วยหรือไม่? [y/N]: {Colors.RESET}").strip().lower()
                base = os.path.splitext(os.path.basename(fpath))[0]
                _save_and_present(
                    topo,
                    html_path=out_path(f"{os.path.basename(base)}_map.html"),
                    json_path=f"{os.path.basename(base)}_topology.json",
                    mermaid_path=(f"{os.path.basename(base)}_map.mmd" if mmd_ans == "y" else None),
                )
            except Exception as e:
                print(f"  {Colors.RED}❌ โหลดไฟล์ไม่สำเร็จ: {e}{Colors.RESET}")

        else:
            print(f"  {Colors.RED}❌ ตัวเลือกไม่ถูกต้อง{Colors.RESET}")


def main():
    if platform.system().lower() == "windows":
        os.system("")

    parser = argparse.ArgumentParser(
        description="NE_Scan — Network Topology Mapper & Scanner (ASCII + Interactive HTML + Mermaid)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 network_mapper.py                                      # Interactive menu
  python3 network_mapper.py -t 192.168.1.0/24                    # Scan subnet & build topology map
  python3 network_mapper.py -t 192.168.1.0/24,192.168.2.0/24     # Multi-subnet topology map
  python3 network_mapper.py -t 192.168.1.0/24 --no-ports --trace # Fast scan + upstream hops
  python3 network_mapper.py -i hik.csv -o hik_map.html           # Build map from existing CSV/JSON
  python3 network_mapper.py -i scan.json --mermaid map.mmd       # Export Mermaid diagram
        """,
    )
    parser.add_argument("-t", "--target", help="Target IP / CIDR / Range (รองรับหลาย Subnet คั่นด้วย ,)")
    parser.add_argument("-i", "--input", help="สร้างแผนผังจากไฟล์ผลสแกนเดิม (.csv หรือ .json)")
    parser.add_argument("-o", "--output", help="ไฟล์ Output HTML (default: network_map_<timestamp>.html)")
    parser.add_argument("--name", default="", help="ตั้งชื่อเครือข่ายที่สแกน (ใช้ในหัวแผนผังและชื่อไฟล์)")
    parser.add_argument("--online-oui", action="store_true", help="ค้นหา Vendor ออนไลน์สำหรับ MAC ที่ไม่พบในฐานข้อมูลเครื่อง")
    parser.add_argument("--json", dest="json_out", help="ไฟล์ Output Topology JSON")
    parser.add_argument("--mermaid", help="Export แผนผังเป็นไฟล์ Mermaid (.mmd)")
    parser.add_argument("--no-ports", action="store_true", help="ข้ามการสแกนพอร์ต (สแกนเร็วขึ้น)")
    parser.add_argument("--trace", action="store_true", help="เพิ่มเส้นทาง Upstream Hops ด้วย Traceroute")
    parser.add_argument("--no-public-ip", action="store_true", help="ไม่ต้องตรวจสอบ Public IP (โหมด Offline)")
    parser.add_argument("--threads", type=int, default=100, help="จำนวน threads สำหรับสแกน (default: 100)")
    parser.add_argument("--no-open", action="store_true", help="ไม่ต้องเปิด Web Browser อัตโนมัติ")
    parser.add_argument("--snmp-community", default="public", help="SNMP Community สำหรับเสริมข้อมูล Switch/Router")
    parser.add_argument("--switch-ip", default="", help="IP ของ Switch สำหรับแมปพอร์ต/VLAN (SNMP)")
    parser.add_argument("--router-ip", default="", help="IP ของ Router สำหรับดึง Subnet/Route (SNMP)")
    parser.add_argument("--switch-map", action="store_true", help="เสริมข้อมูล Switch Port/VLAN บนแผนผัง")
    parser.add_argument("--routes", action="store_true", help="ดึงเส้นทาง Subnet จาก Router บนแผนผัง")

    args = parser.parse_args()

    print_banner()

    if args.input:
        try:
            hosts, extra_meta, existing_topo = load_hosts_from_file(args.input, online_oui=args.online_oui)
            if args.name:
                extra_meta["network_name"] = args.name
            if existing_topo is not None:
                topo = existing_topo
                if args.name:
                    topo.setdefault("meta", {})["network_name"] = args.name
            else:
                if not hosts:
                    print(f"  {Colors.YELLOW}⚠️  ไม่พบข้อมูลอุปกรณ์ในไฟล์ {args.input}{Colors.RESET}")
                    sys.exit(1)
                topo = build_topology_data(hosts, meta=extra_meta)
            if args.switch_map or args.routes or args.switch_ip or args.router_ip:
                enrich_topology_snmp(
                    topo,
                    switch_ip=args.switch_ip,
                    router_ip=args.router_ip,
                    community=args.snmp_community,
                    include_switch_map=bool(args.switch_map or args.switch_ip),
                    include_routes=bool(args.routes or args.router_ip),
                )
            _save_and_present(
                topo,
                html_path=args.output,
                json_path=args.json_out if args.json_out is not None else False,
                mermaid_path=args.mermaid,
                open_browser=not args.no_open,
            )
        except Exception as e:
            print(f"  {Colors.RED}❌ Error: {e}{Colors.RESET}")
            sys.exit(1)
        return

    if args.target:
        topo = scan_targets_for_map(
            args.target,
            scan_ports=not args.no_ports,
            max_threads=max(1, min(args.threads, 500)),
            trace=args.trace,
            detect_public_ip=not args.no_public_ip,
            network_name=args.name,
            online_oui=args.online_oui,
        )
        if topo:
            if args.switch_map or args.routes or args.switch_ip or args.router_ip:
                enrich_topology_snmp(
                    topo,
                    switch_ip=args.switch_ip,
                    router_ip=args.router_ip,
                    community=args.snmp_community,
                    include_switch_map=bool(args.switch_map or args.switch_ip),
                    include_routes=bool(args.routes or args.router_ip),
                )
            _save_and_present(
                topo,
                html_path=args.output,
                json_path=args.json_out,
                mermaid_path=args.mermaid,
                open_browser=not args.no_open,
            )
        return

    if platform.system().lower() != "windows" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print(f"  {Colors.YELLOW}⚠️  แนะนำให้รันด้วย sudo เพื่อดึง MAC Address ได้แม่นยำขึ้น{Colors.RESET}")
    interactive_menu()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n  {Colors.CYAN}👋 ออกจาก Network Topology Mapper เรียบร้อย{Colors.RESET}\n")
        sys.exit(0)
