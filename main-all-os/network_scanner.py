#!/usr/bin/env python3
"""
Network Scanner Tool
====================
สแกนเครือข่ายเพื่อค้นหาอุปกรณ์ที่ออนไลน์ แสดง IP, MAC Address,
Hostname และประเภทอุปกรณ์ (Vendor) รองรับการสแกนทั้ง Class A/B/C

ต้องการสิทธิ์ root/admin เพื่อดึง MAC Address ผ่าน ARP

Usage:
    sudo python3 network_scanner.py
"""

from ne_paths import out_path, find_inputs
from ne_version import APP_VERSION, format_version_banner
from mac_ip_db import OUI_DATABASE, classify_ip, get_db_stats, lookup_vendor as _db_lookup_vendor
import argparse
import csv
import subprocess
import platform
import socket
import ipaddress
import concurrent.futures
import re
import sys
import time
import os
import json
from datetime import datetime

# ─── สี Terminal ────────────────────────────────────────────────────


class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    UNDERLINE = '\033[4m'
    RESET = '\033[0m'


# ─── OUI Database (Unified from mac_ip_db.py) ──────────────────────
# Imported above as OUI_DATABASE (same dict reference for mock compatibility)

# ─── ฟังก์ชันหลัก ──────────────────────────────────────────────────

def clear_screen():
    """ล้างหน้าจอ Terminal"""
    os.system('cls' if os.name == 'nt' else 'clear')


def print_banner():
    """แสดง Banner"""
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     ███╗   ██╗███████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗    ║
║     ████╗  ██║██╔════╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║    ║
║     ██╔██╗ ██║█████╗      ███████╗██║     ███████║██╔██╗ ██║    ║
║     ██║╚██╗██║██╔══╝      ╚════██║██║     ██╔══██║██║╚██╗██║    ║
║     ██║ ╚████║███████╗    ███████║╚██████╗██║  ██║██║ ╚████║    ║
║     ╚═╝  ╚═══╝╚══════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝    ║
║                                                                  ║
║           {Colors.YELLOW}{f"Network Equipment Scanner {format_version_banner()}":<48}{Colors.CYAN}       ║
║           {Colors.DIM}Scan · Discover · Identify{Colors.RESET}{Colors.CYAN}{Colors.BOLD}                        ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)


def get_local_ip():
    """ดึง IP ของเครื่องปัจจุบัน"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ping_host(ip_str, timeout=1):
    """Ping ไปยัง host เพื่อเช็คว่าออนไลน์หรือไม่"""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip_str]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), ip_str]
    else:  # Linux
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip_str]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 2
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, Exception):
        return False


def get_mac_address(ip_str):
    """ดึง MAC Address จาก ARP table"""
    system = platform.system().lower()
    try:
        if system == "windows":
            result = subprocess.run(
                ["arp", "-a", ip_str],
                capture_output=True, text=True, timeout=5
            )
            # Windows ARP format: 192.168.1.1   00-aa-bb-cc-dd-ee   dynamic
            match = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", result.stdout)
        else:
            result = subprocess.run(
                ["arp", "-n", ip_str],
                capture_output=True, text=True, timeout=5
            )
            # macOS/Linux ARP format
            match = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", result.stdout)

        if match:
            mac = match.group(0).upper()
            # Normalize: ensure each octet is 2 digits, use colon
            parts = re.split(r'[:-]', mac)
            mac = ":".join(p.zfill(2) for p in parts)
            return mac
    except Exception:
        pass
    return "N/A"


def get_hostname(ip_str):
    """แปลง IP เป็น Hostname (Reverse DNS)"""
    try:
        hostname = socket.gethostbyaddr(ip_str)[0]
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return "N/A"


def lookup_vendor(mac_address):
    """หา Vendor จาก OUI (รองรับ 4, 3.5, 3, 2 octets + Cache + Private/Randomized MAC)"""
    return _db_lookup_vendor(mac_address, db=OUI_DATABASE)


def detect_device_type(hostname, vendor, open_ports=None):
    """คาดเดาประเภทอุปกรณ์จากข้อมูลที่มี"""
    hostname_lower = hostname.lower() if hostname != "N/A" else ""
    vendor_lower = vendor.lower()

    # ─── IP Camera / CCTV (ตรวจจับก่อน เพราะเป็นงานหลัก) ─────────
    camera_vendors = ["hikvision", "hilook", "dahua", "axis communications", "uniview", "reolink"]
    camera_hostnames = ["ipcam", "camera", "nvr", "dvr", "hik", "dahua", "cam-", "cam.", "hikvision", "hikv"]
    if any(kw in vendor_lower for kw in camera_vendors):
        brand = vendor.split('/')[0] if '/' in vendor else vendor
        return f"📹 IP Camera ({brand})"
    if any(kw in hostname_lower for kw in camera_hostnames):
        return "📹 IP Camera/NVR"

    # Firewall / Router / Gateway
    if any(kw in vendor_lower for kw in ["fortinet", "palo alto", "sophos"]):
        return "🛡️  Firewall/Gateway"
    router_keywords = ["gateway", "router", "gw", "mikrotik", "ubiquiti", "openwrt"]
    if any(kw in hostname_lower for kw in router_keywords):
        return "🌐 Router/Gateway"
    if any(kw in vendor_lower for kw in ["cisco", "mikrotik", "juniper",
           "ubiquiti", "linksys", "netgear", "tp-link", "d-link", "asus router",
           "aruba", "zyxel", "ruijie", "meraki", "ruckus"]):
        return "🌐 Router/Switch"

    # Access Point
    ap_keywords = ["ap", "access", "wifi", "wireless"]
    if any(kw in hostname_lower for kw in ap_keywords):
        return "📡 Access Point"

    # Printer
    printer_keywords = ["printer", "print", "prn", "hp-", "epson", "canon", "brother"]
    if any(kw in hostname_lower for kw in printer_keywords) or any(
            kw in vendor_lower for kw in ["brother", "canon", "epson", "ricoh", "kyocera", "zebra"]):
        return "🖨️  Printer"

    # Server
    server_keywords = ["server", "srv", "nas", "storage", "esxi", "vcenter", "dc-", "ad-"]
    if any(kw in hostname_lower for kw in server_keywords):
        return "🖥️  Server"
    if any(kw in vendor_lower for kw in ["synology", "qnap"]):
        return "💾 NAS/Storage"
    if any(kw in vendor_lower for kw in ["dell", "ibm", "hewlett", "supermicro"]):
        return "🖥️  Server/Workstation"

    # Virtual Machine
    vm_keywords = ["vm", "virtual"]
    if any(kw in hostname_lower for kw in vm_keywords) or any(
            kw in vendor_lower for kw in ["vmware", "virtualbox", "qemu", "kvm", "xen", "hyper-v", "proxmox"]):
        return "☁️  Virtual Machine"

    # IoT / Smart Device / Satellite
    if any(kw in vendor_lower for kw in ["espressif", "tuya", "shelly"]):
        return "🔌 IoT / Smart Device"
    if any(kw in vendor_lower for kw in ["starlink", "spacex"]):
        return "🛰️  Starlink / Satellite"

    # Docker
    if "docker" in vendor_lower:
        return "🐳 Docker Container"

    # Mobile
    mobile_keywords = ["iphone", "ipad", "android", "galaxy", "pixel", "oneplus"]
    if any(kw in hostname_lower for kw in mobile_keywords):
        return "📱 Mobile Device"
    if any(kw in vendor_lower for kw in ["samsung", "xiaomi", "huawei", "sony", "oneplus"]):
        return "📱 Mobile/IoT Device"

    # Apple Device
    if "apple" in vendor_lower:
        if any(kw in hostname_lower for kw in ["macbook", "imac", "mac-", "mac."]):
            return "💻 Mac Computer"
        return "🍎 Apple Device"

    # Raspberry Pi
    if "raspberry" in vendor_lower:
        return "🍓 Raspberry Pi"

    # Private / Randomized MAC
    if "private/randomized mac" in vendor_lower:
        return "📱 Mobile/Wi-Fi (Private MAC)"

    # Intel / Lenovo Desktop/Laptop
    if "intel" in vendor_lower or "lenovo" in vendor_lower:
        return "💻 PC/Laptop"

    # ASUSTek
    if "asustek" in vendor_lower:
        return "💻 PC/Router (ASUS)"

    # Realtek
    if "realtek" in vendor_lower:
        return "💻 PC/Embedded"

    # Sun/Oracle
    if "sun" in vendor_lower or "oracle" in vendor_lower:
        return "🖥️  Server (Oracle/Sun)"

    # Unknown
    if vendor != "Unknown":
        return f"📦 Device ({vendor})"

    return "❓ Unknown Device"


def detect_windows_version(ip_str):
    """ระบุ Windows Version รายละเอียดผ่าน HTTP IIS Header หรือ SMB/RPC Probe"""
    # 1. Probe HTTP Server Header (Microsoft-IIS)
    for port in (80, 443, 8080, 8000):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                s.connect((ip_str, port))
                s.sendall(f"HEAD / HTTP/1.1\r\nHost: {ip_str}\r\nConnection: close\r\n\r\n".encode())
                data = s.recv(1024).decode('utf-8', errors='ignore')
                iis_match = re.search(r'Server:\s*Microsoft-IIS/([\d\.]+)', data, re.IGNORECASE)
                if iis_match:
                    ver = iis_match.group(1)
                    if ver == "10.0":
                        return "Windows 10/11/Server 2016+"
                    elif ver == "8.5":
                        return "Windows 8.1 / Server 2012 R2"
                    elif ver == "8.0":
                        return "Windows 8 / Server 2012"
                    elif ver == "7.5":
                        return "Windows 7 / Server 2008 R2"
                    elif ver == "7.0":
                        return "Windows Vista / Server 2008"
                    elif ver == "6.0":
                        return "Windows Server 2003"
                    return f"Windows (IIS/{ver})"
        except Exception:
            pass

    # 2. Probe SMB / NetBIOS (Port 445 / 139)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex((ip_str, 445)) == 0:
                neg_req = b"\x00\x00\x00\x2f\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x0c\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00"
                s.sendall(neg_req)
                resp = s.recv(1024)
                resp_str = resp.decode('latin1', errors='ignore')
                if "Windows 10" in resp_str or "Windows 11" in resp_str:
                    return "Windows 10/11"
                elif "Windows Server 2022" in resp_str or "Windows Server 2019" in resp_str:
                    return "Windows Server 2019/2022"
                elif "Windows Server 2016" in resp_str:
                    return "Windows Server 2016"
                elif "Windows 7" in resp_str or "Server 2008 R2" in resp_str:
                    return "Windows 7 / Server 2008 R2"
                elif "Windows 8" in resp_str or "Server 2012" in resp_str:
                    return "Windows 8 / Server 2012"
                return "Windows (SMB)"
    except Exception:
        pass

    return "Windows"


def detect_os_ttl(ip_str, timeout=1):
    """ตรวจสอบ OS จาก TTL ของ ping response พร้อมระบุรายละเอียด Windows Version"""
    system = platform.system().lower()
    try:
        if system == "windows":
            cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip_str]
        elif system == "darwin":
            cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), ip_str]
        else:
            cmd = ["ping", "-c", "1", "-W", str(timeout), ip_str]

        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 2)
        output = result.stdout.decode('utf-8', errors='ignore')

        ttl_match = re.search(r'ttl[=\s](\d+)', output, re.IGNORECASE)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64:
                return "Linux/Unix"
            elif ttl <= 128:
                return detect_windows_version(ip_str)
            elif ttl <= 255:
                return "Network Device"
    except Exception:
        pass
    return "Unknown"


def check_port_open(ip_str, ports=(80, 443, 554, 8000, 37777, 8080, 445, 22, 139), timeout=0.2):
    """เช็คว่าเปิดพอร์ตที่ใช้บ่อยหรือไม่ (สำหรับเครื่อง/กล้องที่บล็อก ICMP Ping)"""
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip_str, port)) == 0:
                    return True
        except Exception:
            pass
    return False


def scan_host(ip_str):
    """สแกน host เดียว - คืนค่าผลลัพธ์แบบ Multi-stage (Ping -> TCP Probe -> ARP Check)"""
    online = ping_host(ip_str)

    # หาก Ping ไม่ตอบสนอง ลองตรวจจับด้วย TCP Port Probe (สำหรับอุปกรณ์ที่ตั้ง Firewall บล็อก Ping)
    if not online:
        if check_port_open(ip_str):
            online = True

    # ดึง MAC Address จาก ARP Table
    mac = get_mac_address(ip_str)

    # หากมีข้อมูลใน ARP Table แปลว่าอุปกรณ์เชื่อมต่อบน LAN จริง
    if not online and mac != "N/A" and mac != "00:00:00:00:00:00":
        online = True

    if online:
        hostname = get_hostname(ip_str)
        vendor = lookup_vendor(mac)
        device_type = detect_device_type(hostname, vendor)
        os_guess = detect_os_ttl(ip_str)
        return {
            "ip": ip_str,
            "mac": mac,
            "hostname": hostname,
            "vendor": vendor,
            "device_type": device_type,
            "os": os_guess,
            "status": "Online"
        }
    return None


def get_subnet_class(ip_str):
    """คืนค่า class ของ IP"""
    first_octet = int(ip_str.split('.')[0])
    if first_octet < 128:
        return "A", "/8", 16777214
    elif first_octet < 192:
        return "B", "/16", 65534
    elif first_octet < 224:
        return "C", "/24", 254
    else:
        return "D/E", "N/A", 0


def _ip_sort_key(ip_str):
    """Key สำหรับเรียงลำดับ IPv4 และ IPv6 อย่างปลอดภัย"""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
        return (0, addr.version, int(addr), str(ip_str))
    except ValueError:
        return (1, 0, 0, str(ip_str))


def _csv_safe(value):
    """ป้องกัน CSV Formula Injection (prefix '=','+','-','@','\\t','\\r','\\n' หรือ leading whitespace ก่อน formula char)"""
    text = "" if value is None else str(value)
    if not text:
        return text
    stripped = text.lstrip(" \t\r\n")
    if text[0] in ("\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return "'" + text
    return text


def parse_target(target_input):
    """แปลง input ของผู้ใช้เป็น list ของ IP addresses"""
    ips = []

    target_input = target_input.strip()

    # CIDR notation (e.g., 192.168.1.0/24)
    if '/' in target_input:
        try:
            network = ipaddress.ip_network(target_input, strict=False)
            ips = [str(ip) for ip in network.hosts()]
        except ValueError as e:
            print(f"{Colors.RED}  ❌ Invalid CIDR: {e}{Colors.RESET}")
            return []

    # Range notation (e.g., 192.168.1.1-254)
    elif '-' in target_input:
        try:
            parts = target_input.split('-')
            if len(parts) != 2:
                print(f"{Colors.RED}  ❌ Invalid range format. Use: 192.168.1.1-254{Colors.RESET}")
                return []
            base_ip_parts = parts[0].strip().split('.')
            end = int(parts[1].strip())

            if len(base_ip_parts) == 4:
                octets = [int(o) for o in base_ip_parts]
                if any(o < 0 or o > 255 for o in octets) or end < 0 or end > 255:
                    print(f"{Colors.RED}  ❌ Invalid IPv4 octet/range (must be 0-255){Colors.RESET}")
                    return []
                start = octets[3]
                if start > end:
                    print(f"{Colors.RED}  ❌ Invalid range: start ({start}) > end ({end}){Colors.RESET}")
                    return []
                base = '.'.join(str(o) for o in octets[:3])
                for i in range(start, end + 1):
                    ips.append(f"{base}.{i}")
            else:
                print(f"{Colors.RED}  ❌ Invalid range format{Colors.RESET}")
        except (ValueError, IndexError):
            print(f"{Colors.RED}  ❌ Invalid range format. Use: 192.168.1.1-254{Colors.RESET}")

    # Single IP (IPv4 or IPv6)
    elif re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target_input):
        try:
            addr = ipaddress.ip_address(target_input)
            ips = [str(addr)]
        except ValueError:
            print(f"{Colors.RED}  ❌ Invalid IP address: {target_input}{Colors.RESET}")
            return []

    # Partial IP with wildcard (e.g., 192.168.1.*)
    elif '*' in target_input:
        base = target_input.replace('*', '').rstrip('.')
        octets_str = base.split('.')
        try:
            octets = [int(o) for o in octets_str]
        except ValueError:
            print(f"{Colors.RED}  ❌ Invalid wildcard format{Colors.RESET}")
            return []
        if any(o < 0 or o > 255 for o in octets):
            print(f"{Colors.RED}  ❌ Invalid IPv4 octet in wildcard (must be 0-255){Colors.RESET}")
            return []
        norm_base = '.'.join(str(o) for o in octets)
        if len(octets) == 3:
            for i in range(1, 255):
                ips.append(f"{norm_base}.{i}")
        elif len(octets) == 2:
            for j in range(0, 256):
                for i in range(1, 255):
                    ips.append(f"{norm_base}.{j}.{i}")
        else:
            print(f"{Colors.RED}  ❌ Invalid wildcard format{Colors.RESET}")

    else:
        try:
            addr = ipaddress.ip_address(target_input)
            ips = [str(addr)]
        except ValueError:
            print(f"{Colors.RED}  ❌ Cannot parse target: {target_input}{Colors.RESET}")

    return ips


def print_results_table(results):
    """แสดงผลลัพธ์เป็นตาราง"""
    if not results:
        print(f"\n{Colors.YELLOW}  ⚠️  ไม่พบอุปกรณ์ที่ออนไลน์ในช่วง IP ที่ระบุ{Colors.RESET}")
        return

    results.sort(key=lambda x: _ip_sort_key(x.get('ip', '')))

    ip_w = max(max(len(r['ip']) for r in results), 15)
    mac_w = 17
    host_w = min(max(max(len(r['hostname']) for r in results), 10), 30)
    vendor_w = min(max(max(len(r['vendor']) for r in results), 8), 18)
    os_w = min(max(max(len(r.get('os', '')) for r in results), 10), 14)
    type_w = min(max(max(len(r['device_type']) for r in results), 15), 28)

    total_w = ip_w + mac_w + host_w + vendor_w + os_w + type_w + 25

    print(f"\n{Colors.CYAN}{Colors.BOLD}  {'─' * total_w}{Colors.RESET}")
    print(f"  {Colors.BOLD}{Colors.CYAN}"
          f"{'IP Address':<{ip_w}}  {'MAC Address':<{mac_w}}  "
          f"{'Hostname':<{host_w}}  {'OS':<{os_w}}  "
          f"{'Vendor':<{vendor_w}}  {'Device Type':<{type_w}}"
          f"{Colors.RESET}")
    print(f"{Colors.CYAN}  {'─' * total_w}{Colors.RESET}")

    for r in results:
        hostname_d = r['hostname'][:host_w]
        vendor_d = r['vendor'][:vendor_w]
        type_d = r['device_type'][:type_w]
        os_d = r.get('os', 'Unknown')[:os_w]

        os_color = Colors.BLUE
        if 'Windows' in os_d:
            os_color = Colors.CYAN
        elif 'Linux' in os_d:
            os_color = Colors.GREEN
        elif 'Network' in os_d:
            os_color = Colors.YELLOW

        print(f"  {Colors.GREEN}{r['ip']:<{ip_w}}{Colors.RESET}  "
              f"{Colors.YELLOW}{r['mac']:<{mac_w}}{Colors.RESET}  "
              f"{Colors.BLUE}{hostname_d:<{host_w}}{Colors.RESET}  "
              f"{os_color}{os_d:<{os_w}}{Colors.RESET}  "
              f"{Colors.DIM}{vendor_d:<{vendor_w}}{Colors.RESET}  "
              f"{type_d}")

    print(f"{Colors.CYAN}  {'─' * total_w}{Colors.RESET}")

    # ─── OS Summary ─────────────────────────────────────────────
    os_count = {}
    for r in results:
        os_n = r.get('os', 'Unknown')
        os_count[os_n] = os_count.get(os_n, 0) + 1

    print(f"\n  {Colors.BOLD}OS Summary:{Colors.RESET} ", end="")
    for os_name, count in sorted(os_count.items(), key=lambda x: -x[1]):
        print(f"{Colors.CYAN}{os_name}{Colors.RESET}: {Colors.BOLD}{count}{Colors.RESET}  ", end="")
    print()


def export_results(results, filename):
    """บันทึกผลลัพธ์เป็นไฟล์ CSV หรือ JSON"""
    filename = out_path(filename)
    if filename.endswith('.json'):
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    else:
        if not filename.endswith('.csv'):
            filename += '.csv'
        with open(filename, 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["IP Address", "MAC Address", "Hostname", "Vendor", "Device Type", "OS", "Status"])
            for r in results:
                # ลบ emoji ออกจาก device_type สำหรับ CSV
                device = re.sub(r'[^\x00-\x7F]+', '', r['device_type']).strip()
                os_val = r.get('os', 'Unknown')
                writer.writerow([
                    _csv_safe(r['ip']),
                    _csv_safe(r['mac']),
                    _csv_safe(r['hostname']),
                    _csv_safe(r['vendor']),
                    _csv_safe(device),
                    _csv_safe(os_val),
                    _csv_safe(r['status']),
                ])

    print(f"\n{Colors.GREEN}  ✅ ผลลัพธ์ถูกบันทึกไปที่: {filename}{Colors.RESET}")


def run_scan(target_ips, max_threads=100):
    """สแกน IP ทั้งหมดแบบ multi-threaded"""
    total = len(target_ips)
    results = []
    scanned = 0

    print(f"\n{Colors.CYAN}  🔍 กำลังสแกน {total} hosts...{Colors.RESET}")
    print(f"{Colors.DIM}  ใช้ {min(max_threads, total)} threads{Colors.RESET}\n")

    start_time = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_threads, total)) as executor:
        future_to_ip = {executor.submit(scan_host, ip): ip for ip in target_ips}

        for future in concurrent.futures.as_completed(future_to_ip):
            scanned += 1
            result = future.result()
            if result:
                results.append(result)
                # แสดงผลแบบ real-time
                print(f"  {Colors.GREEN}✓{Colors.RESET} [{scanned}/{total}] "
                      f"{Colors.GREEN}{result['ip']:<15}{Colors.RESET} "
                      f"{Colors.YELLOW}{result['mac']:<17}{Colors.RESET} "
                      f"{result['device_type']}")
            else:
                # Progress indicator ทุก ๆ 10%
                if scanned % max(1, total // 10) == 0:
                    pct = (scanned / total) * 100
                    print(f"  {Colors.DIM}  [{scanned}/{total}] ({pct:.0f}%) scanning...{Colors.RESET}")

    elapsed = time.time() - start_time
    print(f"\n{Colors.CYAN}  ⏱️  สแกนเสร็จใน {elapsed:.1f} วินาที{Colors.RESET}")
    print(f"{Colors.GREEN}  📊 พบอุปกรณ์ออนไลน์: {len(results)}/{total} hosts{Colors.RESET}")

    return results


def show_menu():
    """แสดงเมนูหลัก"""
    local_ip = get_local_ip()
    ip_class, cidr, host_count = get_subnet_class(local_ip)
    ip_info = classify_ip(local_ip)
    db_stats = get_db_stats()
    oui_total = db_stats["builtin_oui_count"] + db_stats["cached_oui_count"]
    subnet_base = '.'.join(local_ip.split('.')[:3])

    print(f"""
{Colors.BOLD}  📡 ข้อมูลเครื่องปัจจุบัน:{Colors.RESET}
  {Colors.DIM}├─{Colors.RESET} IP Address : {Colors.GREEN}{local_ip}{Colors.RESET} [{ip_info['scope']}]
  {Colors.DIM}├─{Colors.RESET} Class      : {Colors.YELLOW}{ip_class}{Colors.RESET} ({cidr})  |  OUI DB: {Colors.CYAN}{oui_total:,}{Colors.RESET} prefixes
  {Colors.DIM}└─{Colors.RESET} Subnet     : {Colors.CYAN}{subnet_base}.0/24{Colors.RESET}

{Colors.BOLD}  🎯 เลือกโหมดการสแกน:{Colors.RESET}
  {Colors.CYAN}┌─────────────────────────────────────────────────────────┐{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[1]{Colors.RESET} สแกนทั้ง Subnet (/24) ── {subnet_base}.1-254         {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[2]{Colors.RESET} สแกนทั้ง Class B (/16) ── {'.'.join(local_ip.split('.')[:2])}.0.0/16      {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[3]{Colors.RESET} ระบุ IP/Range/CIDR เอง                           {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[4]{Colors.RESET} สแกน IP เดียว                                    {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[5]{Colors.RESET} แสดงวิธีใช้งาน                                   {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}│{Colors.RESET}  {Colors.BOLD}[0]{Colors.RESET} ออกจากโปรแกรม                                    {Colors.CYAN}│{Colors.RESET}
  {Colors.CYAN}└─────────────────────────────────────────────────────────┘{Colors.RESET}
""")


def show_help():
    """แสดงวิธีใช้งาน"""
    print(f"""
{Colors.BOLD}{Colors.CYAN}  ═══════════════════ วิธีใช้งาน ═══════════════════{Colors.RESET}

  {Colors.BOLD}รูปแบบการระบุเป้าหมาย:{Colors.RESET}

  {Colors.GREEN}CIDR Notation:{Colors.RESET}
    192.168.1.0/24     → สแกน 192.168.1.1 - 192.168.1.254
    10.0.0.0/16        → สแกน 10.0.0.1 - 10.0.255.254
    172.16.0.0/12      → สแกน 172.16.0.1 - 172.31.255.254

  {Colors.GREEN}Range Notation:{Colors.RESET}
    192.168.1.1-254    → สแกน 192.168.1.1 ถึง 192.168.1.254
    10.0.0.100-200     → สแกน 10.0.0.100 ถึง 10.0.0.200

  {Colors.GREEN}Wildcard:{Colors.RESET}
    192.168.1.*        → สแกนทั้ง subnet (1-254)
    192.168.*.*        → สแกนทั้ง Class B

  {Colors.GREEN}Single IP:{Colors.RESET}
    192.168.1.1        → สแกน IP เดียว

  {Colors.BOLD}หมายเหตุ:{Colors.RESET}
  {Colors.YELLOW}• ต้องรันด้วยสิทธิ์ root/sudo เพื่อดึง MAC Address ได้ถูกต้อง{Colors.RESET}
  {Colors.YELLOW}• การสแกน Class B (/16) อาจใช้เวลานาน (65,534 hosts){Colors.RESET}
  {Colors.YELLOW}• Vendor ระบุจาก OUI Database ในตัว (อาจไม่ครอบคลุมทั้งหมด){Colors.RESET}

{Colors.CYAN}  ═══════════════════════════════════════════════════{Colors.RESET}
""")


def main(argv=None):
    """ฟังก์ชันหลัก (รองรับทั้ง CLI flags และ Interactive Menu)"""
    parser = argparse.ArgumentParser(description="NE_Scan Network Equipment Scanner")
    parser.add_argument("-t", "--target", help="Target IP / CIDR / Range / Wildcard")
    parser.add_argument("-o", "--output", help="ไฟล์ผลลัพธ์ (.csv หรือ .json)")
    parser.add_argument("--threads", type=int, default=100, help="จำนวน threads (default: 100)")
    parser.add_argument("--map", action="store_true", help="สร้างแผนผัง Network Map หลังสแกน")
    parser.add_argument("--no-open", action="store_true", help="ไม่ต้องเปิด Browser อัตโนมัติเมื่อสร้าง Map")
    args = parser.parse_args(argv)

    if platform.system().lower() == "windows":
        os.system("")  # Enable ANSI escape sequences in Windows CMD/PowerShell

    clear_screen()
    print_banner()

    # ตรวจสอบ root
    if platform.system().lower() != "windows" and hasattr(os, 'geteuid') and os.geteuid() != 0:
        print(f"{Colors.YELLOW}  ⚠️  แนะนำให้รันด้วย sudo เพื่อดึง MAC Address ได้ถูกต้อง{Colors.RESET}")
        print(f"{Colors.DIM}     $ sudo python3 {sys.argv[0]}{Colors.RESET}\n")

    # ─── CLI Non-Interactive Mode ────────────────────────────────────
    if args.target:
        target_ips = parse_target(args.target)
        if not target_ips:
            return
        results = run_scan(target_ips, max_threads=min(max(1, args.threads), 500))
        print_results_table(results)
        if results and args.output:
            export_results(results, args.output)
        if results and args.map:
            import network_mapper
            net_info = network_mapper.get_local_network_info(detect_public_ip=True)
            topo = network_mapper.build_topology_data(
                results,
                meta={
                    "local_ip": net_info.get("local_ip"),
                    "local_mac": net_info.get("local_mac"),
                    "gateway_ip": net_info.get("gateway_ip"),
                    "public_ip": net_info.get("public_ip"),
                    "public_isp": net_info.get("public_isp"),
                    "public_location": net_info.get("public_location"),
                    "interface": net_info.get("interface"),
                },
            )
            network_mapper.print_ascii_topology(topo)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            network_mapper.save_outputs(
                topo,
                html_out=out_path(f"network_map_{ts}.html"),
                json_out=out_path(f"network_map_{ts}.json"),
                open_browser=not args.no_open,
            )
        return

    while True:
        show_menu()
        choice = input(f"  {Colors.BOLD}เลือก [{Colors.CYAN}0-5{Colors.RESET}{Colors.BOLD}]: {Colors.RESET}").strip()

        if choice == '0':
            print(f"\n{Colors.CYAN}  👋 ขอบคุณที่ใช้งาน NE Scan!{Colors.RESET}\n")
            sys.exit(0)

        elif choice == '1':
            # Scan /24 subnet
            local_ip = get_local_ip()
            subnet = '.'.join(local_ip.split('.')[:3]) + '.0/24'
            target_ips = parse_target(subnet)

        elif choice == '2':
            # Scan /16 subnet
            local_ip = get_local_ip()
            subnet = '.'.join(local_ip.split('.')[:2]) + '.0.0/16'
            print(f"\n{Colors.YELLOW}  ⚠️  การสแกน /16 จะสแกน 65,534 hosts และใช้เวลานาน{Colors.RESET}")
            confirm = input(f"  {Colors.BOLD}ยืนยันหรือไม่? [y/N]: {Colors.RESET}").strip().lower()
            if confirm != 'y':
                continue
            target_ips = parse_target(subnet)

        elif choice == '3':
            # Custom target
            print(f"\n{Colors.BOLD}  ใส่เป้าหมาย:{Colors.RESET}")
            print(f"{Colors.DIM}  รูปแบบ: CIDR (10.0.0.0/24) | Range (10.0.0.1-100) | Wildcard (10.0.0.*){Colors.RESET}")
            target = input(f"  {Colors.BOLD}Target: {Colors.RESET}").strip()
            if not target:
                continue
            target_ips = parse_target(target)

        elif choice == '4':
            # Single IP
            ip = input(f"\n  {Colors.BOLD}ใส่ IP Address: {Colors.RESET}").strip()
            if not ip:
                continue
            target_ips = parse_target(ip)

        elif choice == '5':
            show_help()
            continue

        else:
            print(f"{Colors.RED}  ❌ ตัวเลือกไม่ถูกต้อง{Colors.RESET}")
            continue

        if not target_ips:
            continue

        # เลือกจำนวน threads
        thread_count = 100
        if len(target_ips) > 1000:
            thread_input = input(f"\n  {Colors.BOLD}จำนวน threads (default=200, max=500): {Colors.RESET}").strip()
            if thread_input.isdigit():
                thread_count = min(int(thread_input), 500)
            else:
                thread_count = 200

        # เริ่มสแกน
        results = run_scan(target_ips, max_threads=thread_count)

        # แสดงตาราง
        print_results_table(results)

        # ถามว่าต้องการ export หรือไม่
        if results:
            export_choice = input(f"\n  {Colors.BOLD}ต้องการบันทึกผลลัพธ์? [y/N]: {Colors.RESET}").strip().lower()
            if export_choice == 'y':
                filename = input(f"  {Colors.BOLD}ชื่อไฟล์ (default: scan_result.csv): {Colors.RESET}").strip()
                if not filename:
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    filename = f"scan_result_{timestamp}.csv"
                export_results(results, filename)

            map_choice = input(f"\n  {Colors.BOLD}ต้องการสร้างแผนผัง Network (Topology Map)? [y/N]: {Colors.RESET}").strip().lower()
            if map_choice == 'y':
                try:
                    import network_mapper
                    net_info = network_mapper.get_local_network_info(detect_public_ip=True)
                    topo = network_mapper.build_topology_data(
                        results,
                        meta={
                            "local_ip": net_info.get("local_ip"),
                            "local_mac": net_info.get("local_mac"),
                            "gateway_ip": net_info.get("gateway_ip"),
                            "public_ip": net_info.get("public_ip"),
                            "public_isp": net_info.get("public_isp"),
                            "public_location": net_info.get("public_location"),
                            "interface": net_info.get("interface"),
                        },
                    )
                    network_mapper.print_ascii_topology(topo)
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    network_mapper.save_outputs(
                        topo,
                        html_out=out_path(f"network_map_{ts}.html"),
                        json_out=out_path(f"network_map_{ts}.json"),
                        open_browser=True,
                    )
                except Exception as e:
                    print(f"  {Colors.RED}❌ ไม่สามารถสร้างแผนผัง Network ได้: {e}{Colors.RESET}")

        print()  # เว้นบรรทัดก่อนกลับเมนู


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n{Colors.CYAN}  👋 ออกจากสคริปต์เรียบร้อย{Colors.RESET}\n")
        sys.exit(0)
