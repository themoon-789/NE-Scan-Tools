#!/usr/bin/env python3
"""
NE_Scan - Network Security Toolkit (Main Launcher)
═══════════════════════════════════════════════════
รวมเครื่องมือสแกนและตรวจสอบความปลอดภัยเครือข่ายทั้งหมดไว้ในที่เดียว

Tools ที่รวมอยู่:
1. Network Scanner    → สแกนหาอุปกรณ์ในเครือข่าย (IP, MAC, Vendor)
2. Port Scanner       → สแกน Port ที่เปิดอยู่ + Service Detection
3. Vuln Scanner       → ตรวจสอบช่องโหว่ (CVE, Default Creds, SNMP)
4. Network Device Audit → ตรวจสอบ Router/Switch/Firewall
5. Windows Audit      → ตรวจสอบ Security Settings บน Windows
10. Network Map        → สแกนและสร้างแผนผังเครือข่าย (ASCII + Interactive HTML)
C. Cisco IOS Toolkit  → จัดการอุปกรณ์ Cisco IOS/IOS-XE (Baseline, Software, Config, Monitor)
D. SCP/SFTP Server    → เซิร์ฟเวอร์ SCP/SFTP สำหรับ Cisco IOS/NX-OS (siraspaces)

Usage:
    python3 main.py
    python3 main.py -t 192.168.1.1             # Full scan target
    python3 main.py -t 192.168.1.0/24 -m net   # Network scan only
    python3 main.py -t 192.168.1.0/24 -m map   # Network scan & topology map
    python3 main.py -m cisco                   # Launch Cisco IOS Toolkit
    python3 main.py -m scp-server -- --port 2222  # Launch SCP/SFTP Server
"""

from ne_paths import get_bundle_dir, out_path, find_inputs
from ne_version import __version__ as APP_VERSION, format_version_banner, is_beta
from mac_ip_db import DB_UPDATED, classify_ip, get_db_stats, lookup_vendor
import os
import sys
import argparse
import subprocess
import ipaddress
import json
import socket
import concurrent.futures
import re
import platform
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
    RESET = '\033[0m'
    BG_RED = '\033[41m'
    BG_GREEN = '\033[42m'
    WHITE = '\033[97m'


# ── ตรวจสอบว่ามี script ครบหรือไม่ ───────────────────────────────
SCRIPT_DIR = get_bundle_dir()
REQUIRED_SCRIPTS = {
    "mac_ip_db.py": "Unified MAC/OUI & IP Intelligence Database",
    "lookup_tool.py": "IP / MAC / OUI / Subnet Lookup Tool",
    "updater.py": "Git / GitHub App Updater",
    "network_scanner.py": "Network Scanner (ค้นหาอุปกรณ์ในเครือข่าย)",
    "port_scanner.py": "Port Scanner (ตรวจ Port ที่เปิดอยู่)",
    "vuln_scanner.py": "Vulnerability Scanner (ตรวจช่องโหว่)",
    "net_device_audit.py": "Network Device Audit (ตรวจ Router/Switch)",
    "windows_audit.py": "Windows Security Audit",
    "security_monitor.py": "Privacy & Security Monitor (Windows)",
    "network_mapper.py": "Network Topology Mapper (สแกนและสร้างแผนผังเครือข่าย)",
    "toolkit_cli.py": "NE_Scan Engineering Toolkit (SNMP/MIB/DNS/IPAM/Syslog/NetFlow/Diag)",
}


def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


def print_banner():
    ver_line = f"Network Security Toolkit {format_version_banner()} (DB {DB_UPDATED})"
    ver_pad = " " * max(1, 59 - len(ver_line))
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║   ███╗   ██╗███████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗         ║
║   ████╗  ██║██╔════╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║         ║
║   ██╔██╗ ██║█████╗      ███████╗██║     ███████║██╔██╗ ██║         ║
║   ██║╚██╗██║██╔══╝      ╚════██║██║     ██╔══██║██║╚██╗██║         ║
║   ██║ ╚████║███████╗    ███████║╚██████╗██║  ██║██║ ╚████║         ║
║   ╚═╝  ╚═══╝╚══════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝         ║
║                                                                      ║
║           {Colors.YELLOW}{ver_line}{Colors.CYAN}{ver_pad}║
║           {Colors.DIM}Network · Port · Vulnerability · Audit · Lookup{Colors.RESET}{Colors.CYAN}{Colors.BOLD}       ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)


def check_scripts():
    """ตรวจสอบว่ามี script ครบหรือไม่"""
    missing = []
    for script in REQUIRED_SCRIPTS:
        path = os.path.join(SCRIPT_DIR, script)
        if not os.path.exists(path):
            missing.append(script)
    return missing


def run_script(script_name, args_list=None):
    """รัน script อื่นใน process แยก (รองรับทั้ง Python ปกติและ PyInstaller .exe)"""
    if args_list is None:
        args_list = []
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--run-module", script_name] + args_list
    else:
        script_path = os.path.join(SCRIPT_DIR, script_name)
        cmd = [sys.executable, script_path] + args_list
    return subprocess.run(cmd)


def _run_menu_script(script_name, args_list=None):
    """รัน script จากเมนู interactive พร้อมแจ้งสถานะหาก exit code ไม่ใช่ 0"""
    result = run_script(script_name, args_list)
    rc = getattr(result, "returncode", None)
    if isinstance(rc, int) and rc != 0:
        print(f"  {Colors.YELLOW}⚠️  {script_name} exited with status code {rc}{Colors.RESET}")
    return result


def run_sudo_script(script_name, args_list=None):
    """รัน script ด้วย sudo บน Unix/Mac หรือรันตรงๆ บน Windows (พร้อมแนะนำ Administrator)"""
    if args_list is None:
        args_list = []
    if getattr(sys, "frozen", False):
        base_cmd = [sys.executable, "--run-module", script_name] + args_list
    else:
        script_path = os.path.join(SCRIPT_DIR, script_name)
        base_cmd = [sys.executable, script_path] + args_list
    if platform.system().lower() == "windows":
        cmd = base_cmd
    else:
        cmd = ["sudo"] + base_cmd
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        pass
    except FileNotFoundError as e:
        print(f"  {Colors.RED}❌ Error running script: {e}{Colors.RESET}")


def get_local_subnet_hint():
    """ดึง Local IP, Subnet /24 และ IP Scope ของเครื่องปัจจุบัน"""
    local_ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        pass
    parts = local_ip.split(".")
    if len(parts) == 4 and not local_ip.startswith("127."):
        subnet_24 = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    else:
        subnet_24 = "192.168.1.0/24"
    info = classify_ip(local_ip)
    return local_ip, subnet_24, info["scope"]


def show_main_menu():
    """แสดงเมนูหลักแบบจัดหมวดหมู่พร้อมแถบสถานะเครือข่ายและฐานข้อมูล"""

    # ตรวจสอบ script ที่มีอยู่
    missing = check_scripts()
    local_ip, default_subnet, ip_scope = get_local_subnet_hint()
    db_stats = get_db_stats()
    oui_total = db_stats["builtin_oui_count"] + db_stats["cached_oui_count"]

    if is_beta():
        print(
            f"\n  {Colors.YELLOW}{Colors.BOLD}🚧 [BETA] Pre-release Build v{APP_VERSION} "
            f"— สำหรับทดสอบก่อนออก Stable{Colors.RESET}"
        )

    print(
        f"\n  {Colors.DIM}📡 Local: {Colors.GREEN}{local_ip}{Colors.RESET}{Colors.DIM} [{ip_scope}]  "
        f"|  Default: {Colors.CYAN}{default_subnet}{Colors.RESET}{Colors.DIM}  "
        f"|  OUI DB: {Colors.YELLOW}{oui_total:,}{Colors.RESET}{Colors.DIM} ({db_stats['db_updated']}){Colors.RESET}"
    )

    print(f"\n{Colors.BOLD}  🧰 เลือกเครื่องมือที่ต้องการใช้งาน:{Colors.RESET}")
    print(f"  {Colors.CYAN}┌────────────────────────────────────────────────────────────────────┐{Colors.RESET}")

    sections = [
        ("🔍 Discovery & Topology", [
            ("1", "🌐 Network Scanner", "network_scanner.py", "ค้นหา IP/MAC/Vendor/OS ของอุปกรณ์ในเครือข่าย"),
            ("2", "🔍 Port Scanner", "port_scanner.py", "สแกน Port ที่เปิดอยู่ + UDP + Service Detection"),
            ("B", "🗺️  Network Map", "network_mapper.py", "สแกนและสร้างแผนผังเครือข่าย (ASCII + HTML)"),
        ]),
        ("🛡️  Security & Audit", [
            ("3", "🛡️  Vulnerability Scan", "vuln_scanner.py", "ตรวจช่องโหว่ CVE/SNMP/Default Creds"),
            ("4", "🌐 Network Device Audit", "net_device_audit.py", "ตรวจ Router/Switch/Firewall Security"),
            ("5", "🪟 Windows Audit", "windows_audit.py", "ตรวจ Windows Security Hardening"),
            ("6", "⚡ Quick Full Scan", None, "สแกน + ตรวจช่องโหว่ IP เดียวอัตโนมัติ"),
            ("7", "📊 Subnet Full Scan", None, "สแกนทุกอุปกรณ์ใน Subnet พร้อมสรุป Port เสี่ยง"),
            ("F", "🔒 Security Monitor", "security_monitor.py", "ตรวจ Webcam/Mic & Failed Logon (Windows)"),
        ]),
        ("📡 Monitoring & Reports", [
            ("8", "🔭 Continuous Monitor", "monitor.py", "เฝ้าระวังเครือข่าย Real-time แจ้งเตือนอุปกรณ์ใหม่"),
            ("9", "📊 HTML Report", "report_generator.py", "สร้าง HTML Report จากไฟล์ JSON ผลสแกน"),
            ("A", "📡 Broadcast Monitor", "bcast_simple.py", "ตรวจจับ Broadcast Storm/ARP Flood (sudo)"),
        ]),
        ("🖧 Cisco & Utilities", [
            ("C", "🖧  Cisco IOS Toolkit", os.path.join("extras", "CiscoIOS_v0.6", "main.py"), "จัดการอุปกรณ์ Cisco IOS/IOS-XE"),
            ("D", "📦 SCP/SFTP Server", os.path.join("extras", "siraspaces", "scp_server.py"), "เซิร์ฟเวอร์ SCP/SFTP สำหรับ Cisco (siraspaces)"),
            ("E", "🔎 IP/MAC Lookup", "lookup_tool.py", "ค้นหา IP/CIDR/MAC/Vendor & อัปเดต OUI DB"),
            ("T", "🧰 NE Engineering Kit", "toolkit_cli.py", "SNMP/MIB, DNS/WHOIS, IPAM, Syslog/Trap, NetFlow, TFTP"),
            ("U", "🔄 Check & Update App", "updater.py", "ตรวจสอบและอัปเดตเวอร์ชันผ่าน Git/GitHub"),
        ]),
    ]

    for sec_idx, (title, tools) in enumerate(sections):
        if sec_idx > 0:
            print(f"  {Colors.CYAN}│{Colors.RESET}")
        print(f"  {Colors.CYAN}│{Colors.RESET}  {Colors.YELLOW}{Colors.BOLD}{title}{Colors.RESET}")
        for num, name, script, desc in tools:
            ok = "✓" if (script is None or os.path.exists(os.path.join(SCRIPT_DIR, script or ""))) else "✗"
            color = Colors.GREEN if ok == "✓" else Colors.RED
            print(
                f"  {Colors.CYAN}│{Colors.RESET}   {color}{ok}{Colors.RESET} {Colors.BOLD}[{num}]{Colors.RESET} {name:<24} {Colors.DIM}{desc}{Colors.RESET}")

    print(f"  {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.RESET}   {Colors.BOLD}[0]{Colors.RESET} ❌ ออกจากโปรแกรม")
    print(f"  {Colors.CYAN}└────────────────────────────────────────────────────────────────────┘{Colors.RESET}")

    if missing:
        print(f"\n  {Colors.YELLOW}⚠️  Script ที่ยังไม่มี: {', '.join(missing)}{Colors.RESET}")


# ─── Quick Full Scan (ฟังก์ชันรวม Port + Vuln สำหรับ IP เดียว) ────

def quick_full_scan(ip):
    """รัน Port Scan → Vulnerability Scan แบบต่อเนื่อง"""
    print(f"\n{Colors.CYAN}{Colors.BOLD}⚡ Quick Full Scan เป้าหมาย: {Colors.GREEN}{ip}{Colors.RESET}")
    print(f"{'═'*60}")
    print(f"  {Colors.BOLD}ขั้นตอนที่ 1/2: Port Scanner{Colors.RESET}")
    run_script("port_scanner.py", ["-t", ip, "-p", "common"])
    print(f"\n  {Colors.BOLD}ขั้นตอนที่ 2/2: Vulnerability Scanner{Colors.RESET}")
    run_script("vuln_scanner.py", ["-t", ip])


# ─── Subnet Full Scan (ทุกอุปกรณ์ใน Subnet) ─────────────────────

def ping_host(ip, timeout=1):
    """Ping เช็คว่าออนไลน์ไหม (พร้อม fallback ตรวจสอบ TCP port และ ARP)"""
    sys_platform = platform.system().lower()
    if sys_platform == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    elif sys_platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 2)
        if result.returncode == 0:
            return True
    except Exception:
        pass

    # Fallback 1: TCP Port Probe สำหรับเครื่องที่บล็อก ICMP Ping
    for p in (80, 443, 554, 8000, 37777, 8080, 445, 22, 139):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                if s.connect_ex((ip, p)) == 0:
                    return True
        except Exception:
            pass

    # Fallback 2: ตรวจสอบ ARP table บน LAN
    mac = get_mac(ip)
    if mac != "N/A" and mac != "00:00:00:00:00:00":
        return True

    return False


def get_mac(ip):
    """ดึง MAC จาก ARP"""
    try:
        result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=3)
        match = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", result.stdout)
        if match:
            parts = re.split(r'[:-]', match.group(0).upper())
            return ":".join(p.zfill(2) for p in parts)
    except Exception:
        pass
    return "N/A"


def is_port_open(ip, port, timeout=1.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def get_service(port):
    """คืนชื่อ Service พื้นฐาน"""
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
        161: "SNMP", 443: "HTTPS", 445: "SMB", 554: "RTSP",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt",
        8080: "HTTP-Proxy", 8291: "Winbox", 8443: "HTTPS-Alt",
        8554: "RTSP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
        37777: "Dahua-NVR",
    }
    return services.get(port, "Unknown")


def _ip_sort_key(ip_str):
    """Key สำหรับเรียงลำดับ IPv4 และ IPv6 อย่างปลอดภัย"""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
        return (0, addr.version, int(addr), str(ip_str))
    except ValueError:
        return (1, 0, 0, str(ip_str))


def subnet_full_scan(subnet_str):
    """สแกนอุปกรณ์ทุกตัวใน Subnet + Port + แสดงสรุป"""
    try:
        network = ipaddress.ip_network(subnet_str, strict=False)
    except ValueError:
        print(f"  {Colors.RED}❌ Invalid subnet: {subnet_str}{Colors.RESET}")
        return

    hosts = list(network.hosts())
    total = len(hosts)

    print(f"\n{Colors.CYAN}{Colors.BOLD}📊 Subnet Full Scan: {subnet_str} ({total} hosts){Colors.RESET}")
    print(f"{'═'*70}")

    # Common ports ที่สแกน
    SCAN_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 139, 143, 161, 443, 445,
        554, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379,
        8000, 8080, 8291, 8443, 8554, 9200, 27017, 37777
    ]

    # ─── Phase 1: ค้นหา host ที่ออนไลน์ ─────────────────────────
    print(f"\n  {Colors.BOLD}Phase 1/2: ค้นหา Host ที่ออนไลน์...{Colors.RESET}\n")
    online_hosts = []
    scanned = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        future_to_ip = {executor.submit(ping_host, str(ip)): str(ip) for ip in hosts}
        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            scanned += 1
            if future.result():
                online_hosts.append(ip)
                print(f"  {Colors.GREEN}✓{Colors.RESET} Online: {Colors.GREEN}{ip}{Colors.RESET}")
            if scanned % max(1, total // 10) == 0:
                print(f"  {Colors.DIM}  [{scanned}/{total}] ({scanned*100//total}%) scanning...{Colors.RESET}")

    print(f"\n  {Colors.GREEN}พบ {len(online_hosts)} hosts ออนไลน์{Colors.RESET}")

    if not online_hosts:
        print(f"  {Colors.YELLOW}ไม่พบอุปกรณ์ออนไลน์{Colors.RESET}")
        return

    # ─── Phase 2: สแกน Port + รวบรวมข้อมูล ──────────────────────
    print(f"\n  {Colors.BOLD}Phase 2/2: สแกน Port อุปกรณ์ที่ออนไลน์...{Colors.RESET}\n")

    all_results = []
    for ip in sorted(online_hosts, key=_ip_sort_key):
        mac = get_mac(ip)
        vendor = lookup_vendor(mac)
        open_ports = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            future_to_port = {executor.submit(is_port_open, ip, port): port for port in SCAN_PORTS}
            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                if future.result():
                    open_ports.append(port)

        open_ports.sort()
        port_display = ", ".join([f"{p}({get_service(p)})" for p in open_ports]) or "-"

        result = {"ip": ip, "mac": mac, "vendor": vendor, "open_ports": open_ports}
        all_results.append(result)

        print(f"  {Colors.GREEN}{ip:<18}{Colors.RESET} {Colors.YELLOW}{mac:<18}{Colors.RESET} {Colors.DIM}{vendor}{Colors.RESET}")
        if open_ports:
            print(f"    {Colors.CYAN}Ports:{Colors.RESET} {port_display}")
        print()

    # ─── Export ──────────────────────────────────────────────────
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = out_path(f"subnet_scan_{timestamp}.json")
    with open(filename, "w", encoding="utf-8") as f:
        json.dump({
            "subnet": subnet_str,
            "scan_time": datetime.now().isoformat(),
            "total_hosts": total,
            "online_hosts": len(online_hosts),
            "results": all_results
        }, f, indent=2, ensure_ascii=False)

    print(f"\n{'─'*70}")
    print(f"  {Colors.GREEN}✅ สแกนเสร็จสิ้น | Online: {len(online_hosts)}/{total} hosts | บันทึกที่: {filename}{Colors.RESET}")

    # แจ้งเตือน port อันตรายที่พบ
    dangerous = {23: "Telnet", 21: "FTP", 445: "SMB", 3389: "RDP",
                 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
                 161: "SNMP", 5900: "VNC"}

    warnings = []
    for r in all_results:
        for p in r["open_ports"]:
            if p in dangerous:
                warnings.append(f"{r['ip']}:{p} ({dangerous[p]})")

    if warnings:
        print(f"\n  {Colors.RED}{Colors.BOLD}⚠️  Port อันตรายที่พบ:{Colors.RESET}")
        for w in warnings:
            print(f"    {Colors.RED}• {w}{Colors.RESET}")


# ─── Interactive Menu ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="NE_Scan - Network Security Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 main.py                             # Interactive menu
  python3 main.py -t 192.168.1.1             # Quick full scan (Port+Vuln)
  python3 main.py -t 192.168.1.0/24 -m net   # Subnet scan
  python3 main.py -t 192.168.1.1 -m port     # Port scan only
  python3 main.py -t 192.168.1.1 -m vuln     # Vulnerability scan only
  python3 main.py -t 192.168.1.1 -m net-dev  # Network device audit
  python3 main.py -t 192.168.1.0/24 -m map   # Network scan & topology diagram
  python3 main.py -m cisco                   # Cisco IOS/IOS-XE Toolkit
  python3 main.py -m scp-server -- --port 2222  # SCP/SFTP Server (siraspaces)
  python3 main.py -m lookup -t 8.8.8.8       # IP / MAC / Subnet Lookup
  python3 main.py -m lookup -- --update-oui  # Update IEEE OUI cache
  python3 main.py -m sec                     # Privacy / Security Monitor (Windows)
  python3 main.py -m update -- --check       # Check/apply update via Git/GitHub

Modes (-m):
  net         Network scan (find devices)
  port        Port scan
  vuln        Vulnerability scan
  net-dev     Network device audit
  win         Windows security audit
  sec         Privacy / Security Monitor (Windows)
  map         Network scan & topology diagram
  cisco       Cisco IOS/IOS-XE Toolkit
  scp-server  SCP/SFTP Server (siraspaces)
  lookup      IP / MAC / OUI / Subnet Lookup & OUI Updater
  toolkit     NE_Scan Engineering Toolkit (SNMP/MIB/DNS/IPAM/Syslog/NetFlow)
  update      Check or apply app update via Git/GitHub
  full        Port + Vuln scan (default)
        """
    )
    parser.add_argument('-V', '--version', action='store_true', help='แสดงเวอร์ชันโปรแกรมและฐานข้อมูล')
    parser.add_argument('-t', '--target', help='Target IP หรือ Subnet (เช่น 192.168.1.1 หรือ 192.168.1.0/24)')
    parser.add_argument('-m', '--mode', default='full',
                        choices=['net', 'port', 'vuln', 'net-dev', 'win', 'sec', 'full', 'map', 'cisco', 'scp-server', 'lookup', 'toolkit', 'update'],
                        help='โหมดการสแกน (default: full)')

    args, extra_args = parser.parse_known_args()
    if args.version:
        print(f"NE_Scan {format_version_banner()} (DB: {DB_UPDATED})")
        return

    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    if extra_args and args.mode not in ('scp-server', 'lookup', 'toolkit', 'update'):
        parser.error(f"unrecognized arguments: {' '.join(extra_args)}")

    if platform.system().lower() == "windows":
        os.system("")  # Enable ANSI color codes on Windows CMD/PowerShell

    clear_screen()
    print_banner()

    if args.target or args.mode in ('win', 'sec', 'map', 'cisco', 'scp-server', 'lookup', 'toolkit', 'update'):
        # ─── CLI Mode ─────────────────────────────────────────────
        target = args.target
        mode = args.mode
        result = None

        if mode == 'net':
            if '/' in target:
                subnet_full_scan(target)
            else:
                result = run_script("network_scanner.py", ["-t", target])
        elif mode == 'port':
            result = run_script("port_scanner.py", ["-t", target])
        elif mode == 'vuln':
            result = run_script("vuln_scanner.py", ["-t", target])
        elif mode == 'net-dev':
            result = run_script("net_device_audit.py", ["-t", target])
        elif mode == 'win':
            result = run_script("windows_audit.py")
        elif mode == 'sec':
            result = run_script("security_monitor.py")
        elif mode == 'map':
            map_args = ["-t", target] if target else []
            result = run_script("network_mapper.py", map_args)
        elif mode == 'cisco':
            result = run_script(os.path.join("extras", "CiscoIOS_v0.6", "main.py"))
        elif mode == 'scp-server':
            result = run_script(os.path.join("extras", "siraspaces", "scp_server.py"), extra_args)
        elif mode == 'lookup':
            lookup_args = list(extra_args) if extra_args else ([target] if target else [])
            result = run_script("lookup_tool.py", lookup_args)
        elif mode == 'toolkit':
            toolkit_args = list(extra_args) if extra_args else ([target] if target else [])
            result = run_script("toolkit_cli.py", toolkit_args)
        elif mode == 'update':
            result = run_script("updater.py", list(extra_args) if extra_args else ["--check"])
        elif mode == 'full':
            if '/' in target:
                subnet_full_scan(target)
            else:
                quick_full_scan(target)

        rc = getattr(result, "returncode", None)
        if isinstance(rc, int) and rc != 0:
            sys.exit(rc)
        return

    # ─── Interactive Mode ──────────────────────────────────────────
    try:
        while True:
            show_main_menu()
            choice = input(
                f"\n  {Colors.BOLD}เลือก [{Colors.CYAN}0-9 / A-F / T / U{Colors.RESET}{Colors.BOLD}]: {Colors.RESET}").strip().upper()

            if choice == '0':
                print(f"\n{Colors.CYAN}  👋 ขอบคุณที่ใช้งาน NE_Scan!{Colors.RESET}\n")
                break

            elif choice == '1':
                _run_menu_script("network_scanner.py")

            elif choice == '2':
                ip = input(f"  {Colors.BOLD}Target IP: {Colors.RESET}").strip()
                if ip:
                    _run_menu_script("port_scanner.py", ["-t", ip])

            elif choice == '3':
                ip = input(f"  {Colors.BOLD}Target IP: {Colors.RESET}").strip()
                if ip:
                    _run_menu_script("vuln_scanner.py", ["-t", ip])

            elif choice == '4':
                ip = input(f"  {Colors.BOLD}Target IP (Router/Switch): {Colors.RESET}").strip()
                if ip:
                    _run_menu_script("net_device_audit.py", ["-t", ip])

            elif choice == '5':
                _run_menu_script("windows_audit.py")

            elif choice == '6':
                ip = input(f"  {Colors.BOLD}Target IP: {Colors.RESET}").strip()
                if ip:
                    quick_full_scan(ip)

            elif choice == '7':
                _, default_subnet, _ = get_local_subnet_hint()
                print(f"\n  {Colors.BOLD}ใส่ Subnet ที่ต้องการสแกน:{Colors.RESET}")
                print(f"  {Colors.DIM}รูปแบบ: 192.168.1.0/24 หรือกด Enter ใช้ค่าเริ่มต้น{Colors.RESET}")
                subnet = input(f"  {Colors.BOLD}Subnet [{default_subnet}]: {Colors.RESET}").strip() or default_subnet
                subnet_full_scan(subnet)

            elif choice == '8':
                _run_menu_script("monitor.py")

            elif choice == '9':
                _run_menu_script("report_generator.py")

            elif choice == 'A':
                print(f"\n  {Colors.CYAN}📡 เปิด Broadcast Monitor (ต้องการ sudo)...{Colors.RESET}")
                run_sudo_script("bcast_simple.py")

            elif choice == 'B':
                _run_menu_script("network_mapper.py")

            elif choice == 'C':
                _run_menu_script(os.path.join("extras", "CiscoIOS_v0.6", "main.py"))

            elif choice == 'D':
                _run_menu_script(os.path.join("extras", "siraspaces", "scp_server.py"))

            elif choice == 'E':
                _run_menu_script("lookup_tool.py")

            elif choice == 'F':
                _run_menu_script("security_monitor.py")

            elif choice == 'T':
                _run_menu_script("toolkit_cli.py")

            elif choice == 'U':
                _run_menu_script("updater.py", ["--check"])

            else:
                print(f"  {Colors.RED}❌ ตัวเลือกไม่ถูกต้อง{Colors.RESET}")

            input(f"\n  {Colors.DIM}กด Enter เพื่อกลับเมนูหลัก...{Colors.RESET}")
            clear_screen()
            print_banner()

    except (KeyboardInterrupt, EOFError):
        print(f"\n\n{Colors.CYAN}  👋 ขอบคุณที่ใช้งาน NE_Scan!{Colors.RESET}\n")
        sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n  👋 ขอบคุณที่ใช้งาน NE_Scan!\n")
        sys.exit(0)
