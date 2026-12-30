#!/usr/bin/env python3
"""
NE_Scan — IP / MAC / OUI / Subnet Lookup Tool
=============================================
ค้นหาข้อมูล IP (IPv4/IPv6 + RFC/DNS/Cloud/Multicast),
วิเคราะห์ MAC Address / OUI Vendor, คำนวณ Subnet (+ Cisco Wildcard Mask),
และอัปเดตฐานข้อมูล IEEE OUI Cache แบบ Optional

Usage:
    python3 lookup_tool.py                     # Interactive mode
    python3 lookup_tool.py 8.8.8.8             # IP classification
    python3 lookup_tool.py 192.168.10.0/26     # Subnet calculator
    python3 lookup_tool.py BC:24:11:01:02:03   # MAC / OUI lookup
    python3 lookup_tool.py 0050.56ab.cdef      # Cisco dotted MAC format
    python3 lookup_tool.py ubiquiti            # Search OUI by vendor
    python3 lookup_tool.py --stats             # Show database statistics
    python3 lookup_tool.py --update-oui        # Update IEEE OUI cache
"""

import argparse
import ipaddress
import re
import sys

from ne_version import APP_VERSION, format_version_banner
from mac_ip_db import (
    DB_UPDATED,
    OUI_CACHE_PATH,
    analyze_mac,
    calculate_subnet,
    classify_ip,
    get_db_stats,
    normalize_mac,
    search_oui_by_vendor,
    update_oui_cache,
)


class Colors:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


def detect_query_type(query):
    """ระบุประเภทคำค้นอัตโนมัติ: cidr / ip / mac / vendor"""
    text = (query or "").strip()
    if "/" in text:
        return "cidr"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    if normalize_mac(text) != "N/A":
        return "mac"
    if re.fullmatch(r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}", text):
        return "mac"
    return "vendor"


def print_db_stats():
    """แสดงสถิติฐานข้อมูล OUI และ IP Ranges"""
    stats = get_db_stats()
    print(f"\n{Colors.CYAN}{Colors.BOLD}  📊 NE_Scan Database Statistics{Colors.RESET}")
    print(f"  {Colors.CYAN}{'─' * 50}{Colors.RESET}")
    print(f"  App Version       : {Colors.GREEN}v{stats['app_version']}{Colors.RESET}")
    print(f"  DB Updated        : {Colors.GREEN}{stats['db_updated']}{Colors.RESET}")
    print(f"  Built-in OUIs     : {Colors.BOLD}{stats['builtin_oui_count']:,}{Colors.RESET} ({stats['unique_vendors']} vendors)")
    print(f"  Cached IEEE OUIs  : {Colors.BOLD}{stats['cached_oui_count']:,}{Colors.RESET}")
    print(f"  Special IP Ranges : {Colors.BOLD}{stats['special_ip_ranges']}{Colors.RESET} (IPv4 + IPv6 IANA/RFC)")
    print(f"  Known IP Services : {Colors.BOLD}{stats['known_ip_services']}{Colors.RESET} (DNS / Cloud / Multicast)")
    print(f"  Cache File        : {Colors.DIM}{OUI_CACHE_PATH}{Colors.RESET}\n")


def handle_query(query, subnet_mask="", include_subnets=0, resolve_ptr=False, include_online=False):
    """ประมวลผลคำค้น (IP, CIDR, MAC/OUI, หรือชื่อ Vendor)"""
    text = (query or "").strip()
    if not text:
        return

    if subnet_mask and "/" not in text:
        qtype = "cidr"
    else:
        qtype = detect_query_type(text)

    if qtype == "cidr":
        info = calculate_subnet(
            text,
            subnet_mask=subnet_mask,
            include_subnets=include_subnets,
            resolve_ptr=resolve_ptr,
        )
        if not info["valid"]:
            print(f"  {Colors.RED}❌ Invalid CIDR/Subnet: {text}{Colors.RESET}")
            return
        print(f"\n{Colors.CYAN}{Colors.BOLD}  🧮 Subnet Calculator: {info['network']}{Colors.RESET}")
        print(f"  {Colors.CYAN}{'─' * 54}{Colors.RESET}")
        print(f"  IP Version / Class: IPv{info['version']} / {info['ip_class']}")
        print(f"  Input IP          : {Colors.GREEN}{info['ip']}{Colors.RESET}  {Colors.DIM}({info['ip_hex']}){Colors.RESET}")
        print(f"  Network Address   : {Colors.BOLD}{info['network']}{Colors.RESET}")
        print(f"  Netmask           : {info['netmask']} (/{info['prefixlen']})")
        print(f"  Binary / Hex Mask : {Colors.DIM}{info['netmask_binary']} | {info['netmask_hex']}{Colors.RESET}")
        print(f"  Wildcard Mask     : {Colors.YELLOW}{info['wildcard_mask']}{Colors.RESET}  {Colors.DIM}(Cisco ACL/OSPF){Colors.RESET}")
        print(f"  Broadcast         : {info['broadcast']}")
        print(f"  Usable Range      : {Colors.GREEN}{info['first_host']}{Colors.RESET} → {Colors.GREEN}{info['last_host']}{Colors.RESET}")
        print(f"  Total / Usable    : {info['total_addresses']:,} / {Colors.BOLD}{info['usable_hosts']:,}{Colors.RESET}")
        print(f"  Reverse PTR       : {info['reverse_dns']}" + (f" → {info['ptr_hostname']}" if info.get("ptr_hostname") else ""))
        print(f"  Scope / RFC       : {info['scope']} ({info['rfc']})")
        if info["service"]:
            print(f"  Known Service     : {Colors.BLUE}{info['service']}{Colors.RESET}")
        if info.get("vlsm_subnets"):
            print(f"\n  {Colors.YELLOW}📊 VLSM Child Subnets ({len(info['vlsm_subnets'])}):{Colors.RESET}")
            for sub in info["vlsm_subnets"]:
                print(
                    f"    • {Colors.CYAN}{sub['cidr']:<18}{Colors.RESET} "
                    f"Range: {sub['first_host']} - {sub['last_host']} ({sub['usable_hosts']:,} hosts)"
                )
        print()

    elif qtype == "ip":
        import ne_intel
        info = ne_intel.enrich_ip(text, include_online=include_online, resolve_ptr=resolve_ptr)
        if not info["valid"]:
            print(f"  {Colors.RED}❌ Invalid IP: {text}{Colors.RESET}")
            return
        print(f"\n{Colors.CYAN}{Colors.BOLD}  🌐 IP Intelligence: {info['ip']}{Colors.RESET}")
        print(f"  {Colors.CYAN}{'─' * 54}{Colors.RESET}")
        print(f"  Version / Class   : IPv{info['version']} / Class {info['legacy_class']}")
        print(f"  Scope             : {Colors.GREEN}{info['scope']}{Colors.RESET} ({info['rfc']})")
        print(f"  Description       : {info['description']}")
        if info["service"]:
            print(f"  Service           : {Colors.YELLOW}{info['service']}{Colors.RESET} [{info['service_category']}]")
        if info.get("ptr_hostname"):
            print(f"  Reverse PTR       : {info['ptr_hostname']}")
        ip_on = info.get("ipinfo_online") or {}
        if ip_on.get("ok"):
            loc = ", ".join(p for p in (ip_on.get("city"), ip_on.get("region"), ip_on.get("country")) if p)
            print(f"  IPinfo Location   : {loc or '-'} ({ip_on.get('timezone', '-')})")
            if ip_on.get("org"):
                print(f"  IPinfo Org / ASN  : {ip_on['org']}")
        vt = info.get("virustotal") or {}
        if vt.get("ok"):
            print(f"  VirusTotal        : {vt['verdict']} ({vt['malicious']}/{vt['total_engines']} malicious, rep {vt['reputation']})")
        print(f"  Public / Bogon    : {'Yes' if info['is_public'] else 'No'} / {'Yes' if info['is_bogon'] else 'No'}")
        print()

    elif qtype == "mac":
        padded = text
        if re.fullmatch(r"[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}", text):
            padded = text.replace("-", ":") + ":00:00:00"
        info = analyze_mac(padded)
        if not info["valid"]:
            print(f"  {Colors.RED}❌ Invalid MAC Address: {text}{Colors.RESET}")
            return
        print(f"\n{Colors.CYAN}{Colors.BOLD}  🏷️  MAC / OUI Analysis: {info['normalized']}{Colors.RESET}")
        print(f"  {Colors.CYAN}{'─' * 54}{Colors.RESET}")
        print(f"  OUI Prefix        : {Colors.BOLD}{info['oui']}{Colors.RESET}")
        print(f"  Vendor            : {Colors.GREEN}{info['vendor']}{Colors.RESET}")
        print(f"  Address Type      : {info['address_type']}")
        print(f"  Cisco Format      : {Colors.YELLOW}{info['cisco_format']}{Colors.RESET}")
        print(f"  Hyphen Format     : {info['hyphen_format']}")
        print()

    else:
        matches, total = search_oui_by_vendor(text, limit=25)
        if not matches:
            print(f"\n  {Colors.YELLOW}⚠️  ไม่พบ OUI ที่ตรงกับ '{text}'{Colors.RESET}")
            print(f"  {Colors.DIM}ลองรัน --update-oui เพื่อดาวน์โหลดฐานข้อมูล IEEE OUI ล่าสุด{Colors.RESET}\n")
            return
        print(f"\n{Colors.CYAN}{Colors.BOLD}  🔎 OUI Search '{text}' — พบ {total} รายการ{Colors.RESET}")
        print(f"  {Colors.CYAN}{'─' * 54}{Colors.RESET}")
        for prefix, vendor in matches:
            print(f"  {Colors.YELLOW}{prefix:<12}{Colors.RESET}  {vendor}")
        if total > len(matches):
            print(f"  {Colors.DIM}... และอีก {total - len(matches)} รายการ{Colors.RESET}")
        print()


def run_update_oui():
    """อัปเดตฐานข้อมูล IEEE OUI CSV Cache พร้อมจัดการข้อผิดพลาด"""
    print(f"\n{Colors.CYAN}  ⬇️  กำลังดาวน์โหลดฐานข้อมูล IEEE OUI ล่าสุด...{Colors.RESET}")
    try:
        count, target = update_oui_cache()
        print(f"  {Colors.GREEN}✅ อัปเดตสำเร็จ: {count:,} OUIs บันทึกที่ {target}{Colors.RESET}\n")
        return 0
    except Exception as e:
        print(f"  {Colors.RED}❌ อัปเดตไม่สำเร็จ: {e}{Colors.RESET}\n")
        return 1


def run_update_ipinfo():
    """อัปเดตฐานข้อมูล IPinfo sample CSV (4 ไฟล์) พร้อมจัดการข้อผิดพลาด"""
    import ne_intel
    print(f"\n{Colors.CYAN}  ⬇️  กำลังดาวน์โหลดฐานข้อมูล IPinfo (location/asn/privacy/company)...{Colors.RESET}")
    try:
        res = ne_intel.download_ipinfo_databases()
        print(f"  {Colors.GREEN}✅ อัปเดตสำเร็จ: {res['total_rows']:,} แถว บันทึกที่ {res['dir']}{Colors.RESET}\n")
        return 0
    except Exception as e:
        print(f"  {Colors.RED}❌ อัปเดต IPinfo ไม่สำเร็จ: {e}{Colors.RESET}\n")
        return 1


def interactive_loop():
    """โหมดค้นหาแบบโต้ตอบ"""
    print(f"\n{Colors.CYAN}{Colors.BOLD}  🔎 NE_Scan Lookup Tool {format_version_banner()} (DB {DB_UPDATED}){Colors.RESET}")
    print(f"  {Colors.DIM}พิมพ์ IP / CIDR / MAC / OUI / ชื่อ Vendor  |  'stats' = สถิติ  |  'update' = อัปเดต OUI  |  'q' = ออก{Colors.RESET}")
    while True:
        try:
            query = input(f"\n  {Colors.BOLD}Lookup > {Colors.RESET}").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        low = query.lower()
        if not query or low in ("q", "quit", "exit"):
            break
        if low == "stats":
            print_db_stats()
        elif low == "update":
            run_update_oui()
        else:
            handle_query(query)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="NE_Scan IP / MAC / OUI / Subnet Lookup & OUI Cache Updater",
    )
    parser.add_argument("query", nargs="?", help="IP, CIDR, MAC/OUI หรือชื่อ Vendor")
    parser.add_argument("--mask", default="", help="Subnet Mask แยก (เช่น 255.255.255.0 หรือ /24)")
    parser.add_argument("--vlsm", type=int, default=0, help="แบ่ง VLSM เป็นจำนวน Subnet ย่อย (>=2)")
    parser.add_argument("--ptr", action="store_true", help="ค้นหาชื่อ Reverse DNS PTR ด้วย")
    parser.add_argument("--online", action="store_true", help="ดึงข้อมูลละเอียดจาก IPinfo และ VirusTotal API")
    parser.add_argument("--stats", action="store_true", help="แสดงสถิติฐานข้อมูล OUI/IP")
    parser.add_argument("--update-oui", action="store_true", help="ดาวน์โหลด IEEE OUI CSV Cache ล่าสุด")
    parser.add_argument("--update-ipinfo", action="store_true", help="ดาวน์โหลด IPinfo 4-CSV sample DB")
    args = parser.parse_args(argv)

    if args.stats:
        print_db_stats()
        return
    if args.update_oui:
        rc = run_update_oui()
        if rc != 0:
            sys.exit(rc)
        return
    if args.update_ipinfo:
        rc = run_update_ipinfo()
        if rc != 0:
            sys.exit(rc)
        return
    if args.query:
        if args.mask or args.vlsm or args.ptr or args.online:
            handle_query(
                args.query,
                subnet_mask=args.mask,
                include_subnets=args.vlsm,
                resolve_ptr=args.ptr,
                include_online=args.online,
            )
        else:
            handle_query(args.query)
        return
    interactive_loop()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
