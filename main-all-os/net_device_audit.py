#!/usr/bin/env python3
"""
Network Device Security Audit Tool
================══════════════════
สคริปต์ตรวจสอบความปลอดภัยและการตั้งค่าอุปกรณ์ Network (Router/Switch/Firewall)
เน้นตรวจสอบการตั้งค่า Management Service, SNMP, และ Protocol ความเสี่ยงสูง

Usage:
    python3 net_device_audit.py -t 192.168.1.1
"""

import socket
import ssl
import sys
import time
import os
import argparse
import concurrent.futures
import urllib.request
import urllib.error
from datetime import datetime

from ne_toolkit.models import ToolkitExecutionError
from ne_toolkit.snmp import (
    PDU_GET,
    PDU_RESPONSE,
    SNMP_V2C,
    Null,
    OctetString,
    SnmpClient,
    SnmpCodecError,
    SnmpMessage,
    SnmpPdu,
    SnmpVarBind,
    decode_snmp_message,
    encode_snmp_message,
    parse_oid,
)
from ne_toolkit.tools_snmp import snmp_sweep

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


def is_port_open(ip, port, timeout=2):
    """เช็คสถานะการเปิดของ Port"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except Exception:
        return False


def check_snmp_community(ip, community="public", timeout=2, port=161):
    """ทดสอบส่ง SNMPv2c BER GetRequest สำหรับ OID 1.3.6.1.2.1.1.1.0 (sysDescr)"""
    pdu = SnmpPdu(
        pdu_type=PDU_GET,
        request_id=1,
        varbinds=(SnmpVarBind(parse_oid("1.3.6.1.2.1.1.1.0"), Null()),),
    )
    packet = encode_snmp_message(SnmpMessage(version=SNMP_V2C, community=community, pdu=pdu))

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (ip, port))
            data, _addr = sock.recvfrom(2048)
            if not data:
                return False
            try:
                resp = decode_snmp_message(data)
                return isinstance(resp.pdu, SnmpPdu) and resp.pdu.pdu_type == PDU_RESPONSE
            except SnmpCodecError:
                return data.startswith(b"\x30")
    except Exception:
        return False


def _build_dict_candidates(base_words, permute=False):
    candidates = []
    seen = set()
    for w in base_words:
        word = str(w).strip()
        if not word:
            continue
        variants = [word]
        if permute:
            variants.extend([word.lower(), word.upper(), f"{word}123", f"{word}_ro", f"{word}_rw"])
        for v in variants:
            if v not in seen:
                seen.add(v)
                candidates.append(v)
    return candidates


def snmp_dictionary_audit(
    ip,
    wordlist=None,
    *,
    port=161,
    test_rw=False,
    permute=False,
    timeout=0.5,
    client=None,
):
    """ตรวจสอบ SNMP Community String เชิงลึก (RO และ RW) ด้วย BER SnmpClient"""
    default_words = ["public", "private", "community", "cisco", "read", "write", "admin", "monitor", "snmp"]
    candidates = _build_dict_candidates(wordlist or default_words, permute=permute)
    snmp = client if client is not None else SnmpClient(timeout=timeout, retries=0)
    findings = []

    for cand in candidates:
        try:
            vbs = snmp.get(ip, cand, ["1.3.6.1.2.1.1.6.0"], port=port)
        except ToolkitExecutionError:
            continue
        if not vbs or vbs[0].value.is_exception:
            continue
        access = "RO"
        if test_rw:
            loc_str = str(vbs[0].value.to_python() or "")
            try:
                snmp.set(
                    ip,
                    cand,
                    [SnmpVarBind(parse_oid("1.3.6.1.2.1.1.6.0"), OctetString(loc_str))],
                    port=port,
                )
                access = "RW"
            except (ToolkitExecutionError, SnmpCodecError):
                access = "RO"
        findings.append(
            {
                "type": "SNMP",
                "community": cand,
                "access": access,
                "severity": "CRITICAL" if access == "RW" else "HIGH",
                "issue": f"SNMP {access} Community String '{cand}' ตอบสนองบนพอร์ต {port}",
                "recommendation": "อัปเกรดเป็น SNMPv3 หรือจำกัด ACL + เปลี่ยน Community String",
            }
        )
    return findings


def audit_network_device(ip):
    print(f"\n{Colors.CYAN}{Colors.BOLD}🔍 เริ่มตรวจสอบอุปกรณ์ Network เป้าหมาย: {Colors.GREEN}{ip}{Colors.RESET}")
    print("=" * 65)

    results = []

    # 1. Management Ports Audit
    mgmt_ports = {
        23: ("Telnet", "CRITICAL", "พบการเปิดโปรโตคอล Telnet ข้อมูลส่งเป็น Plaintext เสี่ยงถูกดักจับรหัสผ่าน", "ปิด Telnet และเปลี่ยนไปใช้ SSHv2 เท่านั้น"),
        80: ("HTTP Web Admin", "HIGH", "พบ Web Management ผ่าน HTTP ( unencrypted )", "เปิดใช้ HTTPS (443) และปิด HTTP หรือตั้ง Redirect ไปยัง HTTPS"),
        21: ("FTP", "HIGH", "พบบริการ FTP เปิดใช้งานสำหรับโอนย้ายไฟล์/Config", "เปลี่ยนไปใช้ SFTP หรือ SCP ที่มีความปลอดภัยสูงกว่า"),
        22: ("SSH", "INFO", "บริการ SSH เปิดใช้งานอยู่", "ตรวจสอบว่าใช้ SSHv2 และปิดอัลกอริทึมเข้ารหัสเก่า (Weak Ciphers)"),
        443: ("HTTPS Web Admin", "INFO", "บริการ Web Admin ผ่าน HTTPS เปิดใช้งานอยู่", "ตรวจสอบความถูกต้องของ SSL/TLS Certificate และปิด TLS 1.0/1.1"),
        8291: ("MikroTik Winbox", "MEDIUM", "พบพอร์ต Winbox เปิดอยู่", "จำกัด IP ที่อนุญาตให้เข้าถึง Winbox ผ่าน Firewall/IP Service List"),
    }

    print(f"  {Colors.BOLD}[1] ตรวจสอบบริการการบริหารจัดการ (Management Services){Colors.RESET}")
    for port, (name, sev, desc, rec) in mgmt_ports.items():
        if is_port_open(ip, port):
            color = Colors.RED if sev in ["CRITICAL", "HIGH"] else (Colors.YELLOW if sev == "MEDIUM" else Colors.GREEN)
            print(f"   {color}• [{sev}] Port {port} ({name}) เปิดใช้งานอยู่{Colors.RESET}")
            print(f"     รายละเอียด: {desc}")
            print(f"     คำแนะนำ   : {rec}\n")
            results.append({"type": "Management Port", "port": port, "service": name,
                           "severity": sev, "issue": desc, "recommendation": rec})

    # 2. SNMP Security Audit
    print(f"  {Colors.BOLD}[2] ตรวจสอบความปลอดภัยบริการ SNMP (Port 161 UDP){Colors.RESET}")
    common_communities = ["public", "private", "community", "cisco", "read", "write", "admin"]
    snmp_found = False

    for comm in common_communities:
        if check_snmp_community(ip, comm):
            snmp_found = True
            print(f"   {Colors.RED}• [CRITICAL] พบ Default SNMP Community String: '{comm}'{Colors.RESET}")
            print(f"     รายละเอียด: ผู้โจมตีสามารถอ่านข้อมูลโครงสร้างเครือข่ายและระบบจาก SNMP ได้")
            print(f"     คำแนะนำ   : เปลี่ยน Community String เป็นคำที่ซับซ้อน หรืออัปเกรดไปใช้ SNMPv3 (มี Encryption + Auth)\n")
            results.append({"type": "SNMP",
                            "severity": "CRITICAL",
                            "issue": f"Default Community String '{comm}' ใช้งานได้",
                            "recommendation": "อัปเกรดเป็น SNMPv3 หรือเปลี่ยนชื่อ String"})

    if not snmp_found:
        print(f"   {Colors.GREEN}✓ ไม่พบ Default SNMP Community String ทั่วไป (หรือบริการถูกปิดอยู่){Colors.RESET}\n")

    # Summary
    print("=" * 65)
    print(f"{Colors.BOLD}📊 สรุปผลการตรวจสอบอุปกรณ์ Network ({ip}){Colors.RESET}")
    print(f"   พบประเด็นความเสี่ยงทั้งหมด: {len(results)} รายการ")

    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Network Device Security Audit Tool")
    parser.add_argument("-t", "--target", required=True, help="IP หรือ Subnet ของอุปกรณ์ Network เป้าหมาย")
    parser.add_argument("--sweep", action="store_true", help="รัน SNMP Sweep บน IP หรือ CIDR")
    parser.add_argument("--dict", action="store_true", help="ตรวจสอบ SNMP Community Dictionary (RO/RW)")
    parser.add_argument("--test-rw", action="store_true", help="ทดสอบสิทธิ์ Write (RW) เมื่อใช้ร่วมกับ --dict")
    parser.add_argument("--permute", action="store_true", help="ขยายรูปแบบคำค้นเพิ่มเติมเมื่อใช้ร่วมกับ --dict")
    parser.add_argument("--port", type=int, default=161, help="พอร์ต SNMP (default: 161)")
    args = parser.parse_args(argv)

    if args.sweep:
        res = snmp_sweep(args.target, port=args.port)
        print(f"📊 {res['summary']}")
        return res
    if args.dict:
        findings = snmp_dictionary_audit(
            args.target, port=args.port, test_rw=args.test_rw, permute=args.permute
        )
        print(f"📊 SNMP Dictionary Audit ({args.target}): พบ {len(findings)} รายการ")
        return findings

    return audit_network_device(args.target)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n{Colors.CYAN}  👋 ออกจากสคริปต์เรียบร้อย{Colors.RESET}\n")
        sys.exit(0)
