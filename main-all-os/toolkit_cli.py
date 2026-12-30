#!/usr/bin/env python3
"""
NE_Scan Engineering Toolkit CLI
===============================
ส่วนติดต่อบรรทัดคำสั่งและเมนูโต้ตอบภาษาไทยสำหรับเครื่องมือใน `ne_toolkit`
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Callable, Sequence

from ne_toolkit.models import ToolkitError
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


def _print_result(result: dict[str, Any], *, as_json: bool = False, as_csv: bool = False) -> None:
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return
    if as_csv and result.get("export_csv"):
        print(result["export_csv"], end="")
        return
    print(f"[{result.get('status', 'ok').upper()}] {result.get('summary', '')}")
    for w in result.get("warnings") or []:
        print(f"  ⚠️  {w}")
    rows = result.get("rows") or []
    for row in rows[:50]:
        if isinstance(row, dict):
            line = " | ".join(f"{k}={v}" for k, v in row.items() if k != "raw_text")
            print(f"  • {line}")
        else:
            print(f"  • {row}")
    if len(rows) > 50:
        print(f"  ... และอีก {len(rows) - 50} รายการ")


def _parse_int_list(raw: str) -> tuple[int, ...]:
    if not raw.strip():
        return ()
    return tuple(int(x.strip()) for x in raw.split(",") if x.strip())


def _dispatch_command(args: argparse.Namespace) -> dict[str, Any]:
    cmd = args.command
    if cmd == "ping":
        return ping_monitor(args.targets, count=args.count, timeout_sec=args.timeout)
    if cmd == "trace":
        return traceroute_tool(args.target, max_hops=args.max_hops, probes=args.probes)
    if cmd == "avail":
        return availability_monitor(
            args.targets,
            check_method=args.method,
            port=args.port,
            community=args.community,
            checks=args.checks,
            db_path=args.db_path,
        )
    if cmd == "wol":
        return wake_on_lan(args.mac, broadcast_ip=args.broadcast, port=args.port, repeat=args.repeat)
    if cmd == "type7":
        return cisco_type7_tool(
            args.text, action=("encrypt" if args.encrypt else "decrypt"), salt=args.salt
        )
    if cmd == "dns-whois":
        return dns_whois_resolver(
            args.query,
            record_type=args.type,
            dns_server=args.server,
            include_whois=(not args.no_whois),
        )
    if cmd == "dns-struct":
        return dns_structure_analyzer(args.domain, dns_server=args.server)
    if cmd == "dns-audit":
        return dns_audit(args.domain, dns_server=args.server)
    if cmd == "ipam":
        return ip_address_manager(
            args.action,
            subnet=args.subnet,
            ip_address=args.ip,
            mac_address=args.mac,
            hostname=args.hostname,
            notes=args.notes,
            db_path=args.db_path,
        )
    if cmd == "mib-view":
        return mib_viewer(args.query, mib_name=args.mib, limit=args.limit)
    if cmd == "mib-walk":
        return mib_walk(
            args.target,
            community=args.community,
            root_oid=args.oid,
            port=args.port,
            max_objects=args.max_objects,
        )
    if cmd == "snmp-browser":
        return snmp_mib_browser(
            args.target,
            args.oid,
            community=args.community,
            operation=args.op,
            set_value=args.value,
            value_type=args.value_type,
            port=args.port,
        )
    if cmd == "mib-scan":
        mibs = [m.strip() for m in args.mibs.split(",") if m.strip()]
        return mib_scanner([args.target], mibs, community=args.community, port=args.port)
    if cmd == "sysmib":
        return update_system_mibs(
            args.target,
            community=args.community,
            action=args.action,
            sys_contact=args.contact,
            sys_name=args.name,
            sys_location=args.location,
            port=args.port,
        )
    if cmd == "snmp-sweep":
        comms = [c.strip() for c in args.communities.split(",") if c.strip()]
        return snmp_sweep(args.target, communities=comms, port=args.port)
    if cmd == "switch-map":
        return switch_port_mapper(
            args.switch_ip,
            community=args.community,
            router_ip=args.router_ip,
            port=args.port,
            cisco_vlan_indexing=args.cisco_vlan,
            vlans=_parse_int_list(args.vlans),
        )
    if cmd == "subnets":
        return subnet_list(args.target, community=args.community, port=args.port)
    if cmd == "tcp-reset":
        return remote_tcp_reset(
            args.target,
            community=args.community,
            action=args.action,
            local_ip=args.local_ip,
            local_port=args.local_port,
            remote_ip=args.remote_ip,
            remote_port=args.remote_port,
            port=args.port,
        )
    if cmd == "proxy-ping":
        return proxy_ping(
            args.router_ip,
            args.dest_ip,
            community=args.community,
            count=args.count,
            port=args.port,
        )
    if cmd == "health":
        return snmp_health_monitor(args.targets, community=args.community, port=args.port)
    if cmd == "oid-graph":
        return snmp_oid_graph(
            args.target,
            args.oid,
            community=args.community,
            samples=args.samples,
            interval_sec=args.interval,
            port=args.port,
        )
    if cmd == "cfg-diff":
        run_txt = Path(args.running_file).read_text(encoding="utf-8", errors="replace")
        start_txt = Path(args.startup_file).read_text(encoding="utf-8", errors="replace")
        return config_compare(run_txt, start_txt)
    if cmd == "cfg-edit":
        txt = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file else ""
        return config_editor_viewer(
            args.action,
            config_text=txt,
            device_name=args.device,
            find_text=args.find,
            replace_text=args.replace,
            archive_id=args.id,
            db_path=args.db_path,
        )
    if cmd == "syslog":
        return syslog_message_center(
            args.action,
            listen_ip=args.listen_ip,
            port=args.port,
            duration_sec=args.duration,
            target=args.target,
            message=args.message,
            protocol=args.protocol,
            search=args.search,
            db_path=args.db_path,
        )
    if cmd == "traps":
        return snmp_trap_receiver_action(
            args.action,
            listen_ip=args.listen_ip,
            port=args.port,
            duration_sec=args.duration,
            community_filter=args.community,
            db_path=args.db_path,
        )
    if cmd == "send-trap":
        return snmp_trap_editor(
            args.target,
            port=args.port,
            community=args.community,
            version=args.version,
            template=args.template,
            message=args.message,
        )
    if cmd == "netflow":
        return netflow_realtime(
            args.action,
            listen_ip=args.listen_ip,
            port=args.port,
            duration_sec=args.duration,
            filter_ip=args.filter_ip,
            filter_protocol=args.filter_proto,
            db_path=args.db_path,
        )
    return tftp_server_action(
        args.action,
        root_dir=args.root_dir,
        listen_ip=args.listen_ip,
        port=args.port,
        duration_sec=args.duration,
        host=args.host,
        filename=args.file,
        content=args.text,
    )


def build_parser() -> argparse.ArgumentParser:
    """สร้างตัววิเคราะห์อาร์กิวเมนต์สำหรับ NE_Scan Toolkit CLI"""
    parser = argparse.ArgumentParser(
        prog="toolkit_cli.py",
        description="NE_Scan Network Engineering Toolkit (SNMP/MIB/DNS/IPAM/Syslog/NetFlow/TFTP)",
    )
    parser.add_argument("--json", action="store_true", help="แสดงผลเป็น JSON")
    parser.add_argument("--csv", action="store_true", help="แสดงผลเป็น CSV (ป้องกัน CSV Injection)")
    parser.add_argument("--db-path", default=None, help="ระบุพาธไฟล์ฐานข้อมูล SQLite")

    sub = parser.add_subparsers(dest="command")

    p_ping = sub.add_parser("ping", help="ทดสอบ Ping (RTT / Jitter / Loss)")
    p_ping.add_argument("targets", nargs="+")
    p_ping.add_argument("--count", type=int, default=4)
    p_ping.add_argument("--timeout", type=float, default=1.0)

    p_tr = sub.add_parser("trace", help="ติดตามเส้นทาง Traceroute / Tracert")
    p_tr.add_argument("target")
    p_tr.add_argument("--max-hops", type=int, default=20)
    p_tr.add_argument("--probes", type=int, default=2)

    p_av = sub.add_parser("avail", help="ตรวจสอบความพร้อมใช้งาน (Uptime %%)")
    p_av.add_argument("targets", nargs="+")
    p_av.add_argument("--method", choices=["tcp", "icmp", "snmp"], default="tcp")
    p_av.add_argument("--port", type=int, default=80)
    p_av.add_argument("--community", default="public")
    p_av.add_argument("--checks", type=int, default=2)

    p_wol = sub.add_parser("wol", help="ส่งแพ็กเก็ต Wake-on-LAN")
    p_wol.add_argument("mac")
    p_wol.add_argument("--broadcast", default="255.255.255.255")
    p_wol.add_argument("--port", type=int, default=9)
    p_wol.add_argument("--repeat", type=int, default=1)

    p_t7 = sub.add_parser("type7", help="ถอดรหัส/เข้ารหัส Cisco Type-7")
    p_t7.add_argument("text")
    p_t7.add_argument("--encrypt", action="store_true")
    p_t7.add_argument("--salt", type=int, default=2)

    p_dw = sub.add_parser("dns-whois", help="ค้นหา DNS และ WHOIS")
    p_dw.add_argument("query")
    p_dw.add_argument("--type", default="A")
    p_dw.add_argument("--server", default="")
    p_dw.add_argument("--no-whois", action="store_true")

    p_ds = sub.add_parser("dns-struct", help="วิเคราะห์โครงสร้าง DNS Zone")
    p_ds.add_argument("domain")
    p_ds.add_argument("--server", default="")

    p_da = sub.add_parser("dns-audit", help="ตรวจสอบสุขภาพ DNS (SOA/NS/CNAME/MX/PTR)")
    p_da.add_argument("domain")
    p_da.add_argument("--server", default="")

    p_ipam = sub.add_parser("ipam", help="จัดการ IPAM ใน SQLite")
    p_ipam.add_argument("action", choices=["scan", "list", "history", "reserve", "release", "detect_unused"])
    p_ipam.add_argument("--subnet", default="")
    p_ipam.add_argument("--ip", default="")
    p_ipam.add_argument("--mac", default="")
    p_ipam.add_argument("--hostname", default="")
    p_ipam.add_argument("--notes", default="")

    p_mv = sub.add_parser("mib-view", help="ค้นหาฐานข้อมูล MIB ออฟไลน์")
    p_mv.add_argument("query", nargs="?", default="")
    p_mv.add_argument("--mib", default="")
    p_mv.add_argument("--limit", type=int, default=50)

    p_mw = sub.add_parser("mib-walk", help="SNMP Walk พร้อมแปลชื่อ MIB")
    p_mw.add_argument("target")
    p_mw.add_argument("--community", default="public")
    p_mw.add_argument("--oid", default="1.3.6.1.2.1.1")
    p_mw.add_argument("--port", type=int, default=161)
    p_mw.add_argument("--max-objects", type=int, default=100)

    p_sb = sub.add_parser("snmp-browser", help="SNMP Get/GetNext/Walk/Set")
    p_sb.add_argument("target")
    p_sb.add_argument("oid")
    p_sb.add_argument("--op", choices=["get", "getnext", "walk", "set"], default="get")
    p_sb.add_argument("--value", default="")
    p_sb.add_argument("--value-type", default="str")
    p_sb.add_argument("--community", default="public")
    p_sb.add_argument("--port", type=int, default=161)

    p_ms = sub.add_parser("mib-scan", help="ตรวจสอบโมดูล MIB ที่รองรับ")
    p_ms.add_argument("target")
    p_ms.add_argument("--mibs", default="SNMPv2-MIB,IF-MIB,IP-MIB,TCP-MIB,BRIDGE-MIB")
    p_ms.add_argument("--community", default="public")
    p_ms.add_argument("--port", type=int, default=161)

    p_sm = sub.add_parser("sysmib", help="ดูหรืออัปเดต System MIBs")
    p_sm.add_argument("target")
    p_sm.add_argument("--action", choices=["get", "set"], default="get")
    p_sm.add_argument("--community", default="private")
    p_sm.add_argument("--contact", default="")
    p_sm.add_argument("--name", default="")
    p_sm.add_argument("--location", default="")
    p_sm.add_argument("--port", type=int, default=161)

    p_sw = sub.add_parser("snmp-sweep", help="สแกน SNMP ระดับ Subnet")
    p_sw.add_argument("target")
    p_sw.add_argument("--communities", default="public,private")
    p_sw.add_argument("--port", type=int, default=161)

    p_spm = sub.add_parser("switch-map", help="แมป Switch Port <-> MAC/VLAN/IP")
    p_spm.add_argument("switch_ip")
    p_spm.add_argument("--router-ip", default="")
    p_spm.add_argument("--community", default="public")
    p_spm.add_argument("--cisco-vlan", action="store_true")
    p_spm.add_argument("--vlans", default="")
    p_spm.add_argument("--port", type=int, default=161)

    p_subn = sub.add_parser("subnets", help="ดึง Subnet / Routes ผ่าน SNMP")
    p_subn.add_argument("target")
    p_subn.add_argument("--community", default="public")
    p_subn.add_argument("--port", type=int, default=161)

    p_trst = sub.add_parser("tcp-reset", help="ดูหรือสั่งรีเซ็ต TCP Session ผ่าน SNMP")
    p_trst.add_argument("target")
    p_trst.add_argument("--action", choices=["list", "reset"], default="list")
    p_trst.add_argument("--local-ip", default="")
    p_trst.add_argument("--local-port", type=int, default=0)
    p_trst.add_argument("--remote-ip", default="")
    p_trst.add_argument("--remote-port", type=int, default=0)
    p_trst.add_argument("--community", default="private")
    p_trst.add_argument("--port", type=int, default=161)

    p_pp = sub.add_parser("proxy-ping", help="Cisco Proxy Ping ผ่าน SNMP")
    p_pp.add_argument("router_ip")
    p_pp.add_argument("dest_ip")
    p_pp.add_argument("--community", default="private")
    p_pp.add_argument("--count", type=int, default=5)
    p_pp.add_argument("--port", type=int, default=161)

    p_hl = sub.add_parser("health", help="ตรวจสอบสุขภาพ CPU/Memory/Interfaces")
    p_hl.add_argument("targets", nargs="+")
    p_hl.add_argument("--community", default="public")
    p_hl.add_argument("--port", type=int, default=161)

    p_og = sub.add_parser("oid-graph", help="เก็บตัวอย่างค่า OID ตามเวลา")
    p_og.add_argument("target")
    p_og.add_argument("oid")
    p_og.add_argument("--samples", type=int, default=3)
    p_og.add_argument("--interval", type=float, default=0.2)
    p_og.add_argument("--community", default="public")
    p_og.add_argument("--port", type=int, default=161)

    p_cd = sub.add_parser("cfg-diff", help="เปรียบเทียบไฟล์ Config สองไฟล์")
    p_cd.add_argument("running_file")
    p_cd.add_argument("startup_file")

    p_ce = sub.add_parser("cfg-edit", help="ตรวจสอบ/ค้นหา-แทนที่/เก็บ Archive Config")
    p_ce.add_argument("action", choices=["inspect", "search_replace", "archive", "list_archives", "get_archive"])
    p_ce.add_argument("--file", default="")
    p_ce.add_argument("--device", default="device")
    p_ce.add_argument("--find", default="")
    p_ce.add_argument("--replace", default="")
    p_ce.add_argument("--id", type=int, default=None)

    p_sl = sub.add_parser("syslog", help="ศูนย์ข้อความ Syslog (listen/send/query/clear)")
    p_sl.add_argument("action", choices=["listen", "send", "query", "clear"])
    p_sl.add_argument("--listen-ip", default="127.0.0.1")
    p_sl.add_argument("--port", type=int, default=1514)
    p_sl.add_argument("--duration", type=float, default=0.5)
    p_sl.add_argument("--target", default="")
    p_sl.add_argument("--message", default="")
    p_sl.add_argument("--protocol", choices=["udp", "tcp"], default="udp")
    p_sl.add_argument("--search", default="")

    p_trp = sub.add_parser("traps", help="ตัวรับ SNMP Trap (listen/query/clear)")
    p_trp.add_argument("action", choices=["listen", "query", "clear"])
    p_trp.add_argument("--listen-ip", default="127.0.0.1")
    p_trp.add_argument("--port", type=int, default=1162)
    p_trp.add_argument("--duration", type=float, default=0.5)
    p_trp.add_argument("--community", default="")

    p_strp = sub.add_parser("send-trap", help="ส่ง SNMPv1/v2c Trap")
    p_strp.add_argument("target")
    p_strp.add_argument("--template", default="link_down")
    p_strp.add_argument("--version", default="2c")
    p_strp.add_argument("--port", type=int, default=1162)
    p_strp.add_argument("--community", default="public")
    p_strp.add_argument("--message", default="")

    p_nf = sub.add_parser("netflow", help="ตัววิเคราะห์ NetFlow v5 (listen/query/clear)")
    p_nf.add_argument("action", choices=["listen", "query", "clear"])
    p_nf.add_argument("--listen-ip", default="127.0.0.1")
    p_nf.add_argument("--port", type=int, default=2055)
    p_nf.add_argument("--duration", type=float, default=0.5)
    p_nf.add_argument("--filter-ip", default="")
    p_nf.add_argument("--filter-proto", default="")

    p_tftp = sub.add_parser("tftp", help="TFTP Server & Client (status/list_files/serve/put/get)")
    p_tftp.add_argument("action", choices=["status", "list_files", "serve", "put", "get"])
    p_tftp.add_argument("--root-dir", default=None)
    p_tftp.add_argument("--listen-ip", default="127.0.0.1")
    p_tftp.add_argument("--host", default="127.0.0.1")
    p_tftp.add_argument("--port", type=int, default=1069)
    p_tftp.add_argument("--file", default="")
    p_tftp.add_argument("--text", default="")
    p_tftp.add_argument("--duration", type=float, default=0.5)

    return parser


def interactive_menu(
    input_fn: Callable[[str], str] = input,
) -> int:
    """เมนูโต้ตอบภาษาไทยสำหรับ NE_Scan Engineering Toolkit"""
    while True:
        print("\n=== 🧰 NE_Scan Engineering Toolkit ===")
        print("  [1] Ping RTT/Jitter          [6] Switch Port Mapper (SNMP)")
        print("  [2] Traceroute / Tracert     [7] Subnet List (SNMP Routes)")
        print("  [3] DNS & WHOIS / Audit      [8] Health Monitor (CPU/RAM/IF)")
        print("  [4] Offline MIB Search       [9] Wake-on-LAN / Cisco Type-7")
        print("  [5] IPAM (List/Reserve)      [0] กลับเมนูหลัก")
        try:
            choice = input_fn("เลือก [0-9]: ").strip()
        except (KeyboardInterrupt, EOFError):
            return 0
        if choice == "0" or not choice:
            return 0
        try:
            if choice == "1":
                target = input_fn("เป้าหมาย (IP/Host): ").strip()
                if target:
                    _print_result(ping_monitor([target]))
            elif choice == "2":
                target = input_fn("เป้าหมาย (IP/Host): ").strip()
                if target:
                    _print_result(traceroute_tool(target))
            elif choice == "3":
                dom = input_fn("โดเมน/IP: ").strip()
                if dom:
                    _print_result(dns_whois_resolver(dom))
            elif choice == "4":
                q = input_fn("คำค้น MIB หรือ OID: ").strip()
                _print_result(mib_viewer(q))
            elif choice == "5":
                _print_result(ip_address_manager("list"))
            elif choice == "6":
                sw = input_fn("Switch IP: ").strip()
                comm = input_fn("SNMP Community [public]: ").strip() or "public"
                if sw:
                    _print_result(switch_port_mapper(sw, community=comm))
            elif choice == "7":
                rt = input_fn("Router IP: ").strip()
                comm = input_fn("SNMP Community [public]: ").strip() or "public"
                if rt:
                    _print_result(subnet_list(rt, community=comm))
            elif choice == "8":
                tgt = input_fn("เป้าหมาย [127.0.0.1]: ").strip() or "127.0.0.1"
                _print_result(snmp_health_monitor([tgt]))
            elif choice == "9":
                val = input_fn("ใส่ MAC (WoL) หรือ Type-7 Hash: ").strip()
                if ":" in val or "-" in val:
                    _print_result(wake_on_lan(val))
                elif val:
                    _print_result(cisco_type7_tool(val))
            else:
                print("❌ ตัวเลือกไม่ถูกต้อง")
        except ToolkitError as exc:
            print(f"❌ ข้อผิดพลาด: {exc}")


def main(argv: Sequence[str] | None = None) -> int:
    """จุดเริ่มต้น CLI ของ NE_Scan Engineering Toolkit"""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        return interactive_menu()
    try:
        res = _dispatch_command(args)
        _print_result(res, as_json=args.json, as_csv=args.csv)
        return 0
    except ToolkitError as exc:
        print(f"ข้อผิดพลาด: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
