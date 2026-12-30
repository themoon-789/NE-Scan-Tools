#!/usr/bin/env python3
"""
NE_Scan Toolkit — Diagnostics (Ping/Traceroute), DNS, WHOIS & IPAM Modules
==========================================================================
โมดูลวินิจฉัยเครือข่ายข้ามระบบปฏิบัติการ (Ping RTT/Jitter, Traceroute),
วิเคราะห์โครงสร้างและตรวจสอบ DNS (DNS Structure & Audit), ค้นหา DNS/WHOIS
และระบบจัดการที่อยู่ไอพี (IPAM + ARP/Ping/PTR Sync)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import time
from typing import Any, Sequence

import mac_ip_db
from ne_toolkit.db import ToolkitDatabase
from ne_toolkit.dns_whois import (
    DNS_TYPE_CODES,
    DnsRecord,
    lookup_whois,
    parse_target,
    resolve_dns,
)
from ne_toolkit.models import (
    ToolkitExecutionError,
    ToolkitValidationError,
    is_ip_address,
    rows_to_csv,
    validate_host_or_ip,
)
from ne_toolkit.net_utils import (
    get_arp_table,
    ping_host,
    traceroute_host,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ping_monitor(
    targets: Sequence[str] | str,
    *,
    count: int = 4,
    interval_sec: float = 0.2,
    packet_size: int = 56,
    timeout_sec: float = 1.0,
    warn_ms: float = 100.0,
    crit_ms: float = 250.0,
) -> dict[str, Any]:
    """ตรวจสอบ Latency (Min/Avg/Max/Stddev), Jitter และ Packet Loss ข้ามระบบปฏิบัติการ"""
    raw_list = [targets] if isinstance(targets, str) else list(targets)
    clean_targets = [
        validate_host_or_ip(t, param_name="targets")
        for t in raw_list
        if str(t).strip()
    ]
    if not clean_targets:
        raise ToolkitValidationError("targets must not be empty.", param_name="targets")

    rows: list[dict[str, Any]] = []
    series: list[dict[str, Any]] = []
    worst = "ok"

    for host in clean_targets:
        try:
            res = ping_host(
                host,
                count=count,
                interval_sec=interval_sec,
                packet_size=packet_size,
                timeout_sec=timeout_sec,
            )
            avg = res.avg_ms
            loss = res.packet_loss_pct
            if res.received == 0 or loss >= 50.0 or (avg is not None and avg >= crit_ms):
                st = "critical"
            elif loss > 0.0 or (avg is not None and avg >= warn_ms):
                st = "warning"
            else:
                st = "ok"

            rows.append(
                {
                    "target": host,
                    "resolved_ip": res.resolved_ip,
                    "transmitted": res.transmitted,
                    "received": res.received,
                    "packet_loss_pct": loss,
                    "min_ms": res.min_ms,
                    "avg_ms": avg,
                    "max_ms": res.max_ms,
                    "stddev_ms": res.stddev_ms,
                    "jitter_ms": res.jitter_ms,
                    "status": st,
                }
            )
            if res.replies:
                series.append(
                    {
                        "name": host,
                        "unit": "ms",
                        "points": [
                            {"ts": f"#{r.seq}", "value": float(r.time_ms)}
                            for r in res.replies
                        ],
                    }
                )
        except ToolkitExecutionError as exc:
            st = "critical"
            rows.append(
                {
                    "target": host,
                    "resolved_ip": host,
                    "transmitted": int(count),
                    "received": 0,
                    "packet_loss_pct": 100.0,
                    "min_ms": None,
                    "avg_ms": None,
                    "max_ms": None,
                    "stddev_ms": None,
                    "jitter_ms": None,
                    "status": st,
                    "error": exc.message,
                }
            )

        if st == "critical" or (st == "warning" and worst == "ok"):
            worst = st

    return {
        "status": worst,
        "summary": f"Ping ตรวจสอบ {len(rows)} เป้าหมาย สถานะรวม: {worst}",
        "warning_threshold": warn_ms,
        "critical_threshold": crit_ms,
        "rows": rows,
        "series": series,
        "export_csv": rows_to_csv(
            rows,
            [
                "target",
                "resolved_ip",
                "transmitted",
                "received",
                "packet_loss_pct",
                "min_ms",
                "avg_ms",
                "max_ms",
                "jitter_ms",
                "status",
            ],
        ),
    }


def traceroute_tool(
    target: str,
    *,
    max_hops: int = 30,
    probes: int = 3,
    timeout_sec: float = 2.0,
    protocol: str = "icmp",
    numeric: bool = False,
) -> dict[str, Any]:
    """ติดตามเส้นทาง Hop-by-Hop ข้ามระบบปฏิบัติการ (traceroute / tracert)"""
    host = validate_host_or_ip(target)
    res = traceroute_host(
        host,
        max_hops=max_hops,
        probes=probes,
        timeout_sec=timeout_sec,
        protocol=protocol,
        numeric=numeric,
    )
    rows = [
        {
            "hop": h.hop,
            "ip": h.ip,
            "hostname": h.hostname,
            "rtts_ms": ", ".join(str(x) for x in h.rtts_ms) if h.rtts_ms else "*",
            "avg_ms": h.avg_ms,
            "loss_pct": h.loss_pct,
        }
        for h in res.hops
    ]
    series = [
        {
            "name": f"RTT -> {host}",
            "unit": "ms",
            "points": [
                {"ts": f"H{h.hop}", "value": float(h.avg_ms or 0.0)}
                for h in res.hops
            ],
        }
    ] if res.hops else []

    status = "ok" if res.reached else "warning"
    return {
        "status": status,
        "summary": (
            f"Traceroute ไปยัง {res.target} ({res.resolved_ip}) ถึงปลายทางใน {len(rows)} ฮอป"
            if res.reached
            else f"Traceroute ไปยัง {res.target} ได้ {len(rows)} ฮอป (ยังไม่ถึงปลายทาง)"
        ),
        "target": res.target,
        "resolved_ip": res.resolved_ip,
        "reached": res.reached,
        "hop_count": len(rows),
        "rows": rows,
        "series": series,
    }


def dns_whois_resolver(
    query: str,
    *,
    record_type: str = "A",
    dns_server: str = "",
    whois_server: str = "",
    include_whois: bool = True,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """ค้นหา DNS (Forward/Reverse PTR) พร้อมดึงข้อมูล WHOIS ในคำสั่งเดียว"""
    parsed = parse_target(query)
    eff_type = record_type.strip().upper() or "A"
    if eff_type not in DNS_TYPE_CODES:
        raise ToolkitValidationError(
            f"Unsupported DNS record type '{record_type}'.", param_name="record_type"
        )
    if parsed.kind == "ip" and eff_type == "A":
        eff_type = "PTR"

    dns_target = parsed.ip or parsed.domain or parsed.host
    dns_res = resolve_dns(
        dns_target, eff_type, dns_server=dns_server, timeout=timeout
    )
    rows: list[dict[str, Any]] = [
        {
            "source": "DNS",
            "name": rec.name,
            "type": rec.record_type,
            "ttl": rec.ttl,
            "value": rec.value,
            "priority": rec.priority,
        }
        for rec in dns_res.records
    ]

    whois_data: dict[str, Any] = {}
    warnings: list[str] = []
    if include_whois:
        try:
            w_res = lookup_whois(
                query, whois_server=whois_server, timeout=max(timeout, 4.0)
            )
            whois_data = {
                "whois_server": w_res.whois_server,
                "registrar": w_res.registrar,
                "organization": w_res.organization,
                "country": w_res.country,
                "created_date": w_res.created_date,
                "expiry_date": w_res.expiry_date,
                "name_servers": w_res.name_servers,
                "netblock": w_res.netblock,
                "cidr": w_res.cidr,
            }
            for k, v in whois_data.items():
                if v:
                    rows.append(
                        {
                            "source": "WHOIS",
                            "name": k,
                            "type": "INFO",
                            "ttl": 0,
                            "value": ", ".join(v) if isinstance(v, list) else str(v),
                            "priority": None,
                        }
                    )
        except ToolkitExecutionError as exc:
            warnings.append(f"WHOIS ล้มเหลว: {exc.message}")

    return {
        "status": "ok" if rows else "warning",
        "summary": (
            f"DNS/WHOIS สำหรับ '{dns_target}' ({eff_type}): พบ {len(dns_res.records)} เรคอร์ด "
            f"[{dns_res.rcode_name}, {dns_res.latency_ms} ms]"
        ),
        "target": dns_target,
        "record_type": eff_type,
        "rcode": dns_res.rcode_name,
        "latency_ms": dns_res.latency_ms,
        "whois": whois_data,
        "warnings": warnings,
        "rows": rows,
    }


def dns_structure_analyzer(
    domain: str,
    *,
    dns_server: str = "",
    record_types: Sequence[str] = ("SOA", "NS", "A", "AAAA", "CNAME", "MX", "TXT"),
    timeout: float = 2.0,
) -> dict[str, Any]:
    """วิเคราะห์โครงสร้างโซน DNS พร้อมตามหา Glue Record (A/AAAA ของ NS/MX/CNAME)"""
    parsed = parse_target(domain)
    clean_domain = (parsed.domain or parsed.host).strip().lower()
    if not clean_domain or parsed.ip:
        raise ToolkitValidationError("A domain name is required.", param_name="domain")

    types_list = [str(t).strip().upper() for t in record_types if str(t).strip()]
    for rt in types_list:
        if rt not in DNS_TYPE_CODES:
            raise ToolkitValidationError(f"Unsupported DNS record type '{rt}'.", param_name="record_types")

    discovered: list[tuple[int, str, DnsRecord]] = []
    seen: set[tuple[str, str, str]] = set()
    rcodes: dict[str, str] = {}

    def _add(depth: int, parent: str, rec: DnsRecord) -> None:
        key = (
            rec.name.lower().rstrip("."),
            rec.record_type.upper(),
            rec.value.strip().lower(),
        )
        if key not in seen:
            seen.add(key)
            discovered.append((depth, parent, rec))

    follow_hosts: list[tuple[str, str]] = []
    for rtype in types_list:
        if rtype == "PTR":
            continue
        res = resolve_dns(clean_domain, rtype, dns_server=dns_server, timeout=timeout)
        rcodes[rtype] = res.rcode_name
        for rec in res.records:
            _add(0, clean_domain, rec)
            if rec.record_type.upper() in ("NS", "CNAME", "MX"):
                target_host = str(
                    rec.extra.get("exchange") if rec.record_type == "MX" else rec.value
                ).strip().rstrip(".")
                if target_host:
                    follow_hosts.append((rec.record_type.upper(), target_host))

    resolved_targets: set[str] = set()
    for parent_tag, host_name in follow_hosts:
        if host_name.lower() in resolved_targets:
            continue
        resolved_targets.add(host_name.lower())
        for glue_type in ("A", "AAAA"):
            try:
                g_res = resolve_dns(
                    host_name, glue_type, dns_server=dns_server, timeout=timeout
                )
            except ToolkitExecutionError:
                continue
            for rec in g_res.records:
                _add(1, f"{parent_tag}:{host_name}", rec)

    rows = [
        {
            "depth": depth,
            "parent": parent,
            "name": rec.name,
            "type": rec.record_type,
            "ttl": rec.ttl,
            "value": rec.value,
            "priority": rec.priority,
        }
        for depth, parent, rec in discovered
    ]
    return {
        "status": "ok" if rows else "warning",
        "summary": f"วิเคราะห์โครงสร้าง DNS ของ {clean_domain}: พบทั้งหมด {len(rows)} เรคอร์ด",
        "domain": clean_domain,
        "rcodes": rcodes,
        "record_count": len(rows),
        "rows": rows,
        "export_csv": rows_to_csv(rows, ["depth", "parent", "name", "type", "ttl", "value"]),
    }


def dns_audit(
    domain: str,
    *,
    dns_server: str = "",
    timeout: float = 2.0,
) -> dict[str, Any]:
    """ตรวจสอบสุขภาพ DNS เชิงลึก (SOA, NS/Glue, Dangling CNAME, MX, Reverse PTR)"""
    parsed = parse_target(domain)
    clean_domain = (parsed.domain or parsed.host).strip().lower()
    if not clean_domain or parsed.ip:
        raise ToolkitValidationError("A domain name is required.", param_name="domain")

    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    passed = 0
    warn_cnt = 0
    crit_cnt = 0

    def _record_finding(
        check_name: str,
        record_name: str,
        expected: str,
        actual: str,
        severity: str,
        message: str,
    ) -> None:
        nonlocal passed, warn_cnt, crit_cnt
        if severity == "critical":
            crit_cnt += 1
            warnings.append(message)
        elif severity == "warning":
            warn_cnt += 1
            warnings.append(message)
        else:
            passed += 1
        rows.append(
            {
                "check": check_name,
                "record_name": record_name,
                "expected": expected,
                "actual": actual,
                "severity": severity,
                "message": message,
            }
        )

    soa_res = resolve_dns(clean_domain, "SOA", dns_server=dns_server, timeout=timeout)
    if soa_res.records:
        _record_finding(
            "SOA Record",
            clean_domain,
            "SOA",
            str(soa_res.records[0].value),
            "ok",
            f"พบเรคอร์ด SOA สำหรับ {clean_domain}",
        )
    else:
        _record_finding(
            "SOA Record",
            clean_domain,
            "SOA",
            soa_res.rcode_name,
            "warning",
            f"ไม่พบเรคอร์ด SOA สำหรับ {clean_domain}",
        )

    ns_res = resolve_dns(clean_domain, "NS", dns_server=dns_server, timeout=timeout)
    if not ns_res.records:
        _record_finding(
            "NS Redundancy",
            clean_domain,
            ">= 2 NS",
            ns_res.rcode_name,
            "warning",
            f"ไม่พบเรคอร์ด NS สำหรับ {clean_domain}",
        )
    else:
        if len(ns_res.records) < 2:
            _record_finding(
                "NS Redundancy",
                clean_domain,
                ">= 2 NS",
                str(len(ns_res.records)),
                "warning",
                f"มี NS เพียง {len(ns_res.records)} เครื่อง (ควรมีอย่างน้อย 2 เครื่อง)",
            )
        for rec in ns_res.records:
            ns_host = rec.value.strip().rstrip(".").lower()
            try:
                ns_a = resolve_dns(ns_host, "A", dns_server=dns_server, timeout=timeout)
                ns_aaaa = resolve_dns(ns_host, "AAAA", dns_server=dns_server, timeout=timeout)
                ips = [r.value for r in ns_a.records + ns_aaaa.records]
                if ips:
                    _record_finding(
                        "NS Glue",
                        clean_domain,
                        f"NS {ns_host} -> IP",
                        ", ".join(ips),
                        "ok",
                        f"NS {ns_host} แปลงเป็น {', '.join(ips)} สำเร็จ",
                    )
                else:
                    _record_finding(
                        "NS Glue",
                        clean_domain,
                        f"NS {ns_host} -> IP",
                        "NXDOMAIN",
                        "critical",
                        f"พบ Lame Delegation: NS {ns_host} ไม่มี A/AAAA record",
                    )
            except ToolkitExecutionError as exc:
                _record_finding(
                    "NS Glue",
                    clean_domain,
                    f"NS {ns_host} -> IP",
                    "ERROR",
                    "warning",
                    f"ตรวจ NS {ns_host} ไม่สำเร็จ: {exc.message}",
                )

    cname_res = resolve_dns(clean_domain, "CNAME", dns_server=dns_server, timeout=timeout)
    for rec in cname_res.records:
        cname_target = rec.value.strip().rstrip(".").lower()
        try:
            ca = resolve_dns(cname_target, "A", dns_server=dns_server, timeout=timeout)
            caaaa = resolve_dns(cname_target, "AAAA", dns_server=dns_server, timeout=timeout)
            ips = [r.value for r in ca.records + caaaa.records]
            if ips:
                _record_finding(
                    "CNAME Target",
                    rec.name,
                    cname_target,
                    ", ".join(ips),
                    "ok",
                    f"CNAME {rec.name} -> {cname_target} ใช้งานได้ปกติ",
                )
            else:
                _record_finding(
                    "CNAME Target",
                    rec.name,
                    cname_target,
                    "NXDOMAIN",
                    "critical",
                    f"พบ Dangling CNAME: {rec.name} ชี้ไป {cname_target} ซึ่งไม่มีอยู่จริง",
                )
        except ToolkitExecutionError as exc:
            _record_finding(
                "CNAME Target",
                rec.name,
                cname_target,
                "ERROR",
                "warning",
                f"ตรวจ CNAME {cname_target} ไม่สำเร็จ: {exc.message}",
            )

    mx_res = resolve_dns(clean_domain, "MX", dns_server=dns_server, timeout=timeout)
    for rec in mx_res.records:
        exch = str(rec.extra.get("exchange") or rec.value).strip().rstrip(".").lower()
        try:
            ma = resolve_dns(exch, "A", dns_server=dns_server, timeout=timeout)
            maaaa = resolve_dns(exch, "AAAA", dns_server=dns_server, timeout=timeout)
            mx_ips = [r.value for r in ma.records + maaaa.records]
            if mx_ips:
                _record_finding(
                    "MX Exchange",
                    clean_domain,
                    f"MX {exch}",
                    ", ".join(mx_ips),
                    "ok",
                    f"MX {exch} -> {', '.join(mx_ips)}",
                )
            else:
                _record_finding(
                    "MX Exchange",
                    clean_domain,
                    f"MX {exch}",
                    "NXDOMAIN",
                    "warning",
                    f"MX {exch} ไม่สามารถแปลงเป็น IP ได้",
                )
        except ToolkitExecutionError as exc:
            _record_finding(
                "MX Exchange",
                clean_domain,
                f"MX {exch}",
                "ERROR",
                "warning",
                f"ตรวจ MX {exch} ไม่สำเร็จ: {exc.message}",
            )

    a_res = resolve_dns(clean_domain, "A", dns_server=dns_server, timeout=timeout)
    for rec in a_res.records:
        if rec.record_type.upper() != "A":
            continue
        ip_val = rec.value.strip()
        if not is_ip_address(ip_val):
            continue
        try:
            ptr_res = resolve_dns(ip_val, "PTR", dns_server=dns_server, timeout=timeout)
            if ptr_res.records:
                ptrs = [r.value.strip().rstrip(".").lower() for r in ptr_res.records]
                if clean_domain in ptrs:
                    _record_finding(
                        "Reverse PTR",
                        ip_val,
                        clean_domain,
                        ptrs[0],
                        "ok",
                        f"PTR ของ {ip_val} ตรงกับ {clean_domain}",
                    )
                else:
                    _record_finding(
                        "Reverse PTR",
                        ip_val,
                        clean_domain,
                        ptrs[0],
                        "warning",
                        f"PTR ของ {ip_val} คืนค่า {ptrs[0]} ไม่ตรงกับ {clean_domain}",
                    )
            else:
                _record_finding(
                    "Reverse PTR",
                    ip_val,
                    clean_domain,
                    "(no PTR)",
                    "warning",
                    f"ไม่พบเรคอร์ด PTR สำหรับ {ip_val}",
                )
        except ToolkitExecutionError:
            pass

    overall = "critical" if crit_cnt > 0 else ("warning" if warn_cnt > 0 else "ok")
    return {
        "status": overall,
        "summary": f"ตรวจสอบ DNS '{clean_domain}': ผ่าน {passed}, คำเตือน {warn_cnt}, วิกฤต {crit_cnt}",
        "domain": clean_domain,
        "passed": passed,
        "warning_count": warn_cnt,
        "critical_count": crit_cnt,
        "warnings": warnings,
        "rows": rows,
        "export_csv": rows_to_csv(rows, ["check", "record_name", "expected", "actual", "severity", "message"]),
    }


def _ipam_with_db(
    db: ToolkitDatabase | None,
    db_path: str | Path | None,
    fn: Any,
) -> Any:
    if db is not None:
        return fn(db)
    with ToolkitDatabase(db_path) as active_db:
        return fn(active_db)


def ip_address_manager(
    action: str,
    subnet: str = "",
    *,
    ip_address: str = "",
    mac_address: str = "",
    hostname: str = "",
    status_filter: str = "",
    notes: str = "",
    unused_days: int = 30,
    max_scan_hosts: int = 128,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """ระบบจัดการ IPAM (scan, list, history, reserve, release, detect_unused) ลง SQLite"""
    act = action.strip().lower()
    valid_actions = ("scan", "list", "history", "reserve", "release", "detect_unused")
    if act not in valid_actions:
        raise ToolkitValidationError(
            f"Unsupported IPAM action '{action}'.", param_name="action"
        )

    canonical_cidr = ""
    net_obj: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    if subnet.strip():
        try:
            net_obj = ipaddress.ip_network(subnet.strip(), strict=False)
            canonical_cidr = str(net_obj)
        except ValueError as exc:
            raise ToolkitValidationError(
                f"Invalid CIDR subnet '{subnet}'.", param_name="subnet"
            ) from exc

    def _run(active_db: ToolkitDatabase) -> dict[str, Any]:
        if act == "reserve":
            if not ip_address.strip():
                raise ToolkitValidationError("ip_address is required.", param_name="ip_address")
            try:
                ip_s = str(ipaddress.ip_address(ip_address.strip()))
            except ValueError as exc:
                raise ToolkitValidationError(f"Invalid IP '{ip_address}'.", param_name="ip_address") from exc
            cidr = canonical_cidr or f"{ip_s}/24"
            vendor = mac_ip_db.lookup_vendor(mac_address) if mac_address.strip() else ""
            row = active_db.upsert_ipam_entry(
                ip_s,
                subnet_cidr=cidr,
                mac_address=mac_address.strip(),
                hostname=hostname.strip(),
                vendor=vendor,
                status="reserved",
                first_seen=_utc_now(),
                last_seen=_utc_now(),
                notes=notes.strip() or "จองใช้งานแล้ว",
            )
            return {
                "status": "ok",
                "summary": f"จองไอพี {ip_s} ใน Subnet {cidr} เรียบร้อย",
                "rows": [row],
            }

        if act == "release":
            if not ip_address.strip():
                raise ToolkitValidationError("ip_address is required.", param_name="ip_address")
            try:
                ip_s = str(ipaddress.ip_address(ip_address.strip()))
            except ValueError as exc:
                raise ToolkitValidationError(f"Invalid IP '{ip_address}'.", param_name="ip_address") from exc
            existing = active_db.get_ipam_entry(ip_s)
            cidr = canonical_cidr or (existing["subnet_cidr"] if existing else f"{ip_s}/24")
            row = active_db.upsert_ipam_entry(
                ip_s,
                subnet_cidr=cidr,
                mac_address="",
                hostname="",
                vendor="",
                status="available",
                notes=notes.strip() or "ปล่อยไอพีเป็นว่างแล้ว",
            )
            return {
                "status": "ok",
                "summary": f"ปล่อยไอพี {ip_s} ให้ว่างเรียบร้อย",
                "rows": [row],
            }

        if act == "scan":
            if net_obj is None:
                raise ToolkitValidationError("subnet CIDR is required for scan.", param_name="subnet")
            active_db.upsert_ipam_subnet(
                canonical_cidr,
                name=canonical_cidr,
                description=notes.strip() or "Scanned subnet",
                last_scanned_at=_utc_now(),
            )
            arp_map: dict[str, str] = {}
            try:
                for arp_entry in get_arp_table():
                    if arp_entry.ip and arp_entry.mac:
                        arp_map[arp_entry.ip] = arp_entry.mac
            except ToolkitExecutionError:
                pass

            host_objs = list(net_obj.hosts())[: max(1, int(max_scan_hosts))]
            if not host_objs:
                host_objs = [net_obj.network_address]
            ip_strings = [str(h) for h in host_objs]

            def _probe(ip_s: str) -> tuple[str, bool, str]:
                alive = False
                try:
                    p_res = ping_host(ip_s, count=1, interval_sec=0.05, timeout_sec=0.3)
                    alive = p_res.received > 0
                except ToolkitExecutionError:
                    alive = False
                hname = ""
                if alive or ip_s in arp_map:
                    try:
                        ptr = resolve_dns(ip_s, "PTR", timeout=0.5)
                        if ptr.records:
                            hname = ptr.records[0].value.rstrip(".")
                    except ToolkitExecutionError:
                        pass
                return ip_s, alive, hname

            workers = max(1, min(16, len(ip_strings)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = dict((r[0], (r[1], r[2])) for r in pool.map(_probe, ip_strings))

            now_iso = _utc_now()
            for ip_s in ip_strings:
                existing = active_db.get_ipam_entry(ip_s)
                if existing is not None and existing["status"] == "reserved":
                    continue
                alive, hname = results[ip_s]
                mac = arp_map.get(ip_s, existing["mac_address"] if existing else "")
                vendor = (
                    mac_ip_db.lookup_vendor(mac)
                    if mac
                    else (existing["vendor"] if existing else "")
                )
                final_host = hname or (existing["hostname"] if existing else "")
                if alive:
                    active_db.upsert_ipam_entry(
                        ip_s,
                        subnet_cidr=canonical_cidr,
                        mac_address=mac,
                        hostname=final_host,
                        vendor=vendor,
                        status="active",
                        first_seen=(existing["first_seen"] if existing and existing["first_seen"] else now_iso),
                        last_seen=now_iso,
                    )
                elif existing is None:
                    active_db.upsert_ipam_entry(
                        ip_s,
                        subnet_cidr=canonical_cidr,
                        mac_address=mac,
                        hostname=final_host,
                        vendor=vendor,
                        status="available",
                        notes="ยังไม่พบการใช้งาน",
                    )

        rows = active_db.list_ipam_entries(
            subnet_cidr=canonical_cidr or None,
            status=status_filter.strip() or None,
        )
        if act == "detect_unused":
            min_days = max(1, int(unused_days))
            rows = [r for r in rows if int(r.get("days_unused") or 0) >= min_days]
        return {
            "status": "ok",
            "summary": f"IPAM ({act}): แสดง {len(rows)} รายการ"
            + (f" ใน {canonical_cidr}" if canonical_cidr else ""),
            "subnet": canonical_cidr,
            "count": len(rows),
            "rows": rows,
            "export_csv": rows_to_csv(
                rows,
                ["ip_address", "subnet_cidr", "mac_address", "hostname", "vendor", "status", "days_unused", "last_seen", "notes"],
            ),
        }

    return _ipam_with_db(db, db_path, _run)
