#!/usr/bin/env python3
"""
NE_Scan Toolkit — Config, Syslog, Trap, NetFlow, TFTP, Availability, WoL & Type-7
==================================================================================
โมดูลปฏิบัติการเครือข่าย: เปรียบเทียบ/แก้ไข/จัดเก็บ Config, ศูนย์ข้อความ Syslog,
ตัวรับและส่ง SNMP Trap, NetFlow Realtime, Availability Monitor, TFTP,
Wake-on-LAN และถอดรหัส Cisco Type-7 (ทั้งหมดบันทึกใน SQLite และ Export CSV ปลอดภัย)
"""

from __future__ import annotations

from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import re
import socket
import time
from typing import Any, Sequence

import mac_ip_db
from ne_toolkit.db import ToolkitDatabase
from ne_toolkit.mibs import resolve_oid_name
from ne_toolkit.models import (
    ToolkitExecutionError,
    ToolkitValidationError,
    rows_to_csv,
    validate_host_or_ip,
    validate_port,
)
from ne_toolkit.net_utils import (
    can_bind_udp,
    decrypt_cisco_type7,
    encrypt_cisco_type7,
    normalize_mac,
    ping_host,
    send_wake_on_lan,
)
from ne_toolkit.netflow import (
    NETFLOW_PORT_NAMES,
    NetFlowAggregator,
    NetFlowCollector,
    NetFlowRecord,
    PROTOCOL_NAMES,
)
from ne_toolkit.snmp import (
    ENTERPRISE_SPECIFIC,
    OctetString,
    SnmpClient,
    SnmpVarBind,
    TRAP_TEMPLATES,
    parse_oid,
)
from ne_toolkit.syslog import (
    SyslogReceiver,
    SyslogSender,
    format_rfc5424,
    parse_facility,
    parse_severity,
    parse_syslog_message,
)
from ne_toolkit.tftp import TftpClient, TftpServer, safe_tftp_path


_TYPE7_LINE_RE = re.compile(
    r"(?:password|secret|key-string|username\s+\S+\s+password)\s+7\s+([0-9a-fA-F]{4,})",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _with_db(
    db: ToolkitDatabase | None, db_path: str | Path | None, fn: Any
) -> Any:
    if db is not None:
        return fn(db)
    with ToolkitDatabase(db_path) as active_db:
        return fn(active_db)


def config_compare(
    running_config: str,
    startup_config: str,
    *,
    context_lines: int = 3,
    left_label: str = "startup-config",
    right_label: str = "running-config",
) -> dict[str, Any]:
    """เปรียบเทียบไฟล์ Config สองชุดแบบ Unified Diff และสรุปจำนวนบรรทัดที่ต่างกัน"""
    if context_lines < 0:
        raise ToolkitValidationError("context_lines must be >= 0.", param_name="context_lines")
    run_lines = running_config.splitlines()
    start_lines = startup_config.splitlines()
    unified = "\n".join(
        difflib.unified_diff(
            start_lines,
            run_lines,
            fromfile=left_label,
            tofile=right_label,
            n=context_lines,
            lineterm="",
        )
    )

    matcher = difflib.SequenceMatcher(None, run_lines, start_lines)
    rows: list[dict[str, Any]] = []
    added = 0
    removed = 0
    modified = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for off in range(span):
                left_val = run_lines[i1 + off] if (i1 + off) < i2 else ""
                right_val = start_lines[j1 + off] if (j1 + off) < j2 else ""
                rows.append(
                    {
                        "line_no": i1 + off + 1,
                        "diff_type": "แก้ไข",
                        "left_line": left_val,
                        "right_line": right_val,
                    }
                )
                modified += 1
        elif tag == "delete":
            for idx in range(i1, i2):
                rows.append(
                    {
                        "line_no": idx + 1,
                        "diff_type": "เพิ่มเติม",
                        "left_line": run_lines[idx],
                        "right_line": "",
                    }
                )
                added += 1
        elif tag == "insert":
            for idx in range(j1, j2):
                rows.append(
                    {
                        "line_no": idx + 1,
                        "diff_type": "ลบออก",
                        "left_line": "",
                        "right_line": start_lines[idx],
                    }
                )
                removed += 1

    changed = added + removed + modified
    return {
        "status": "warning" if changed > 0 else "ok",
        "summary": (
            f"พบความแตกต่าง {changed} บรรทัด (เพิ่ม {added}, ลบ {removed}, แก้ไข {modified})"
            if changed > 0
            else "ไฟล์ Config ทั้งสองชุดเหมือนกันทุกประการ"
        ),
        "added_lines": added,
        "removed_lines": removed,
        "modified_lines": modified,
        "changed": changed > 0,
        "unified_diff": unified,
        "rows": rows,
        "export_csv": rows_to_csv(rows, ["line_no", "diff_type", "left_line", "right_line"]),
    }


def _find_type7_secrets(config_text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(config_text.splitlines(), start=1):
        match = _TYPE7_LINE_RE.search(line)
        if match:
            enc = match.group(1)
            try:
                plain = decrypt_cisco_type7(enc)
                findings.append(
                    {
                        "line_no": idx,
                        "encrypted": enc,
                        "decrypted": plain,
                        "line": line.strip(),
                    }
                )
            except ToolkitValidationError:
                continue
    return findings


def config_editor_viewer(
    action: str,
    *,
    config_text: str = "",
    device_name: str = "device",
    device_ip: str = "",
    config_type: str = "running",
    find_text: str = "",
    replace_text: str = "",
    tag: str = "",
    notes: str = "",
    archive_id: int | None = None,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """ตรวจสอบ/แทนที่ข้อความ/ตรวจหารหัส Type-7 และจัดเก็บประวัติ Config Archive ลง SQLite"""
    act = action.strip().lower()
    valid = ("inspect", "search_replace", "archive", "list_archives", "get_archive")
    if act not in valid:
        raise ToolkitValidationError(f"Unsupported config action '{action}'.", param_name="action")

    if act == "inspect":
        if not config_text.strip():
            raise ToolkitValidationError("config_text must not be empty.", param_name="config_text")
        findings = _find_type7_secrets(config_text)
        lines = config_text.splitlines()
        rows = [
            {"line_no": idx, "content": ln, "device_name": device_name}
            for idx, ln in enumerate(lines, start=1)
        ]
        return {
            "status": "warning" if findings else "ok",
            "summary": f"ตรวจสอบ Config ({device_name}): {len(lines)} บรรทัด, พบรหัส Type-7 {len(findings)} จุด",
            "line_count": len(lines),
            "sha256": hashlib.sha256(config_text.encode("utf-8")).hexdigest(),
            "type7_findings": findings,
            "rows": rows,
        }

    if act == "search_replace":
        if not find_text:
            raise ToolkitValidationError("find_text must not be empty.", param_name="find_text")
        count = config_text.count(find_text)
        updated = config_text.replace(find_text, replace_text)
        diff_res = config_compare(updated, config_text, left_label="before", right_label="after")
        return {
            "status": "ok",
            "summary": f"แทนที่ '{find_text}' จำนวน {count} แห่ง",
            "replacements": count,
            "updated_text": updated,
            "unified_diff": diff_res["unified_diff"],
            "rows": diff_res["rows"],
        }

    def _run_db(active_db: ToolkitDatabase) -> dict[str, Any]:
        if act == "archive":
            if not config_text.strip():
                raise ToolkitValidationError("config_text must not be empty.", param_name="config_text")
            snap = active_db.save_config_snapshot(
                device_name=device_name.strip() or "device",
                device_ip=device_ip.strip(),
                config_type=config_type.strip() or "running",
                content=config_text,
                tags=[tag.strip()] if tag.strip() else [],
                notes=notes.strip(),
            )
            return {
                "status": "ok",
                "summary": f"บันทึก Config Archive #{snap['id']} สำหรับ {snap['device_name']} สำเร็จ",
                "archive_id": snap["id"],
                "sha256": snap["sha256"],
                "rows": [snap],
            }

        if act == "get_archive":
            if archive_id is None:
                raise ToolkitValidationError("archive_id is required.", param_name="archive_id")
            snap = active_db.get_config_snapshot(int(archive_id))
            if snap is None:
                raise ToolkitExecutionError(
                    f"Config archive #{archive_id} not found.", reason="not_found"
                )
            return {
                "status": "ok",
                "summary": f"ดึง Config Archive #{snap['id']} ({snap['device_name']})",
                "archive": snap,
                "rows": [snap],
            }

        snaps = active_db.list_config_snapshots(
            device_name=device_name.strip() if device_name and device_name != "device" else None
        )
        return {
            "status": "ok",
            "summary": f"พบ Config Archive ทั้งหมด {len(snaps)} รายการ",
            "count": len(snaps),
            "rows": snaps,
        }

    return _with_db(db, db_path, _run_db)


def syslog_message_center(
    action: str,
    *,
    listen_ip: str = "127.0.0.1",
    port: int = 1514,
    duration_sec: float = 0.2,
    target: str = "",
    message: str = "",
    facility: str | int = "local0",
    severity: str | int = "info",
    protocol: str = "udp",
    search: str = "",
    limit: int = 200,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """ศูนย์ควบคุม Syslog: รับจาก UDP/TCP (listen), ส่ง (send), ค้นหา (query), ล้าง (clear)"""
    act = action.strip().lower()
    if act not in ("listen", "send", "query", "clear"):
        raise ToolkitValidationError(f"Unsupported syslog action '{action}'.", param_name="action")

    def _run(active_db: ToolkitDatabase) -> dict[str, Any]:
        if act == "clear":
            deleted = active_db.clear_syslog()
            return {"status": "ok", "summary": f"ล้างข้อความ Syslog จำนวน {deleted} รายการ", "deleted": deleted, "rows": []}

        if act == "send":
            host = validate_host_or_ip(target, param_name="target")
            if not message.strip():
                raise ToolkitValidationError("message must not be empty.", param_name="message")
            fac_code = parse_facility(facility)
            sev_code = parse_severity(severity)
            eff_port = validate_port(port)
            sent_bytes = SyslogSender(timeout=2.0).send(
                host,
                message,
                port=eff_port,
                facility=fac_code,
                severity=sev_code,
                protocol=protocol,
            )
            formatted = format_rfc5424(
                message, facility=fac_code, severity=sev_code, hostname=host
            )
            parsed = parse_syslog_message(formatted, source_ip=host)
            row = active_db.insert_syslog(**parsed.to_db_dict())
            return {
                "status": "ok",
                "summary": f"ส่ง Syslog ไปยัง {host}:{eff_port} ({sent_bytes} ไบต์)",
                "bytes_sent": sent_bytes,
                "rows": [row],
            }

        eff_port = int(port)
        if act == "listen":
            with SyslogReceiver(listen_ip=listen_ip, port=eff_port, protocol=protocol) as rx:
                eff_port = rx.bound_port or eff_port
                time.sleep(max(0.05, min(float(duration_sec), 5.0)))
                for msg in reversed(rx.get_messages(limit=limit)):
                    active_db.insert_syslog(**msg.to_db_dict())

        rows = active_db.query_syslog(search=search, limit=limit)
        return {
            "status": "ok",
            "summary": f"Syslog ({act}): พบ {len(rows)} ข้อความ",
            "port": eff_port,
            "count": len(rows),
            "rows": rows,
            "export_csv": rows_to_csv(
                rows, ["received_at", "source_ip", "facility", "severity", "hostname", "tag", "message"]
            ),
        }

    return _with_db(db, db_path, _run)


def snmp_trap_receiver_action(
    action: str,
    *,
    listen_ip: str = "127.0.0.1",
    port: int = 1162,
    duration_sec: float = 0.2,
    community_filter: str = "",
    trap_oid_filter: str = "",
    limit: int = 200,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """ตัวรับและจัดการ SNMP Trap (listen, query, clear)"""
    from ne_toolkit.snmp import SnmpTrapReceiver

    act = action.strip().lower()
    if act not in ("listen", "query", "clear"):
        raise ToolkitValidationError(f"Unsupported trap receiver action '{action}'.", param_name="action")

    def _run(active_db: ToolkitDatabase) -> dict[str, Any]:
        if act == "clear":
            deleted = active_db.clear_snmp_traps()
            return {"status": "ok", "summary": f"ล้าง SNMP Trap จำนวน {deleted} รายการ", "deleted": deleted, "rows": []}

        eff_port = int(port)
        if act == "listen":
            with SnmpTrapReceiver(listen_ip=listen_ip, port=eff_port) as rx:
                eff_port = rx.bound_port or eff_port
                time.sleep(max(0.05, min(float(duration_sec), 5.0)))
                for ev in reversed(
                    rx.get_traps(
                        community_filter=community_filter,
                        trap_oid_filter=trap_oid_filter,
                        limit=limit,
                    )
                ):
                    active_db.insert_snmp_trap(**ev.to_db_dict())

        rows = active_db.query_snmp_traps(
            community=community_filter or None, limit=limit
        )
        for row in rows:
            row["trap_name"] = resolve_oid_name(row["trap_oid"], qualified=False)
            row["varbinds_json"] = json.dumps(row.get("varbinds", []), ensure_ascii=False)
        return {
            "status": "ok",
            "summary": f"SNMP Trap Receiver ({act}): พบ {len(rows)} รายการ",
            "port": eff_port,
            "count": len(rows),
            "rows": rows,
            "export_csv": rows_to_csv(
                rows,
                ["received_at", "source_ip", "snmp_version", "community", "trap_oid", "trap_name", "severity"],
            ),
        }

    return _with_db(db, db_path, _run)


def snmp_trap_editor(
    target: str,
    *,
    port: int = 1162,
    community: str = "public",
    version: str = "2c",
    template: str = "link_down",
    enterprise_oid: str = "1.3.6.1.4.1.9.1.1",
    trap_oid: str = "1.3.6.1.6.3.1.1.5.3",
    generic_trap: int = ENTERPRISE_SPECIFIC,
    specific_trap: int = 1,
    agent_addr: str = "127.0.0.1",
    message: str = "",
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """สร้างและส่งแพ็กเก็ต SNMPv1 หรือ SNMPv2c Trap จากเทมเพลตมาตรฐานหรือกำหนดเอง"""
    host = validate_host_or_ip(target)
    eff_port = validate_port(port)
    comm = community.strip() or "public"
    ver = version.strip().lower()
    if ver not in ("1", "v1", "2c", "v2c"):
        raise ToolkitValidationError("version must be 'v1' or 'v2c'.", param_name="version")

    tpl_key = template.strip().lower()
    if tpl_key in TRAP_TEMPLATES:
        tpl_gen, tpl_ent, tpl_oid, _sev, tpl_vbs = TRAP_TEMPLATES[tpl_key]
        eff_gen = tpl_gen
        eff_ent = tpl_ent
        eff_oid = tpl_oid
        vbs = [SnmpVarBind(parse_oid(o), OctetString(v)) for o, v in tpl_vbs]
    else:
        eff_gen = int(generic_trap)
        eff_ent = enterprise_oid
        eff_oid = trap_oid
        vbs = []

    if message.strip():
        vbs.append(SnmpVarBind(parse_oid("1.3.6.1.4.1.9.9.1.1.0"), OctetString(message.strip())))

    snmp = client if client is not None else SnmpClient(timeout=2.0, retries=0)
    if ver in ("1", "v1"):
        sent = snmp.send_trap_v1(
            host,
            comm,
            eff_ent,
            agent_addr,
            eff_gen,
            int(specific_trap),
            12345,
            vbs,
            port=eff_port,
        )
    else:
        sent = snmp.send_trap_v2c(
            host, comm, eff_oid, time_ticks=12345, varbinds=vbs, port=eff_port
        )

    return {
        "status": "ok",
        "summary": f"ส่ง SNMP {ver} Trap ({tpl_key}: {eff_oid}) ไปยัง {host}:{eff_port} ({sent} ไบต์)",
        "target": host,
        "port": eff_port,
        "trap_oid": eff_oid,
        "bytes_sent": sent,
        "rows": [
            {
                "target": host,
                "port": eff_port,
                "version": ver,
                "template": tpl_key,
                "trap_oid": eff_oid,
                "bytes_sent": sent,
            }
        ],
    }


def _db_row_to_nf(row: dict[str, Any]) -> NetFlowRecord:
    return NetFlowRecord(
        src_ip=row["src_ip"],
        dst_ip=row["dst_ip"],
        src_port=int(row["src_port"]),
        dst_port=int(row["dst_port"]),
        protocol=int(row["protocol"]),
        packets=int(row["packets"]),
        octets=int(row["octets"]),
        tcp_flags=int(row["tcp_flags"]),
        tos=int(row["tos"]),
        input_if=int(row["input_if"]),
        output_if=int(row["output_if"]),
        exporter_ip=row["exporter_ip"],
        captured_at=row["captured_at"],
    )


def netflow_realtime(
    action: str,
    *,
    listen_ip: str = "127.0.0.1",
    port: int = 2055,
    duration_sec: float = 0.2,
    filter_ip: str = "",
    filter_protocol: str = "",
    limit: int = 200,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """ตัวรวบรวมและวิเคราะห์ NetFlow v5 แบบเรียลไทม์ (listen, query, clear)"""
    act = action.strip().lower()
    if act not in ("listen", "query", "clear"):
        raise ToolkitValidationError(f"Unsupported NetFlow action '{action}'.", param_name="action")

    def _run(active_db: ToolkitDatabase) -> dict[str, Any]:
        if act == "clear":
            deleted = active_db.clear_netflow()
            return {"status": "ok", "summary": f"ล้าง NetFlow จำนวน {deleted} รายการ", "deleted": deleted, "rows": []}

        eff_port = int(port)
        if act == "listen":
            with NetFlowCollector(listen_ip=listen_ip, port=eff_port) as collector:
                eff_port = collector.bound_port or eff_port
                time.sleep(max(0.05, min(float(duration_sec), 5.0)))
                captured = collector.aggregator.query()
                if captured:
                    active_db.insert_netflow_batch([r.to_db_dict() for r in captured])

        db_rows = active_db.query_netflow(limit=limit)
        agg = NetFlowAggregator()
        agg.add_records([_db_row_to_nf(r) for r in db_rows])
        matched = agg.query(filter_ip=filter_ip, filter_protocol=filter_protocol)
        stats = agg.summarize(
            filter_ip=filter_ip,
            filter_protocol=filter_protocol,
            top_n=10,
            window_sec=max(0.1, float(duration_sec)),
        )
        rows = [
            {
                "timestamp": rec.captured_at,
                "src_ip": rec.src_ip,
                "dst_ip": rec.dst_ip,
                "src_port": rec.src_port,
                "dst_port": rec.dst_port,
                "protocol": PROTOCOL_NAMES.get(rec.protocol, f"IP/{rec.protocol}"),
                "service": NETFLOW_PORT_NAMES.get(rec.dst_port, f"port-{rec.dst_port}"),
                "packets": rec.packets,
                "octets": rec.octets,
            }
            for rec in matched
        ]
        series = (
            [
                {
                    "name": "Top Talkers",
                    "unit": "bytes",
                    "points": [
                        {"ts": t["ip"], "value": float(t["octets"])}
                        for t in stats["top_talkers"]
                    ],
                }
            ]
            if stats["top_talkers"]
            else []
        )
        return {
            "status": "ok",
            "summary": (
                f"NetFlow ({act}): {stats['total_flows']} flows, "
                f"{stats['total_packets']} packets, {stats['total_octets']} bytes"
            ),
            "port": eff_port,
            "stats": stats,
            "series": series,
            "rows": rows,
            "export_csv": rows_to_csv(
                rows, ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "service", "packets", "octets"]
            ),
        }

    return _with_db(db, db_path, _run)


def _tcp_probe(host: str, port: int, timeout: float) -> tuple[bool, float | None, str]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            lat = round((time.perf_counter() - t0) * 1000.0, 3)
            return True, lat, f"tcp/{port} open"
    except OSError as exc:
        return False, None, f"tcp/{port} closed ({exc.__class__.__name__})"


def availability_monitor(
    targets: Sequence[str],
    *,
    check_method: str = "tcp",
    port: int = 80,
    community: str = "public",
    checks: int = 2,
    timeout_sec: float = 1.0,
    warn_uptime_pct: float = 99.0,
    crit_uptime_pct: float = 95.0,
    client: SnmpClient | None = None,
    db: ToolkitDatabase | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """เฝ้าระวังความพร้อมใช้งาน (Uptime %) ด้วย ICMP, TCP หรือ SNMP พร้อมบันทึกประวัติ"""
    clean_targets = [
        validate_host_or_ip(t, param_name="targets")
        for t in targets
        if str(t).strip()
    ]
    if not clean_targets:
        raise ToolkitValidationError("targets must not be empty.", param_name="targets")
    method = check_method.strip().lower()
    if method not in ("icmp", "tcp", "snmp"):
        raise ToolkitValidationError("check_method must be icmp, tcp, or snmp.", param_name="check_method")
    eff_port = validate_port(port)
    eff_checks = max(1, int(checks))
    if warn_uptime_pct < crit_uptime_pct:
        raise ToolkitValidationError("warn_uptime_pct must be >= crit_uptime_pct.", param_name="warn_uptime_pct")

    snmp = client if client is not None else SnmpClient(timeout=timeout_sec, retries=0)

    def _run(active_db: ToolkitDatabase) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        series: list[dict[str, Any]] = []
        worst = "ok"
        min_up = 100.0

        for host in clean_targets:
            up_cnt = 0
            latencies: list[float] = []
            pts: list[dict[str, Any]] = []

            for c_idx in range(eff_checks):
                ts = _utc_now()
                is_up = False
                lat_ms: float | None = None
                loss = 100.0
                detail = ""
                if method == "icmp":
                    try:
                        p_res = ping_host(host, count=1, interval_sec=0.05, timeout_sec=timeout_sec)
                        is_up = p_res.received > 0
                        lat_ms = p_res.avg_ms
                        loss = p_res.packet_loss_pct
                        detail = f"icmp {p_res.received}/{p_res.transmitted}"
                    except ToolkitExecutionError as exc:
                        detail = exc.message
                elif method == "tcp":
                    is_up, lat_ms, detail = _tcp_probe(host, eff_port, timeout_sec)
                    loss = 0.0 if is_up else 100.0
                else:
                    try:
                        t0 = time.perf_counter()
                        vbs = snmp.get(host, community, ["1.3.6.1.2.1.1.3.0"], port=eff_port)
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                        is_up = bool(vbs and not vbs[0].value.is_exception)
                        loss = 0.0 if is_up else 100.0
                        detail = "snmp up" if is_up else "snmp empty"
                    except ToolkitExecutionError as exc:
                        detail = exc.message

                if is_up:
                    up_cnt += 1
                    if lat_ms is not None:
                        latencies.append(lat_ms)
                active_db.insert_availability_event(
                    host,
                    status=("up" if is_up else "down"),
                    check_method=method,
                    latency_ms=lat_ms,
                    packet_loss_pct=loss,
                    details=detail,
                    checked_at=ts,
                )
                pts.append({"ts": f"#{c_idx + 1}", "value": 100.0 if is_up else 0.0})

            uptime_pct = round((up_cnt / eff_checks) * 100.0, 2)
            min_up = min(min_up, uptime_pct)
            st = (
                "critical"
                if uptime_pct < crit_uptime_pct
                else ("warning" if uptime_pct < warn_uptime_pct else "ok")
            )
            if st == "critical" or (st == "warning" and worst == "ok"):
                worst = st
            avg_lat = round(sum(latencies) / len(latencies), 3) if latencies else None
            rows.append(
                {
                    "target": host,
                    "method": method,
                    "checks": eff_checks,
                    "up_checks": up_cnt,
                    "down_checks": eff_checks - up_cnt,
                    "uptime_pct": uptime_pct,
                    "avg_latency_ms": avg_lat,
                    "status": st,
                }
            )
            series.append({"name": host, "unit": "%", "points": pts})

        return {
            "status": worst,
            "summary": f"Availability ({method}): ตรวจ {len(rows)} เป้าหมาย, Uptime ต่ำสุด {min_up:.2f}%",
            "min_uptime_pct": min_up,
            "rows": rows,
            "series": series,
            "export_csv": rows_to_csv(
                rows, ["target", "method", "checks", "up_checks", "down_checks", "uptime_pct", "avg_latency_ms", "status"]
            ),
        }

    return _with_db(db, db_path, _run)


def tftp_server_action(
    action: str,
    *,
    root_dir: str | Path | None = None,
    listen_ip: str = "127.0.0.1",
    port: int = 1069,
    duration_sec: float = 0.2,
    host: str = "127.0.0.1",
    filename: str = "",
    content: str | bytes = b"",
    transfer_mode: str = "octet",
) -> dict[str, Any]:
    """จัดการและใช้งาน TFTP Server/Client (status, list_files, serve, put, get)"""
    act = action.strip().lower()
    if act not in ("status", "list_files", "serve", "put", "get"):
        raise ToolkitValidationError(f"Unsupported TFTP action '{action}'.", param_name="action")

    root_p = Path(root_dir) if root_dir is not None else None
    if act == "status":
        bind_ok = can_bind_udp(listen_ip, port)
        return {
            "status": "ok" if bind_ok else "warning",
            "summary": f"TFTP {listen_ip}:{port} {'พร้อมใช้งาน' if bind_ok else 'พอร์ตไม่ว่าง'}",
            "listen_ip": listen_ip,
            "port": int(port),
            "bind_ok": bind_ok,
            "rows": [{"listen_ip": listen_ip, "port": int(port), "bind_ok": bind_ok}],
        }

    if act == "list_files":
        if root_p is None:
            raise ToolkitValidationError("root_dir is required for list_files.", param_name="root_dir")
        root_p.mkdir(parents=True, exist_ok=True)
        files = [
            {"filename": str(p.relative_to(root_p)), "bytes": p.stat().st_size}
            for p in sorted(root_p.rglob("*"))
            if p.is_file()
        ]
        return {
            "status": "ok",
            "summary": f"พบไฟล์ใน TFTP Root จำนวน {len(files)} ไฟล์",
            "count": len(files),
            "rows": files,
        }

    if act == "serve":
        with TftpServer(root_dir=root_p, listen_ip=listen_ip, port=port) as srv:
            bound = srv.bound_port or port
            time.sleep(max(0.05, min(float(duration_sec), 5.0)))
            transfers = srv.get_transfers()
        rows = [
            {
                "direction": t.direction,
                "filename": t.filename,
                "client_ip": t.client_ip,
                "bytes": t.bytes_transferred,
                "status": t.status,
            }
            for t in transfers
        ]
        return {
            "status": "ok",
            "summary": f"รัน TFTP Server ที่ {listen_ip}:{bound} เสร็จสิ้น ({len(rows)} ทรานสเฟอร์)",
            "port": bound,
            "rows": rows,
        }

    if not filename.strip():
        raise ToolkitValidationError("filename is required.", param_name="filename")
    if root_p is not None:
        safe_tftp_path(root_p, filename)

    client = TftpClient(timeout=2.0, retries=2)
    eff_host = validate_host_or_ip(host)
    eff_port = validate_port(port)
    if act == "put":
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        res = client.put(eff_host, filename, raw, port=eff_port, transfer_mode=transfer_mode)
        return {
            "status": "ok",
            "summary": f"อัปโหลดไฟล์ '{filename}' ไปยัง {eff_host}:{eff_port} ({res.bytes_transferred} ไบต์)",
            "bytes_transferred": res.bytes_transferred,
            "rows": [{"filename": filename, "direction": "WRQ", "bytes": res.bytes_transferred}],
        }

    res = client.get(eff_host, filename, port=eff_port, transfer_mode=transfer_mode)
    return {
        "status": "ok",
        "summary": f"ดาวน์โหลดไฟล์ '{filename}' จาก {eff_host}:{eff_port} ({res.bytes_transferred} ไบต์)",
        "bytes_transferred": res.bytes_transferred,
        "text": res.data.decode("utf-8", errors="replace"),
        "rows": [{"filename": filename, "direction": "RRQ", "bytes": res.bytes_transferred}],
    }


def wake_on_lan(
    mac: str,
    *,
    broadcast_ip: str = "255.255.255.255",
    port: int = 9,
    repeat: int = 1,
) -> dict[str, Any]:
    """ปลุกเครื่องผ่านเครือข่าย (Wake-on-LAN Magic Packet) พร้อมระบุชื่อผู้ผลิตจาก mac_ip_db"""
    norm = normalize_mac(mac)
    vendor = mac_ip_db.lookup_vendor(norm)
    res = send_wake_on_lan(norm, broadcast_ip=broadcast_ip, port=port, repeat=repeat)
    row = {
        "mac": res.mac.upper(),
        "vendor": vendor,
        "broadcast_ip": res.broadcast_ip,
        "port": res.port,
        "packets_sent": res.packets_sent,
        "packet_size": res.packet_size,
    }
    return {
        "status": "ok",
        "summary": f"ส่งแพ็กเก็ต Wake-on-LAN {res.packets_sent} ชุด ไปยัง {res.mac.upper()} ({vendor}) ผ่าน {res.broadcast_ip}:{res.port}",
        "rows": [row],
    }


def cisco_type7_tool(
    text: str,
    *,
    action: str = "decrypt",
    salt: int = 2,
) -> dict[str, Any]:
    """ถอดรหัสหรือเข้ารหัส Cisco IOS Type-7 (รองรับทั้งรหัสเดี่ยวและไฟล์ Config หลายบรรทัด)"""
    if not isinstance(text, str) or not text.strip():
        raise ToolkitValidationError("text must not be empty.", param_name="text")
    act = action.strip().lower()
    if act not in ("decrypt", "encrypt"):
        raise ToolkitValidationError("action must be 'decrypt' or 'encrypt'.", param_name="action")

    if act == "encrypt":
        encoded = encrypt_cisco_type7(text.strip(), salt=salt)
        return {
            "status": "ok",
            "summary": f"เข้ารหัส Cisco Type-7 สำเร็จ (salt={salt:02d})",
            "encrypted": encoded,
            "rows": [{"salt": salt, "encrypted": encoded}],
        }

    cleaned = text.strip()
    if "\n" not in cleaned and " " not in cleaned and re.fullmatch(r"\d{2}[0-9a-fA-F]{2,}", cleaned):
        plain = decrypt_cisco_type7(cleaned)
        return {
            "status": "ok",
            "summary": "ถอดรหัส Cisco Type-7 สำเร็จ 1 รายการ",
            "decrypted": plain,
            "rows": [{"line_no": 1, "encrypted": cleaned, "decrypted": plain}],
        }

    findings = _find_type7_secrets(text)
    return {
        "status": "ok" if findings else "warning",
        "summary": f"สแกนข้อความ Config พบ Cisco Type-7 และถอดรหัสได้ {len(findings)} รายการ",
        "count": len(findings),
        "rows": findings,
    }
