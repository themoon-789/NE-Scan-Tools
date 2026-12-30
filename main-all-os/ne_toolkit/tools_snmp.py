#!/usr/bin/env python3
"""
NE_Scan Toolkit — SNMP, MIB, Switch Port Mapping, Routing & Health Modules
==========================================================================
โมดูลเครื่องมือ SNMP/MIB แบบครบวงจร (Offline MIB Viewer, MIB Walk/Browser/Scanner,
Update System MIBs, SNMP Sweep, Switch Port Mapper พร้อม Cisco @vlan,
Subnet Route List, Remote TCP Reset, Cisco Proxy Ping และ SNMP Health/OID Graph)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import time
from typing import Any, Sequence

import mac_ip_db
from ne_toolkit.mibs import get_default_mib_database
from ne_toolkit.models import (
    ToolkitExecutionError,
    ToolkitValidationError,
    rows_to_csv,
    validate_host_or_ip,
    validate_port,
)
from ne_toolkit.net_utils import (
    get_local_interfaces,
    get_local_tcp_connections,
    normalize_mac,
    poll_local_cpu,
    poll_local_memory,
)
from ne_toolkit.snmp import (
    Counter32,
    Gauge32,
    Integer,
    IpAddress,
    ObjectIdentifier,
    OctetString,
    SnmpClient,
    SnmpCodecError,
    SnmpVarBind,
    TimeTicks,
    format_oid,
    parse_oid,
)


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_ZERO_IPV4 = str(ipaddress.IPv4Address(0))

_TCP_STATES: dict[int, str] = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RECEIVED",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    10: "CLOSING",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

_ROUTE_TYPE_TH: dict[int, str] = {
    1: "อื่น ๆ (other)",
    2: "ปฏิเสธ (reject)",
    3: "เชื่อมต่อตรง (local)",
    4: "ผ่านเราเตอร์ (remote)",
}

_ROUTE_PROTO_MAP: dict[int, str] = {
    1: "other",
    2: "local",
    3: "netmgmt",
    4: "icmp",
    5: "egp",
    8: "rip",
    9: "is-is",
    13: "ospf",
    14: "bgp",
}

_SYSTEM_MIB_DEFS: tuple[tuple[str, str, str], ...] = (
    ("1.3.6.1.2.1.1.1.0", "sysDescr", "read-only"),
    ("1.3.6.1.2.1.1.2.0", "sysObjectID", "read-only"),
    ("1.3.6.1.2.1.1.3.0", "sysUpTime", "read-only"),
    ("1.3.6.1.2.1.1.4.0", "sysContact", "read-write"),
    ("1.3.6.1.2.1.1.5.0", "sysName", "read-write"),
    ("1.3.6.1.2.1.1.6.0", "sysLocation", "read-write"),
    ("1.3.6.1.2.1.1.7.0", "sysServices", "read-only"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _snmp_int(val: Any, default: int | None = None) -> int | None:
    if val is None or getattr(val, "is_exception", False):
        return default
    py_val = val.to_python() if hasattr(val, "to_python") else val
    if isinstance(py_val, bool):
        return int(py_val)
    if isinstance(py_val, (int, float)):
        return int(py_val)
    try:
        return int(float(str(py_val).strip()))
    except (TypeError, ValueError):
        return default


def _snmp_str(val: Any) -> str:
    if val is None or getattr(val, "is_exception", False):
        return ""
    if hasattr(val, "as_str"):
        return str(val.as_str())
    py_val = val.to_python() if hasattr(val, "to_python") else val
    if isinstance(py_val, bytes):
        return py_val.decode("utf-8", errors="replace")
    return str(py_val) if py_val is not None else ""


def _snmp_mac(vb: SnmpVarBind) -> str:
    raw_val = vb.value
    if isinstance(raw_val, OctetString) and len(raw_val.value) == 6:
        return ":".join(f"{b:02x}" for b in raw_val.value)
    text = _snmp_str(raw_val)
    try:
        return normalize_mac(text)
    except ToolkitValidationError:
        return ""


def _format_timeticks(ticks: int) -> str:
    total_sec = max(0, int(ticks)) // 100
    days, rem = divmod(total_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}:{mins:02d}:{secs:02d}"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"


def _format_speed(speed_bps: int) -> str:
    if speed_bps <= 0:
        return "-"
    if speed_bps >= 1_000_000_000:
        return f"{speed_bps / 1_000_000_000:.1f} Gbps"
    if speed_bps >= 1_000_000:
        return f"{speed_bps / 1_000_000:.0f} Mbps"
    return f"{speed_bps / 1000:.0f} Kbps"


def _make_client(
    client: SnmpClient | None, timeout: float = 1.5, retries: int = 0
) -> SnmpClient:
    return client if client is not None else SnmpClient(timeout=timeout, retries=retries)


def mib_viewer(
    query: str = "",
    *,
    mib_name: str = "",
    syntax: str = "",
    access: str = "",
    root_oid: str = "1.3.6.1",
    max_depth: int = 3,
    limit: int = 200,
) -> dict[str, Any]:
    """ค้นหาและแสดงโครงสร้างฐานข้อมูล MIB แบบออฟไลน์"""
    mib_db = get_default_mib_database()
    modules = [m.to_dict() for m in mib_db.list_modules()]
    matched = mib_db.search(
        query, mib_name=mib_name, syntax=syntax, access=access, limit=limit
    )
    rows = [node.to_dict() for node in matched]
    tree = mib_db.get_tree(root_oid=root_oid, max_depth=max_depth)
    return {
        "status": "ok" if rows else "warning",
        "summary": f"พบโหนด MIB {len(rows)} รายการ จาก {len(modules)} โมดูล",
        "rows": rows,
        "modules": modules,
        "tree": tree,
        "total_matches": len(rows),
        "module_count": len(modules),
    }


def mib_walk(
    target: str,
    *,
    community: str = "public",
    root_oid: str = "1.3.6.1.2.1.1",
    port: int = 161,
    version: str = "2c",
    max_objects: int = 200,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """สำรวจ (Walk) ค่า OID ภายใต้ root_oid พร้อมจับคู่ชื่อโมดูล MIB"""
    host = validate_host_or_ip(target)
    comm = community.strip()
    if not comm:
        raise ToolkitValidationError("SNMP community must not be empty.", param_name="community")
    eff_port = validate_port(port)
    parsed_root = parse_oid(root_oid)
    if max_objects < 1:
        raise ToolkitValidationError("max_objects must be >= 1.", param_name="max_objects")

    snmp = _make_client(client, timeout=1.5, retries=0)
    walked = snmp.walk(
        host,
        comm,
        parsed_root,
        port=eff_port,
        version=version,
        max_objects=max_objects,
    )
    mib_db = get_default_mib_database()
    rows: list[dict[str, Any]] = []
    mib_counts: dict[str, int] = {}
    for vb in walked:
        node, _ = mib_db.resolve_oid(vb.oid)
        mib_mod = node.module if node is not None else "UNKNOWN"
        mib_counts[mib_mod] = mib_counts.get(mib_mod, 0) + 1
        rows.append(
            {
                "oid": vb.oid_str,
                "name": mib_db.oid_to_name(vb.oid, qualified=False),
                "mib_name": mib_mod,
                "syntax": node.syntax if node is not None else vb.value.type_name,
                "access": node.access if node is not None else "unknown",
                "value": vb.value.to_python(),
                "value_type": vb.value.type_name,
            }
        )
    return {
        "status": "ok" if rows else "warning",
        "summary": f"SNMP Walk {host}:{eff_port} ที่ {format_oid(parsed_root)} พบ {len(rows)} รายการ",
        "target": host,
        "root_oid": format_oid(parsed_root),
        "object_count": len(rows),
        "mib_counts": mib_counts,
        "rows": rows,
        "export_csv": rows_to_csv(
            rows, ["oid", "name", "mib_name", "syntax", "access", "value", "value_type"]
        ),
    }


def _parse_set_value(raw_value: str, value_type: str) -> Any:
    vtype = value_type.strip().lower()
    try:
        if vtype in ("int", "integer", "integer32"):
            return Integer(int(raw_value))
        if vtype == "gauge32":
            return Gauge32(int(raw_value))
        if vtype == "counter32":
            return Counter32(int(raw_value))
        if vtype == "timeticks":
            return TimeTicks(int(raw_value))
    except (TypeError, ValueError) as exc:
        raise ToolkitValidationError(
            f"Invalid {vtype} value '{raw_value}'.", param_name="set_value"
        ) from exc
    if vtype in ("ip", "ipaddress"):
        return IpAddress(raw_value)
    if vtype in ("oid", "objectidentifier"):
        return ObjectIdentifier(parse_oid(raw_value))
    return OctetString(raw_value)


def snmp_mib_browser(
    target: str,
    oid: str,
    *,
    community: str = "public",
    operation: str = "get",
    set_value: str = "",
    value_type: str = "str",
    port: int = 161,
    version: str = "2c",
    max_objects: int = 200,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """เบราว์เซอร์ SNMP รองรับ Get, GetNext, Walk และ Set พร้อมแปลชื่อ MIB"""
    host = validate_host_or_ip(target)
    comm = community.strip()
    if not comm:
        raise ToolkitValidationError("SNMP community must not be empty.", param_name="community")
    eff_port = validate_port(port)
    op = operation.strip().lower()
    if op not in ("get", "getnext", "walk", "set"):
        raise ToolkitValidationError(
            f"Unsupported SNMP browser operation '{operation}'.", param_name="operation"
        )

    mib_db = get_default_mib_database()
    cleaned_oid = oid.strip()
    if cleaned_oid and not cleaned_oid.lstrip(".").replace(".", "").isdigit():
        resolved = mib_db.name_to_oid(cleaned_oid, scalar_instance=(op == "get"))
        if resolved is None:
            raise ToolkitValidationError(
                f"Unknown MIB object name '{oid}'.", param_name="oid"
            )
        cleaned_oid = resolved

    parsed_oid = parse_oid(cleaned_oid)
    snmp = _make_client(client, timeout=1.5, retries=0)

    if op == "get":
        varbinds = snmp.get(host, comm, [parsed_oid], port=eff_port, version=version)
    elif op == "getnext":
        varbinds = snmp.get_next(host, comm, [parsed_oid], port=eff_port, version=version)
    elif op == "walk":
        varbinds = snmp.walk(
            host, comm, parsed_oid, port=eff_port, version=version, max_objects=max_objects
        )
    else:
        snmp_val = _parse_set_value(set_value, value_type)
        varbinds = snmp.set(
            host, comm, [SnmpVarBind(parsed_oid, snmp_val)], port=eff_port, version=version
        )

    rows: list[dict[str, Any]] = []
    has_exc = False
    for vb in varbinds:
        node, _ = mib_db.resolve_oid(vb.oid)
        if vb.value.is_exception:
            has_exc = True
            val_repr: Any = vb.value.type_name
        else:
            val_repr = vb.value.to_python()
        rows.append(
            {
                "oid": vb.oid_str,
                "name": mib_db.oid_to_name(vb.oid, qualified=False),
                "mib_name": node.module if node is not None else "UNKNOWN",
                "syntax": node.syntax if node is not None else vb.value.type_name,
                "access": node.access if node is not None else "unknown",
                "value": val_repr,
                "value_type": vb.value.type_name,
                "description": node.description if node is not None else "",
            }
        )

    status = "warning" if (not rows or has_exc) else "ok"
    return {
        "status": status,
        "summary": f"SNMP {op.upper()} ที่ {host}:{eff_port} ({format_oid(parsed_oid)}) ได้รับ {len(rows)} รายการ",
        "target": host,
        "oid": format_oid(parsed_oid),
        "operation": op,
        "object_count": len(rows),
        "supported_mibs": mib_db.infer_modules_for_oids([vb.oid for vb in varbinds]),
        "rows": rows,
    }


def mib_scanner(
    targets: Sequence[str],
    mibs: Sequence[str],
    *,
    community: str = "public",
    port: int = 161,
    version: str = "2c",
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """ตรวจสอบว่าเป้าหมายแต่ละเครื่องรองรับโมดูล MIB หรือ OID ใดบ้าง"""
    clean_targets = [validate_host_or_ip(t, param_name="targets") for t in targets if str(t).strip()]
    clean_mibs = [str(m).strip() for m in mibs if str(m).strip()]
    if not clean_targets:
        raise ToolkitValidationError("targets must not be empty.", param_name="targets")
    if not clean_mibs:
        raise ToolkitValidationError("mibs must not be empty.", param_name="mibs")
    comm = community.strip() or "public"
    eff_port = validate_port(port)

    mib_db = get_default_mib_database()
    resolved_specs: list[tuple[str, str, tuple[str, ...], str]] = []
    warnings: list[str] = []
    for entry in clean_mibs:
        mod = mib_db.get_module(entry)
        if mod is not None:
            resolved_specs.append((mod.name, mod.enterprise, mod.root_oids, mod.description))
            continue
        try:
            oid_s = format_oid(parse_oid(entry))
            inferred = mib_db.infer_modules_for_oids([oid_s])
            resolved_specs.append((inferred[0] if inferred else entry, "", (oid_s,), entry))
        except SnmpCodecError:
            resolved_specs.append((entry, "", (), "ไม่รู้จักโมดูล MIB"))
            warnings.append(f"ไม่พบโมดูล MIB '{entry}' ในฐานข้อมูล")

    snmp = _make_client(client, timeout=1.0, retries=0)
    rows: list[dict[str, Any]] = []
    supported_by_target: dict[str, list[str]] = {}

    for host in clean_targets:
        supported_by_target[host] = []
        for mod_name, enterprise, root_oids, desc in resolved_specs:
            if not root_oids:
                rows.append(
                    {
                        "target": host,
                        "mib_name": mod_name,
                        "root_oid": "-",
                        "enterprise": enterprise or "-",
                        "supported": False,
                        "sample_oid": "-",
                        "value": "-",
                        "description": desc,
                        "status": "ไม่รองรับ",
                    }
                )
                continue
            hit_vb: SnmpVarBind | None = None
            for r_oid in root_oids:
                try:
                    vbs = snmp.walk(
                        host, comm, r_oid, port=eff_port, version=version, max_objects=1, use_bulk=False
                    )
                    if vbs and not vbs[0].value.is_exception:
                        hit_vb = vbs[0]
                        break
                except ToolkitExecutionError:
                    continue
            if hit_vb is not None:
                supported_by_target[host].append(mod_name)
                rows.append(
                    {
                        "target": host,
                        "mib_name": mod_name,
                        "root_oid": root_oids[0],
                        "enterprise": enterprise or "-",
                        "supported": True,
                        "sample_oid": hit_vb.oid_str,
                        "value": str(hit_vb.value.to_python()),
                        "description": desc,
                        "status": "รองรับ",
                    }
                )
            else:
                rows.append(
                    {
                        "target": host,
                        "mib_name": mod_name,
                        "root_oid": root_oids[0],
                        "enterprise": enterprise or "-",
                        "supported": False,
                        "sample_oid": "-",
                        "value": "-",
                        "description": desc,
                        "status": "ไม่ตอบสนอง",
                    }
                )

    supported_count = sum(1 for r in rows if r["supported"])
    return {
        "status": "ok" if supported_count > 0 else "warning",
        "summary": f"สแกน MIB {len(clean_targets)} เป้าหมาย พบที่รองรับ {supported_count}/{len(rows)} รายการ",
        "supported_by_target": supported_by_target,
        "supported_count": supported_count,
        "warnings": warnings,
        "rows": rows,
    }


def update_system_mibs(
    target: str,
    *,
    community: str = "private",
    action: str = "get",
    sys_contact: str = "",
    sys_name: str = "",
    sys_location: str = "",
    port: int = 161,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """อ่านหรือแก้ไขข้อมูล MIB-2 System Group (sysContact, sysName, sysLocation)"""
    host = validate_host_or_ip(target)
    comm = community.strip() or "private"
    act = action.strip().lower()
    if act not in ("get", "set"):
        raise ToolkitValidationError("action must be 'get' or 'set'.", param_name="action")
    eff_port = validate_port(port)

    snmp = _make_client(client, timeout=1.5, retries=1)
    updated_oids: set[str] = set()
    updated_fields: list[str] = []

    if act == "set":
        set_vbs: list[SnmpVarBind] = []
        if sys_contact.strip():
            set_vbs.append(
                SnmpVarBind(parse_oid("1.3.6.1.2.1.1.4.0"), OctetString(sys_contact.strip()))
            )
            updated_oids.add("1.3.6.1.2.1.1.4.0")
            updated_fields.append("sysContact")
        if sys_name.strip():
            set_vbs.append(
                SnmpVarBind(parse_oid("1.3.6.1.2.1.1.5.0"), OctetString(sys_name.strip()))
            )
            updated_oids.add("1.3.6.1.2.1.1.5.0")
            updated_fields.append("sysName")
        if sys_location.strip():
            set_vbs.append(
                SnmpVarBind(parse_oid("1.3.6.1.2.1.1.6.0"), OctetString(sys_location.strip()))
            )
            updated_oids.add("1.3.6.1.2.1.1.6.0")
            updated_fields.append("sysLocation")
        if not set_vbs:
            raise ToolkitValidationError(
                "At least one of sys_contact, sys_name, or sys_location must be provided.",
                param_name="sys_contact",
            )
        snmp.set(host, comm, set_vbs, port=eff_port)

    oid_list = [item[0] for item in _SYSTEM_MIB_DEFS]
    vbs = snmp.get(host, comm, oid_list, port=eff_port)
    val_by_oid = {format_oid(vb.oid): _snmp_str(vb.value) for vb in vbs}

    rows: list[dict[str, Any]] = []
    for oid_s, obj_name, acc in _SYSTEM_MIB_DEFS:
        rows.append(
            {
                "oid": oid_s,
                "name": obj_name,
                "access": acc,
                "value": val_by_oid.get(oid_s, ""),
                "updated": oid_s in updated_oids,
            }
        )

    return {
        "status": "ok",
        "summary": (
            f"อัปเดต System MIBs บน {host} สำเร็จ ({', '.join(updated_fields)})"
            if act == "set"
            else f"อ่านข้อมูล System MIBs จาก {host} จำนวน {len(rows)} รายการ"
        ),
        "target": host,
        "action": act,
        "updated_fields": updated_fields,
        "sys_contact": val_by_oid.get("1.3.6.1.2.1.1.4.0", ""),
        "sys_name": val_by_oid.get("1.3.6.1.2.1.1.5.0", ""),
        "sys_location": val_by_oid.get("1.3.6.1.2.1.1.6.0", ""),
        "rows": rows,
    }


def _expand_targets(target_or_cidr: str, max_hosts: int = 256) -> list[str]:
    text = str(target_or_cidr).strip()
    if not text:
        raise ToolkitValidationError("target_range must not be empty.", param_name="target_range")
    if "/" in text:
        try:
            net = ipaddress.IPv4Network(text, strict=False)
        except ValueError as exc:
            raise ToolkitValidationError(f"Invalid CIDR '{text}'.", param_name="target_range") from exc
        hosts = [str(ip) for ip in net.hosts()]
        if not hosts:
            hosts = [str(net.network_address)]
        return hosts[:max_hosts]
    return [validate_host_or_ip(text, param_name="target_range")]


def snmp_sweep(
    target_range: str,
    *,
    communities: Sequence[str] = ("public", "private"),
    port: int = 161,
    timeout: float = 0.8,
    max_hosts: int = 256,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """กวาดตรวจสอบ SNMP (BER v2c) ข้ามช่วง IP หรือ CIDR เพื่อดึงข้อมูล System Group"""
    hosts = _expand_targets(target_range, max_hosts=max_hosts)
    comms = [str(c).strip() for c in communities if str(c).strip()] or ["public"]
    eff_port = validate_port(port)
    snmp = _make_client(client, timeout=timeout, retries=0)
    oids = [
        "1.3.6.1.2.1.1.1.0",
        "1.3.6.1.2.1.1.2.0",
        "1.3.6.1.2.1.1.3.0",
        "1.3.6.1.2.1.1.4.0",
        "1.3.6.1.2.1.1.5.0",
        "1.3.6.1.2.1.1.6.0",
    ]

    def _probe(ip_str: str) -> dict[str, Any] | None:
        for comm in comms:
            try:
                vbs = snmp.get(ip_str, comm, oids, port=eff_port)
            except ToolkitExecutionError:
                continue
            if len(vbs) < 6 or all(vb.value.is_exception for vb in vbs):
                continue
            uptime_ticks = _snmp_int(vbs[2].value, 0) or 0
            sys_name = _snmp_str(vbs[4].value)
            return {
                "ip": ip_str,
                "community": comm,
                "sys_name": sys_name or ip_str,
                "sys_location": _snmp_str(vbs[5].value),
                "sys_contact": _snmp_str(vbs[3].value),
                "uptime": _format_timeticks(uptime_ticks),
                "description": _snmp_str(vbs[0].value),
                "sys_object_id": _snmp_str(vbs[1].value),
            }
        return None

    workers = max(1, min(16, len(hosts)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        probed = list(pool.map(_probe, hosts))
    rows = [r for r in probed if r is not None]
    return {
        "status": "ok" if rows else "warning",
        "summary": f"SNMP Sweep {target_range}: ตรวจ {len(hosts)} โฮสต์ พบตอบสนอง {len(rows)} เครื่อง",
        "hosts_probed": len(hosts),
        "responders_count": len(rows),
        "rows": rows,
        "export_csv": rows_to_csv(
            rows, ["ip", "community", "sys_name", "sys_location", "sys_contact", "uptime", "description"]
        ),
    }


def switch_port_mapper(
    switch_ip: str,
    *,
    community: str = "public",
    router_ip: str = "",
    port: int = 161,
    cisco_vlan_indexing: bool = False,
    vlans: Sequence[int] = (),
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """
    แมปพอร์ตสวิตช์เข้ากับ MAC / Vendor (mac_ip_db) / VLAN / IP ผ่าน BRIDGE-MIB, Q-BRIDGE-MIB,
    และรองรับ Cisco community@vlan indexing เมื่อไม่มี Q-BRIDGE-MIB
    """
    sw_host = validate_host_or_ip(switch_ip, param_name="switch_ip")
    rtr_host = validate_host_or_ip(router_ip, param_name="router_ip") if router_ip.strip() else ""
    comm = community.strip()
    if not comm:
        raise ToolkitValidationError("SNMP community must not be empty.", param_name="community")
    eff_port = validate_port(port)

    snmp = _make_client(client, timeout=1.5, retries=0)
    try:
        sys_vbs = snmp.get(sw_host, comm, ["1.3.6.1.2.1.1.5.0"], port=eff_port)
        switch_name = _snmp_str(sys_vbs[0].value) or sw_host
    except ToolkitExecutionError:
        switch_name = sw_host

    if_info: dict[int, dict[str, Any]] = {}
    for oid_root, field_name in (
        ("1.3.6.1.2.1.2.2.1.2", "descr"),
        ("1.3.6.1.2.1.2.2.1.5", "speed"),
        ("1.3.6.1.2.1.2.2.1.8", "oper"),
        ("1.3.6.1.2.1.31.1.1.1.1", "name"),
    ):
        try:
            vbs = snmp.walk(sw_host, comm, oid_root, port=eff_port, max_objects=256, use_bulk=False)
        except ToolkitExecutionError:
            vbs = []
        for vb in vbs:
            idx = vb.oid[-1]
            entry = if_info.setdefault(idx, {"if_index": idx})
            if field_name in ("speed", "oper"):
                entry[field_name] = _snmp_int(vb.value, 0) or 0
            else:
                entry[field_name] = _snmp_str(vb.value)

    bp_to_if: dict[int, int] = {}
    try:
        for vb in snmp.walk(
            sw_host, comm, "1.3.6.1.2.1.17.1.4.1.2", port=eff_port, max_objects=256, use_bulk=False
        ):
            bp_to_if[vb.oid[-1]] = _snmp_int(vb.value, vb.oid[-1]) or vb.oid[-1]
    except ToolkitExecutionError:
        pass

    port_pvid: dict[int, int] = {}
    try:
        for vb in snmp.walk(
            sw_host, comm, "1.3.6.1.2.1.17.7.1.4.5.1.1", port=eff_port, max_objects=256, use_bulk=False
        ):
            port_pvid[vb.oid[-1]] = _snmp_int(vb.value, 1) or 1
    except ToolkitExecutionError:
        pass

    vlan_names: dict[int, str] = {}
    try:
        for vb in snmp.walk(
            sw_host, comm, "1.3.6.1.2.1.17.7.1.4.3.1.1", port=eff_port, max_objects=256, use_bulk=False
        ):
            vlan_names[vb.oid[-1]] = _snmp_str(vb.value)
    except ToolkitExecutionError:
        pass

    fdb_mac_port: dict[str, int] = {}
    try:
        for vb in snmp.walk(
            sw_host, comm, "1.3.6.1.2.1.17.4.3.1.2", port=eff_port, max_objects=512, use_bulk=False
        ):
            if len(vb.oid) >= 6:
                mac_s = ":".join(f"{b & 0xFF:02x}" for b in vb.oid[-6:])
                fdb_mac_port[mac_s] = _snmp_int(vb.value, 0) or 0
    except ToolkitExecutionError:
        pass

    fdb_vlan_map: dict[str, tuple[int, int]] = {}
    try:
        for vb in snmp.walk(
            sw_host, comm, "1.3.6.1.2.1.17.7.1.2.2.1.2", port=eff_port, max_objects=512, use_bulk=False
        ):
            if len(vb.oid) >= 7:
                vlan_id = int(vb.oid[-7])
                mac_s = ":".join(f"{b & 0xFF:02x}" for b in vb.oid[-6:])
                port_num = _snmp_int(vb.value, 0) or 0
                fdb_vlan_map[mac_s] = (vlan_id, port_num)
                fdb_mac_port.setdefault(mac_s, port_num)
    except ToolkitExecutionError:
        pass

    # Fallback สำหรับ Cisco community@vlan indexing เมื่อ Q-BRIDGE-MIB ว่างเปล่า
    if not fdb_vlan_map and (cisco_vlan_indexing or vlans):
        target_vlans = [int(v) for v in vlans if int(v) > 0]
        if not target_vlans:
            try:
                for vb in snmp.walk(
                    sw_host, comm, "1.3.6.1.4.1.9.9.46.1.3.1.1.4", port=eff_port, max_objects=256, use_bulk=False
                ):
                    vid = int(vb.oid[-1])
                    vlan_names.setdefault(vid, _snmp_str(vb.value))
                    if vid not in (1002, 1003, 1004, 1005):
                        target_vlans.append(vid)
            except ToolkitExecutionError:
                pass
        for vid in target_vlans:
            vlan_comm = f"{comm}@{vid}"
            try:
                for vb in snmp.walk(
                    sw_host, vlan_comm, "1.3.6.1.2.1.17.1.4.1.2", port=eff_port, max_objects=256, use_bulk=False
                ):
                    bp_to_if.setdefault(vb.oid[-1], _snmp_int(vb.value, vb.oid[-1]) or vb.oid[-1])
                for vb in snmp.walk(
                    sw_host, vlan_comm, "1.3.6.1.2.1.17.4.3.1.2", port=eff_port, max_objects=512, use_bulk=False
                ):
                    if len(vb.oid) >= 6:
                        mac_s = ":".join(f"{b & 0xFF:02x}" for b in vb.oid[-6:])
                        pnum = _snmp_int(vb.value, 0) or 0
                        fdb_vlan_map[mac_s] = (vid, pnum)
                        fdb_mac_port.setdefault(mac_s, pnum)
            except ToolkitExecutionError:
                continue

    mac_to_ip: dict[str, str] = {}
    warnings: list[str] = []

    def _walk_arp(arp_host: str) -> bool:
        try:
            vbs = snmp.walk(
                arp_host, comm, "1.3.6.1.2.1.4.22.1.2", port=eff_port, max_objects=512, use_bulk=False
            )
        except ToolkitExecutionError:
            return False
        for vb in vbs:
            if len(vb.oid) < 4:
                continue
            ip_s = ".".join(str(x) for x in vb.oid[-4:])
            mac_s = _snmp_mac(vb)
            if mac_s:
                mac_to_ip.setdefault(mac_s, ip_s)
        return bool(vbs)

    if rtr_host and not _walk_arp(rtr_host):
        warnings.append(f"ไม่สามารถอ่าน ARP table จากเราเตอร์ {rtr_host}")
    _walk_arp(sw_host)

    rows: list[dict[str, Any]] = []
    correlated = 0
    for mac_s, bp in sorted(fdb_mac_port.items(), key=lambda item: (item[1], item[0])):
        vlan_id, q_port = fdb_vlan_map.get(mac_s, (port_pvid.get(bp, 1), bp))
        eff_bp = bp or q_port
        if_idx = bp_to_if.get(eff_bp, eff_bp)
        iface = if_info.get(if_idx, {})
        if_name = iface.get("name") or iface.get("descr") or f"Port {eff_bp}"
        oper_up = int(iface.get("oper", 1)) == 1
        vlan_name = vlan_names.get(vlan_id, "")
        vlan_disp = f"{vlan_id} ({vlan_name})" if vlan_name else str(vlan_id)
        ip_s = mac_to_ip.get(mac_s, "")
        if ip_s:
            correlated += 1
        vendor = mac_ip_db.lookup_vendor(mac_s)
        rows.append(
            {
                "switch_port": eff_bp,
                "if_index": if_idx,
                "if_name": if_name,
                "oper_status": "up" if oper_up else "down",
                "vlan": vlan_disp,
                "mac": mac_s.upper(),
                "vendor": vendor,
                "ip": ip_s,
                "speed": _format_speed(int(iface.get("speed", 0))),
            }
        )

    return {
        "status": "ok" if rows else "warning",
        "summary": f"Switch Port Mapper ({switch_name}): พบ {len(rows)} MAC, จับคู่ IP สำเร็จ {correlated} รายการ",
        "switch_ip": sw_host,
        "switch_name": switch_name,
        "mapped_entries": len(rows),
        "correlated_ips": correlated,
        "warnings": warnings,
        "rows": rows,
        "export_csv": rows_to_csv(
            rows, ["switch_port", "if_index", "if_name", "oper_status", "vlan", "mac", "vendor", "ip", "speed"]
        ),
    }


def subnet_list(
    target: str,
    *,
    community: str = "public",
    port: int = 161,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """ดึงรายการ Subnet และเส้นทางจาก Routing/Interface MIB ของเราเตอร์"""
    host = validate_host_or_ip(target)
    comm = community.strip()
    if not comm:
        raise ToolkitValidationError("SNMP community must not be empty.", param_name="community")
    eff_port = validate_port(port)

    snmp = _make_client(client, timeout=1.5, retries=0)
    sys_vbs = snmp.get(host, comm, ["1.3.6.1.2.1.1.5.0"], port=eff_port)
    sys_name = _snmp_str(sys_vbs[0].value) if sys_vbs else host

    cidr_entries: dict[tuple[int, ...], dict[str, Any]] = {}
    for suffix, key in (
        ("1", "dest"),
        ("2", "mask"),
        ("4", "next_hop"),
        ("5", "if_index"),
        ("6", "type"),
        ("7", "proto"),
        ("11", "metric"),
    ):
        try:
            vbs = snmp.walk(
                host, comm, f"1.3.6.1.2.1.4.24.4.1.{suffix}", port=eff_port, max_objects=256, use_bulk=False
            )
        except ToolkitExecutionError:
            vbs = []
        for vb in vbs:
            row_map = cidr_entries.setdefault(vb.oid[11:], {})
            row_map[key] = _snmp_int(vb.value, 0) if key in ("if_index", "type", "proto", "metric") else _snmp_str(vb.value)

    if not cidr_entries:
        for suffix, key in (
            ("1", "dest"),
            ("2", "if_index"),
            ("3", "metric"),
            ("7", "next_hop"),
            ("8", "type"),
            ("9", "proto"),
            ("11", "mask"),
        ):
            try:
                vbs = snmp.walk(
                    host, comm, f"1.3.6.1.2.1.4.21.1.{suffix}", port=eff_port, max_objects=256, use_bulk=False
                )
            except ToolkitExecutionError:
                vbs = []
            for vb in vbs:
                row_map = cidr_entries.setdefault(vb.oid[10:], {})
                row_map[key] = _snmp_int(vb.value, 0) if key in ("if_index", "type", "proto", "metric") else _snmp_str(vb.value)

    rows: list[dict[str, Any]] = []
    seen_cidrs: set[tuple[str, str, int]] = set()
    for entry in cidr_entries.values():
        dest = str(entry.get("dest") or "").strip()
        mask = str(entry.get("mask") or "").strip()
        if not dest or not mask:
            continue
        try:
            net = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
        except ValueError:
            continue
        cidr_s = str(net)
        next_hop = str(entry.get("next_hop") or _ZERO_IPV4)
        if_idx = int(entry.get("if_index") or 0)
        dedup = (cidr_s, next_hop, if_idx)
        if dedup in seen_cidrs:
            continue
        seen_cidrs.add(dedup)
        rtype_code = int(entry.get("type") or 1)
        rproto_code = int(entry.get("proto") or 1)
        rows.append(
            {
                "subnet": str(net.network_address),
                "netmask": str(net.netmask),
                "cidr": cidr_s,
                "next_hop": next_hop,
                "if_index": if_idx,
                "route_type": _ROUTE_TYPE_TH.get(rtype_code, str(rtype_code)),
                "route_proto": _ROUTE_PROTO_MAP.get(rproto_code, str(rproto_code)),
                "metric": int(entry.get("metric") or 0),
                "device": sys_name or host,
            }
        )

    if not rows:
        addr_entries: dict[tuple[int, ...], dict[str, Any]] = {}
        for suffix, key in (("1", "ip"), ("2", "if_index"), ("3", "mask")):
            try:
                vbs = snmp.walk(
                    host, comm, f"1.3.6.1.2.1.4.20.1.{suffix}", port=eff_port, max_objects=128, use_bulk=False
                )
            except ToolkitExecutionError:
                vbs = []
            for vb in vbs:
                row_map = addr_entries.setdefault(vb.oid[10:], {})
                row_map[key] = _snmp_int(vb.value, 0) if key == "if_index" else _snmp_str(vb.value)
        for entry in addr_entries.values():
            ip_s = str(entry.get("ip") or "").strip()
            mask = str(entry.get("mask") or "").strip()
            try:
                net = ipaddress.IPv4Network(f"{ip_s}/{mask}", strict=False)
            except ValueError:
                continue
            rows.append(
                {
                    "subnet": str(net.network_address),
                    "netmask": str(net.netmask),
                    "cidr": str(net),
                    "next_hop": _ZERO_IPV4,
                    "if_index": int(entry.get("if_index") or 0),
                    "route_type": _ROUTE_TYPE_TH[3],
                    "route_proto": "local",
                    "metric": 0,
                    "device": sys_name or host,
                }
            )

    rows.sort(key=lambda r: (r["cidr"] == f"{_ZERO_IPV4}/0", ipaddress.IPv4Address(r["subnet"])))
    return {
        "status": "ok" if rows else "warning",
        "summary": f"พบ {len(rows)} Subnet/เส้นทางบน {sys_name or host}",
        "target": host,
        "device": sys_name or host,
        "subnet_count": len(rows),
        "rows": rows,
        "export_csv": rows_to_csv(
            rows, ["subnet", "netmask", "cidr", "next_hop", "if_index", "route_type", "route_proto", "metric"]
        ),
    }


def remote_tcp_reset(
    target: str,
    *,
    community: str = "private",
    action: str = "list",
    local_ip: str = "",
    local_port: int = 0,
    remote_ip: str = "",
    remote_port: int = 0,
    port: int = 161,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """ดูรายการเชื่อมต่อ TCP หรือสั่งตัดการเชื่อมต่อระยะไกลผ่าน SNMP TCP-MIB (deleteTCB=12)"""
    host = validate_host_or_ip(target)
    comm = community.strip() or "private"
    act = action.strip().lower()
    if act not in ("list", "reset"):
        raise ToolkitValidationError("action must be 'list' or 'reset'.", param_name="action")
    eff_port = validate_port(port)
    snmp = _make_client(client, timeout=1.5, retries=0)

    if act == "list":
        rows: list[dict[str, Any]] = []
        used_local = False
        try:
            vbs = snmp.walk(host, comm, "1.3.6.1.2.1.6.13.1.1", port=eff_port, max_objects=256, use_bulk=False)
            for vb in vbs:
                if len(vb.oid) < 20:
                    continue
                idx = vb.oid[10:20]
                state_num = _snmp_int(vb.value, 0) or 0
                rows.append(
                    {
                        "local_ip": ".".join(str(x) for x in idx[0:4]),
                        "local_port": int(idx[4]),
                        "remote_ip": ".".join(str(x) for x in idx[5:9]),
                        "remote_port": int(idx[9]),
                        "protocol": "tcp",
                        "state": _TCP_STATES.get(state_num, str(state_num)),
                    }
                )
        except ToolkitExecutionError:
            if host.lower() in _LOOPBACK_HOSTS:
                used_local = True
                for s in get_local_tcp_connections():
                    rows.append(
                        {
                            "local_ip": s.local_addr,
                            "local_port": s.local_port or 0,
                            "remote_ip": s.remote_addr,
                            "remote_port": s.remote_port or 0,
                            "protocol": s.protocol,
                            "state": s.state,
                        }
                    )
            else:
                raise
        return {
            "status": "ok",
            "summary": f"พบ TCP Session จำนวน {len(rows)} รายการบน {host}"
            + (" (ข้อมูลจากระบบปฏิบัติการ)" if used_local else ""),
            "target": host,
            "action": act,
            "session_count": len(rows),
            "rows": rows,
        }

    try:
        lip = str(ipaddress.IPv4Address(local_ip.strip()))
        rip = str(ipaddress.IPv4Address(remote_ip.strip()))
    except ValueError as exc:
        raise ToolkitValidationError("local_ip and remote_ip must be valid IPv4 addresses.") from exc
    lp = validate_port(local_port, param_name="local_port")
    rp = validate_port(remote_port, param_name="remote_port")
    reset_oid = f"1.3.6.1.2.1.6.13.1.1.{lip}.{lp}.{rip}.{rp}"
    snmp.set(host, comm, [SnmpVarBind(parse_oid(reset_oid), Integer(12))], port=eff_port)
    row = {
        "local_ip": lip,
        "local_port": lp,
        "remote_ip": rip,
        "remote_port": rp,
        "protocol": "tcp",
        "state": "DELETE_TCB (12)",
    }
    return {
        "status": "ok",
        "summary": f"ส่งคำสั่งรีเซ็ต TCP {lip}:{lp} -> {rip}:{rp} บน {host} เรียบร้อย",
        "target": host,
        "action": act,
        "reset_oid": reset_oid,
        "rows": [row],
    }


def proxy_ping(
    router_ip: str,
    destination_ip: str,
    *,
    community: str = "private",
    count: int = 5,
    packet_size: int = 64,
    timeout_ms: int = 1000,
    port: int = 161,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """สั่ง Cisco Router ยิง ICMP Ping ไปยังปลายทางผ่าน CISCO-PING-MIB"""
    router = validate_host_or_ip(router_ip, param_name="router_ip")
    try:
        dest_addr = ipaddress.IPv4Address(destination_ip.strip())
    except ValueError as exc:
        raise ToolkitValidationError(
            f"Invalid destination IPv4 '{destination_ip}'.", param_name="destination_ip"
        ) from exc
    comm = community.strip()
    if not comm:
        raise ToolkitValidationError("SNMP community must not be empty.", param_name="community")
    eff_port = validate_port(port)
    eff_count = max(1, int(count))
    eff_size = max(8, int(packet_size))
    eff_tms = max(1, int(timeout_ms))

    snmp = _make_client(client, timeout=max(2.0, (eff_count * eff_tms) / 1000.0 + 1.0), retries=0)
    serial = 301
    base = "1.3.6.1.4.1.9.9.16.1.1.1"
    created = False
    try:
        snmp.set(router, comm, [SnmpVarBind(f"{base}.16.{serial}", Integer(6))], port=eff_port)
        created = True
        snmp.set(
            router,
            comm,
            [
                SnmpVarBind(f"{base}.2.{serial}", Integer(1)),
                SnmpVarBind(f"{base}.3.{serial}", OctetString(dest_addr.packed)),
                SnmpVarBind(f"{base}.4.{serial}", Integer(eff_count)),
                SnmpVarBind(f"{base}.5.{serial}", Integer(eff_size)),
                SnmpVarBind(f"{base}.6.{serial}", Integer(eff_tms)),
                SnmpVarBind(f"{base}.15.{serial}", OctetString("ne_scan")),
                SnmpVarBind(f"{base}.16.{serial}", Integer(4)),
            ],
            port=eff_port,
        )
        vbs = snmp.get(
            router,
            comm,
            (
                f"{base}.9.{serial}",
                f"{base}.10.{serial}",
                f"{base}.11.{serial}",
                f"{base}.12.{serial}",
                f"{base}.13.{serial}",
                f"{base}.14.{serial}",
            ),
            port=eff_port,
        )
    finally:
        if created:
            try:
                snmp.set(router, comm, [SnmpVarBind(f"{base}.16.{serial}", Integer(6))], port=eff_port)
            except Exception:
                pass

    sent = _snmp_int(vbs[0].value, eff_count) or eff_count
    received = _snmp_int(vbs[1].value, 0) or 0
    min_ms = _snmp_int(vbs[2].value, 0) or 0
    avg_ms = _snmp_int(vbs[3].value, 0) or 0
    max_ms = _snmp_int(vbs[4].value, 0) or 0
    completed = (_snmp_int(vbs[5].value, 0) or 0) == 1
    loss_pct = round(((sent - received) / sent) * 100.0, 2) if sent > 0 else 100.0
    status = "critical" if loss_pct >= 100.0 else ("warning" if loss_pct > 0.0 else "ok")
    row = {
        "router_ip": router,
        "dest_ip": str(dest_addr),
        "transmitted": sent,
        "received": received,
        "packet_loss_pct": loss_pct,
        "min_ms": min_ms if received > 0 else None,
        "avg_ms": avg_ms if received > 0 else None,
        "max_ms": max_ms if received > 0 else None,
        "completed": completed,
        "status": status,
    }
    return {
        "status": status,
        "summary": f"Proxy Ping จาก {router} ไป {dest_addr}: ได้รับ {received}/{sent} (สูญหาย {loss_pct}%)",
        "rows": [row],
    }


def _poll_remote_cpu_mem(
    snmp: SnmpClient, host: str, comm: str, port: int
) -> tuple[float | None, float | None]:
    cpu_pct: float | None = None
    for oid_s in (
        "1.3.6.1.4.1.9.9.109.1.1.1.1.7.1",
        "1.3.6.1.4.1.9.2.1.57.0",
        "1.3.6.1.2.1.25.3.3.1.2.1",
    ):
        try:
            vbs = snmp.get(host, comm, [oid_s], port=port)
            val = _snmp_int(vbs[0].value)
            if val is not None:
                cpu_pct = float(val)
                break
        except ToolkitExecutionError:
            continue

    mem_pct: float | None = None
    try:
        mvbs = snmp.get(
            host, comm, ["1.3.6.1.4.1.9.9.48.1.1.1.5.1", "1.3.6.1.4.1.9.9.48.1.1.1.6.1"], port=port
        )
        used = _snmp_int(mvbs[0].value)
        free = _snmp_int(mvbs[1].value)
        if used is not None and free is not None and (used + free) > 0:
            mem_pct = round((used / (used + free)) * 100.0, 2)
    except ToolkitExecutionError:
        pass
    if mem_pct is None:
        try:
            hvbs = snmp.get(
                host,
                comm,
                [
                    "1.3.6.1.2.1.25.2.3.1.5.1",
                    "1.3.6.1.2.1.25.2.3.1.6.1",
                ],
                port=port,
            )
            size_u = _snmp_int(hvbs[0].value)
            used_u = _snmp_int(hvbs[1].value)
            if size_u and used_u is not None:
                mem_pct = round((used_u / size_u) * 100.0, 2)
        except ToolkitExecutionError:
            pass
    return cpu_pct, mem_pct


def snmp_health_monitor(
    targets: Sequence[str],
    *,
    community: str = "public",
    port: int = 161,
    warn_cpu: float = 75.0,
    crit_cpu: float = 90.0,
    warn_mem: float = 80.0,
    crit_mem: float = 95.0,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """ตรวจสอบสุขภาพเครื่องและเราเตอร์แบบรวม (CPU, Memory, Interface Counts/Errors)"""
    clean_targets = [validate_host_or_ip(t, param_name="targets") for t in targets if str(t).strip()]
    if not clean_targets:
        raise ToolkitValidationError("targets must not be empty.", param_name="targets")
    comm = community.strip() or "public"
    eff_port = validate_port(port)
    snmp = _make_client(client, timeout=1.5, retries=0)

    rows: list[dict[str, Any]] = []
    gauges: list[dict[str, Any]] = []
    worst = "ok"

    for host in clean_targets:
        cpu_pct: float | None = None
        mem_pct: float | None = None
        if_count = 0
        rx_total = 0
        tx_total = 0
        if host.lower() in _LOOPBACK_HOSTS and client is None:
            cpu_pct, _loads, _cores = poll_local_cpu()
            _used_b, _total_b, mem_pct = poll_local_memory()
            ifaces = get_local_interfaces()
            if_count = len(ifaces)
            rx_total = sum(i.rx_bytes for i in ifaces)
            tx_total = sum(i.tx_bytes for i in ifaces)
            source = "local"
        else:
            source = "snmp"
            cpu_pct, mem_pct = _poll_remote_cpu_mem(snmp, host, comm, eff_port)
            try:
                in_oct = snmp.walk(host, comm, "1.3.6.1.2.1.2.2.1.10", port=eff_port, max_objects=64, use_bulk=False)
                out_oct = snmp.walk(host, comm, "1.3.6.1.2.1.2.2.1.16", port=eff_port, max_objects=64, use_bulk=False)
                if_count = max(len(in_oct), len(out_oct))
                rx_total = sum(_snmp_int(vb.value, 0) or 0 for vb in in_oct)
                tx_total = sum(_snmp_int(vb.value, 0) or 0 for vb in out_oct)
            except ToolkitExecutionError:
                pass

        st = "ok"
        if (cpu_pct is not None and cpu_pct >= crit_cpu) or (mem_pct is not None and mem_pct >= crit_mem):
            st = "critical"
        elif (cpu_pct is not None and cpu_pct >= warn_cpu) or (mem_pct is not None and mem_pct >= warn_mem):
            st = "warning"
        if st == "critical" or (st == "warning" and worst == "ok"):
            worst = st

        rows.append(
            {
                "target": host,
                "source": source,
                "cpu_pct": cpu_pct,
                "memory_pct": mem_pct,
                "interfaces": if_count,
                "rx_bytes": rx_total,
                "tx_bytes": tx_total,
                "status": st,
            }
        )
        if cpu_pct is not None:
            gauges.append({"label": f"{host} CPU", "value": cpu_pct, "max": 100, "unit": "%"})
        if mem_pct is not None:
            gauges.append({"label": f"{host} RAM", "value": mem_pct, "max": 100, "unit": "%"})

    return {
        "status": worst,
        "summary": f"ตรวจสอบสุขภาพ {len(rows)} เป้าหมาย สถานะรวม: {worst}",
        "rows": rows,
        "gauges": gauges,
    }


def snmp_oid_graph(
    target: str,
    oid: str,
    *,
    community: str = "public",
    samples: int = 3,
    interval_sec: float = 0.2,
    port: int = 161,
    warn_threshold: float | None = None,
    crit_threshold: float | None = None,
    client: SnmpClient | None = None,
) -> dict[str, Any]:
    """เก็บค่าตัวอย่างตามเวลา (Time-Series) ของ OID ที่กำหนดเพื่อพล็อตกราฟ SVG"""
    host = validate_host_or_ip(target)
    parsed = parse_oid(oid)
    oid_s = format_oid(parsed)
    comm = community.strip() or "public"
    eff_samples = max(1, min(60, int(samples)))
    eff_port = validate_port(port)
    snmp = _make_client(client, timeout=1.5, retries=0)

    mib_db = get_default_mib_database()
    oid_label = mib_db.oid_to_name(oid_s, qualified=False)

    points: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for idx in range(eff_samples):
        if idx > 0 and interval_sec > 0:
            time.sleep(min(float(interval_sec), 2.0))
        vbs = snmp.get(host, comm, [parsed], port=eff_port)
        raw_val = vbs[0].value if vbs else None
        num_val = _snmp_int(raw_val)
        ts = _utc_now()
        val_out = float(num_val) if num_val is not None else 0.0
        points.append({"ts": ts, "value": val_out})
        rows.append(
            {
                "sample": idx + 1,
                "timestamp": ts,
                "oid": oid_s,
                "name": oid_label,
                "value": num_val if num_val is not None else _snmp_str(raw_val),
            }
        )

    latest = rows[-1]["value"] if rows else "-"
    return {
        "status": "ok",
        "summary": f"เก็บตัวอย่าง OID {oid_label} ({oid_s}) บน {host} จำนวน {len(rows)} ครั้ง (ล่าสุด: {latest})",
        "target": host,
        "oid": oid_s,
        "latest": latest,
        "warning_threshold": warn_threshold,
        "critical_threshold": crit_threshold,
        "series": [{"name": oid_label, "unit": "", "points": points}],
        "rows": rows,
    }
