#!/usr/bin/env python3
"""
NE_Scan Toolkit — Thread-Safe SQLite Persistence Store
======================================================
ฐานข้อมูล SQLite แบบ thread-safe (WAL mode) สำหรับเก็บประวัติและข้อมูลปฏิบัติการ:
  - Config Archives (running/startup snapshots + SHA-256 + tags)
  - IPAM Subnets & Addresses (scan/reserve/release/aging history)
  - Syslog Messages
  - SNMP Traps
  - NetFlow v5 Records
  - Availability Monitoring Events

ตำแหน่งไฟล์เริ่มต้น: `data/ne_scan.sqlite` (ตาม `ne_paths.DATA_DIR`)
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import ne_paths

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS config_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_name TEXT NOT NULL,
    device_ip TEXT NOT NULL DEFAULT '',
    config_type TEXT NOT NULL DEFAULT 'running',
    content TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    captured_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ipam_subnets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    last_scanned_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ipam_addresses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    subnet_cidr TEXT NOT NULL DEFAULT '',
    mac_address TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'available',
    first_seen TEXT,
    last_seen TEXT,
    notes TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS syslog_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    facility INTEGER NOT NULL DEFAULT 1,
    severity INTEGER NOT NULL DEFAULT 6,
    hostname TEXT NOT NULL DEFAULT '',
    tag TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    raw_packet TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS snmp_traps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    snmp_version TEXT NOT NULL DEFAULT 'v2c',
    community TEXT NOT NULL DEFAULT 'public',
    enterprise_oid TEXT NOT NULL DEFAULT '',
    trap_oid TEXT NOT NULL DEFAULT '',
    generic_trap INTEGER,
    specific_trap INTEGER,
    severity TEXT NOT NULL DEFAULT 'info',
    varbinds_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS netflow_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    exporter_ip TEXT NOT NULL DEFAULT '',
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_port INTEGER NOT NULL DEFAULT 0,
    protocol INTEGER NOT NULL DEFAULT 0,
    packets INTEGER NOT NULL DEFAULT 0,
    octets INTEGER NOT NULL DEFAULT 0,
    tcp_flags INTEGER NOT NULL DEFAULT 0,
    tos INTEGER NOT NULL DEFAULT 0,
    input_if INTEGER NOT NULL DEFAULT 0,
    output_if INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS availability_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    check_method TEXT NOT NULL DEFAULT 'icmp',
    status TEXT NOT NULL,
    latency_ms REAL,
    packet_loss_pct REAL NOT NULL DEFAULT 0.0,
    details TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_config_archives_device
    ON config_archives(device_name, config_type, captured_at);
CREATE INDEX IF NOT EXISTS idx_ipam_addresses_subnet
    ON ipam_addresses(subnet_cidr, status);
CREATE INDEX IF NOT EXISTS idx_syslog_received
    ON syslog_messages(received_at, source_ip, severity);
CREATE INDEX IF NOT EXISTS idx_traps_received
    ON snmp_traps(received_at, source_ip, trap_oid);
CREATE INDEX IF NOT EXISTS idx_netflow_captured
    ON netflow_records(captured_at, src_ip, dst_ip);
CREATE INDEX IF NOT EXISTS idx_avail_target
    ON availability_events(target, checked_at);
"""


def get_default_db_path() -> str:
    """คืนค่า path เริ่มต้นของ SQLite ภายในโฟลเดอร์ data/ (data/ne_scan.sqlite)"""
    custom = os.environ.get("NE_SCAN_DB_PATH", "").strip()
    if custom:
        return custom
    return os.path.join(ne_paths.DATA_DIR, "ne_scan.sqlite")


def utc_now_iso() -> str:
    """คืนค่าเวลา UTC ปัจจุบันในรูปแบบ ISO-8601"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_days_unused(
    last_seen: str | None,
    now: datetime | None = None,
    status: str | None = None,
) -> int | None:
    """คำนวณจำนวนวันที่ IP ไม่ได้ถูกใช้งาน (0 เมื่อสถานะเป็น used)"""
    if status == "used":
        return 0
    if not last_seen:
        return None
    try:
        parsed = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return max(0, (ref - parsed).days)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


class ToolkitDatabase:
    """ฐานข้อมูล SQLite แบบ thread-safe สำหรับ NE_Scan Toolkit"""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = get_default_db_path() if db_path is None else str(db_path)
        self.db_path = resolved
        self._lock = threading.RLock()
        self._closed = False
        if self.db_path != ":memory:" and not self.db_path.startswith("file:"):
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def __enter__(self) -> ToolkitDatabase:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @property
    def sqlite_version(self) -> str:
        """คืนเวอร์ชัน SQLite ของ runtime ปัจจุบัน"""
        return sqlite3.sqlite_version

    def close(self) -> None:
        """ปิดการเชื่อมต่อฐานข้อมูลอย่างปลอดภัย (เรียกซ้ำได้)"""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Context manager สำหรับทำ transaction แบบ atomic"""
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    # ─── Config Archives ───────────────────────────────────────────

    def _hydrate_config_snapshot(self, row: sqlite3.Row) -> dict[str, Any]:
        item = _row_to_dict(row)
        item["tags"] = json.loads(item.pop("tags_json") or "[]")
        return item

    def save_config_snapshot(
        self,
        device_name: str,
        content: str,
        device_ip: str = "",
        config_type: str = "running",
        tags: list[str] | None = None,
        notes: str = "",
        captured_at: str | None = None,
    ) -> dict[str, Any]:
        """บันทึกสแนปช็อตคอนฟิกอุปกรณ์พร้อม SHA-256 และแท็ก"""
        now = utc_now_iso()
        captured = captured_at or now
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        tags_json = json.dumps(list(tags or []), ensure_ascii=False)
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO config_archives (
                    device_name, device_ip, config_type, content, sha256,
                    tags_json, notes, captured_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_name,
                    device_ip,
                    config_type,
                    content,
                    digest,
                    tags_json,
                    notes,
                    captured,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM config_archives WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._hydrate_config_snapshot(row)

    def get_config_snapshot(self, snapshot_id: int) -> dict[str, Any] | None:
        """ดึงสแนปช็อตคอนฟิกตาม ID"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM config_archives WHERE id = ?",
                (int(snapshot_id),),
            ).fetchone()
            if row is None:
                return None
            return self._hydrate_config_snapshot(row)

    def list_config_snapshots(
        self,
        device_name: str | None = None,
        device_ip: str | None = None,
        config_type: str | None = None,
        tag: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """แสดงรายการสแนปช็อตคอนฟิกโดยกรองตามชื่อ/IP/ประเภท/แท็ก"""
        fetch_limit = max(1, int(limit)) if tag is None else max(int(limit) * 5, 500)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM config_archives
                WHERE (? IS NULL OR device_name = ?)
                  AND (? IS NULL OR device_ip = ?)
                  AND (? IS NULL OR config_type = ?)
                ORDER BY captured_at DESC, id DESC
                LIMIT ?
                """,
                (
                    device_name, device_name,
                    device_ip, device_ip,
                    config_type, config_type,
                    fetch_limit,
                ),
            ).fetchall()
            items = [self._hydrate_config_snapshot(row) for row in rows]
            if tag is not None:
                items = [item for item in items if tag in item["tags"]]
            return items[: max(0, int(limit))]

    def update_config_snapshot(
        self,
        snapshot_id: int,
        content: str | None = None,
        tags: list[str] | None = None,
        notes: str | None = None,
    ) -> dict[str, Any] | None:
        """อัปเดตเนื้อหา แท็ก หรือหมายเหตุของสแนปช็อตคอนฟิก"""
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM config_archives WHERE id = ?",
                (int(snapshot_id),),
            ).fetchone()
            if existing is None:
                return None
            new_content = content if content is not None else existing["content"]
            new_sha256 = (
                hashlib.sha256(new_content.encode("utf-8")).hexdigest()
                if content is not None
                else existing["sha256"]
            )
            new_tags = (
                json.dumps(list(tags), ensure_ascii=False)
                if tags is not None
                else existing["tags_json"]
            )
            new_notes = notes if notes is not None else existing["notes"]
            conn.execute(
                """
                UPDATE config_archives
                SET content = ?, sha256 = ?, tags_json = ?, notes = ?
                WHERE id = ?
                """,
                (new_content, new_sha256, new_tags, new_notes, int(snapshot_id)),
            )
            row = conn.execute(
                "SELECT * FROM config_archives WHERE id = ?",
                (int(snapshot_id),),
            ).fetchone()
            return self._hydrate_config_snapshot(row)

    def delete_config_snapshot(self, snapshot_id: int) -> bool:
        """ลบสแนปช็อตคอนฟิกตาม ID"""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM config_archives WHERE id = ?", (int(snapshot_id),))
            return cur.rowcount > 0

    # ─── IPAM Subnets & Addresses ──────────────────────────────────

    def upsert_ipam_subnet(
        self,
        cidr: str,
        name: str = "",
        description: str = "",
        last_scanned_at: str = "",
    ) -> dict[str, Any]:
        """เพิ่มหรืออัปเดตซับเน็ตในตาราง IPAM"""
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ipam_subnets (cidr, name, description, last_scanned_at, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    last_scanned_at = excluded.last_scanned_at
                """,
                (cidr, name, description, last_scanned_at, now),
            )
            row = conn.execute(
                "SELECT * FROM ipam_subnets WHERE cidr = ?",
                (cidr,),
            ).fetchone()
            return _row_to_dict(row)

    def list_ipam_subnets(self) -> list[dict[str, Any]]:
        """แสดงรายการซับเน็ตทั้งหมดใน IPAM"""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ipam_subnets ORDER BY cidr ASC").fetchall()
            return [_row_to_dict(row) for row in rows]

    def delete_ipam_subnet(self, cidr: str) -> bool:
        """ลบซับเน็ตออกจาก IPAM"""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM ipam_subnets WHERE cidr = ?", (cidr,))
            return cur.rowcount > 0

    def _hydrate_ipam_entry(
        self,
        row: sqlite3.Row,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        item = _row_to_dict(row)
        item["days_unused"] = compute_days_unused(
            item["last_seen"],
            now=now,
            status=item["status"],
        )
        return item

    def upsert_ipam_entry(
        self,
        ip_address: str,
        subnet_cidr: str = "",
        mac_address: str = "",
        hostname: str = "",
        vendor: str = "",
        status: str = "available",
        last_seen: str | None = None,
        first_seen: str | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        """เพิ่มหรืออัปเดตรายการ IP Address ใน IPAM"""
        now = utc_now_iso()
        effective_last_seen = last_seen
        if status == "used" and effective_last_seen is None:
            effective_last_seen = now
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT first_seen, last_seen FROM ipam_addresses WHERE ip_address = ?",
                (ip_address,),
            ).fetchone()
            effective_first_seen = first_seen
            if effective_first_seen is None and existing is not None:
                effective_first_seen = existing["first_seen"]
            if effective_first_seen is None and effective_last_seen is not None:
                effective_first_seen = effective_last_seen
            if effective_last_seen is None and existing is not None and status != "used":
                effective_last_seen = existing["last_seen"]
            conn.execute(
                """
                INSERT INTO ipam_addresses (
                    ip_address, subnet_cidr, mac_address, hostname, vendor,
                    status, first_seen, last_seen, notes, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    subnet_cidr = excluded.subnet_cidr,
                    mac_address = excluded.mac_address,
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    status = excluded.status,
                    first_seen = COALESCE(excluded.first_seen, ipam_addresses.first_seen),
                    last_seen = excluded.last_seen,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (
                    ip_address,
                    subnet_cidr,
                    mac_address,
                    hostname,
                    vendor,
                    status,
                    effective_first_seen,
                    effective_last_seen,
                    notes,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM ipam_addresses WHERE ip_address = ?",
                (ip_address,),
            ).fetchone()
            return self._hydrate_ipam_entry(row)

    def get_ipam_entry(
        self,
        ip_address: str,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """ดึงข้อมูล IP Address จาก IPAM"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ipam_addresses WHERE ip_address = ?",
                (ip_address,),
            ).fetchone()
            if row is None:
                return None
            return self._hydrate_ipam_entry(row, now=now)

    def list_ipam_entries(
        self,
        subnet_cidr: str | None = None,
        status: str | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """แสดงรายการ IP Address ใน IPAM โดยกรองตามซับเน็ตหรือสถานะ"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM ipam_addresses
                WHERE (? IS NULL OR subnet_cidr = ?)
                  AND (? IS NULL OR status = ?)
                ORDER BY ip_address ASC
                """,
                (subnet_cidr, subnet_cidr, status, status),
            ).fetchall()
            return [self._hydrate_ipam_entry(row, now=now) for row in rows]

    def delete_ipam_entry(self, ip_address: str) -> bool:
        """ลบรายการ IP Address ออกจาก IPAM"""
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM ipam_addresses WHERE ip_address = ?",
                (ip_address,),
            )
            return cur.rowcount > 0

    # ─── Syslog Messages ───────────────────────────────────────────

    def insert_syslog(
        self,
        source_ip: str,
        message: str,
        facility: int = 1,
        severity: int = 6,
        hostname: str = "",
        tag: str = "",
        raw_packet: str = "",
        received_at: str | None = None,
    ) -> dict[str, Any]:
        """บันทึกข้อความ Syslog ลงฐานข้อมูล"""
        ts = received_at or utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO syslog_messages (
                    received_at, source_ip, facility, severity, hostname, tag, message, raw_packet
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, source_ip, int(facility), int(severity), hostname, tag, message, raw_packet),
            )
            row = conn.execute(
                "SELECT * FROM syslog_messages WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return _row_to_dict(row)

    def query_syslog(
        self,
        source_ip: str | None = None,
        min_severity: int | None = None,
        max_severity: int | None = None,
        facility: int | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """สืบค้นข้อความ Syslog จากฐานข้อมูล"""
        min_sev = None if min_severity is None else int(min_severity)
        max_sev = None if max_severity is None else int(max_severity)
        fac_val = None if facility is None else int(facility)
        pattern = f"%{search}%" if search else None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM syslog_messages
                WHERE (? IS NULL OR source_ip = ?)
                  AND (? IS NULL OR severity >= ?)
                  AND (? IS NULL OR severity <= ?)
                  AND (? IS NULL OR facility = ?)
                  AND (? IS NULL OR (message LIKE ? OR tag LIKE ? OR hostname LIKE ?))
                ORDER BY received_at DESC, id DESC
                LIMIT ?
                """,
                (
                    source_ip, source_ip,
                    min_sev, min_sev,
                    max_sev, max_sev,
                    fac_val, fac_val,
                    pattern, pattern, pattern, pattern,
                    max(0, int(limit)),
                ),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]

    def clear_syslog(self) -> int:
        """ล้างข้อความ Syslog ทั้งหมด"""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM syslog_messages")
            return cur.rowcount

    # ─── SNMP Traps ────────────────────────────────────────────────

    def _hydrate_trap(self, row: sqlite3.Row) -> dict[str, Any]:
        item = _row_to_dict(row)
        item["varbinds"] = json.loads(item.pop("varbinds_json") or "[]")
        return item

    def insert_snmp_trap(
        self,
        source_ip: str,
        snmp_version: str = "v2c",
        community: str = "public",
        enterprise_oid: str = "",
        trap_oid: str = "",
        generic_trap: int | None = None,
        specific_trap: int | None = None,
        severity: str = "info",
        varbinds: list[dict[str, Any]] | None = None,
        received_at: str | None = None,
    ) -> dict[str, Any]:
        """บันทึก SNMP Trap ที่ได้รับลงฐานข้อมูล"""
        ts = received_at or utc_now_iso()
        varbinds_json = json.dumps(list(varbinds or []), ensure_ascii=False)
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO snmp_traps (
                    received_at, source_ip, snmp_version, community, enterprise_oid,
                    trap_oid, generic_trap, specific_trap, severity, varbinds_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    source_ip,
                    snmp_version,
                    community,
                    enterprise_oid,
                    trap_oid,
                    generic_trap,
                    specific_trap,
                    severity,
                    varbinds_json,
                ),
            )
            row = conn.execute(
                "SELECT * FROM snmp_traps WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._hydrate_trap(row)

    def query_snmp_traps(
        self,
        source_ip: str | None = None,
        trap_oid: str | None = None,
        severity: str | None = None,
        community: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """สืบค้นข้อมูล SNMP Trap จากฐานข้อมูล"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM snmp_traps
                WHERE (? IS NULL OR source_ip = ?)
                  AND (? IS NULL OR trap_oid = ?)
                  AND (? IS NULL OR severity = ?)
                  AND (? IS NULL OR community = ?)
                ORDER BY received_at DESC, id DESC
                LIMIT ?
                """,
                (
                    source_ip, source_ip,
                    trap_oid, trap_oid,
                    severity, severity,
                    community, community,
                    max(0, int(limit)),
                ),
            ).fetchall()
            return [self._hydrate_trap(row) for row in rows]

    def clear_snmp_traps(self) -> int:
        """ล้างรายการ SNMP Trap ทั้งหมด"""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM snmp_traps")
            return cur.rowcount

    # ─── NetFlow Records ───────────────────────────────────────────

    def insert_netflow_record(
        self,
        src_ip: str,
        dst_ip: str,
        src_port: int = 0,
        dst_port: int = 0,
        protocol: int = 0,
        packets: int = 0,
        octets: int = 0,
        exporter_ip: str = "",
        tcp_flags: int = 0,
        tos: int = 0,
        input_if: int = 0,
        output_if: int = 0,
        captured_at: str | None = None,
    ) -> dict[str, Any]:
        """บันทึกข้อมูล NetFlow 1 รายการ"""
        ts = captured_at or utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO netflow_records (
                    captured_at, exporter_ip, src_ip, dst_ip, src_port, dst_port,
                    protocol, packets, octets, tcp_flags, tos, input_if, output_if
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    exporter_ip,
                    src_ip,
                    dst_ip,
                    int(src_port),
                    int(dst_port),
                    int(protocol),
                    int(packets),
                    int(octets),
                    int(tcp_flags),
                    int(tos),
                    int(input_if),
                    int(output_if),
                ),
            )
            row = conn.execute(
                "SELECT * FROM netflow_records WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return _row_to_dict(row)

    def insert_netflow_batch(self, records: list[dict[str, Any]]) -> int:
        """บันทึกข้อมูล NetFlow แบบกลุ่ม"""
        if not records:
            return 0
        default_ts = utc_now_iso()
        rows_to_insert = [
            (
                rec.get("captured_at") or default_ts,
                rec.get("exporter_ip", ""),
                rec["src_ip"],
                rec["dst_ip"],
                int(rec.get("src_port", 0)),
                int(rec.get("dst_port", 0)),
                int(rec.get("protocol", 0)),
                int(rec.get("packets", 0)),
                int(rec.get("octets", 0)),
                int(rec.get("tcp_flags", 0)),
                int(rec.get("tos", 0)),
                int(rec.get("input_if", 0)),
                int(rec.get("output_if", 0)),
            )
            for rec in records
        ]
        with self.transaction() as conn:
            cur = conn.executemany(
                """
                INSERT INTO netflow_records (
                    captured_at, exporter_ip, src_ip, dst_ip, src_port, dst_port,
                    protocol, packets, octets, tcp_flags, tos, input_if, output_if
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            return cur.rowcount

    def query_netflow(
        self,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: int | None = None,
        port: int | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """สืบค้นข้อมูล NetFlow จากฐานข้อมูล"""
        proto_val = None if protocol is None else int(protocol)
        port_val = None if port is None else int(port)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM netflow_records
                WHERE (? IS NULL OR src_ip = ?)
                  AND (? IS NULL OR dst_ip = ?)
                  AND (? IS NULL OR protocol = ?)
                  AND (? IS NULL OR (src_port = ? OR dst_port = ?))
                ORDER BY captured_at DESC, id DESC
                LIMIT ?
                """,
                (
                    src_ip, src_ip,
                    dst_ip, dst_ip,
                    proto_val, proto_val,
                    port_val, port_val, port_val,
                    max(0, int(limit)),
                ),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]

    def summarize_netflow_top_talkers(self, limit: int = 10) -> list[dict[str, Any]]:
        """สรุปคู่ IP ที่ส่งข้อมูล NetFlow สูงสุด"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    src_ip,
                    dst_ip,
                    SUM(packets) AS total_packets,
                    SUM(octets) AS total_octets,
                    COUNT(*) AS flow_count
                FROM netflow_records
                GROUP BY src_ip, dst_ip
                ORDER BY total_octets DESC, total_packets DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]

    def clear_netflow(self) -> int:
        """ล้างรายการ NetFlow ทั้งหมด"""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM netflow_records")
            return cur.rowcount

    # ─── Availability Events ───────────────────────────────────────

    def insert_availability_event(
        self,
        target: str,
        status: str,
        check_method: str = "icmp",
        latency_ms: float | None = None,
        packet_loss_pct: float = 0.0,
        details: str = "",
        checked_at: str | None = None,
    ) -> dict[str, Any]:
        """บันทึกผลการตรวจสอบความพร้อมใช้งาน"""
        ts = checked_at or utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO availability_events (
                    target, check_method, status, latency_ms, packet_loss_pct, details, checked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target,
                    check_method,
                    status,
                    latency_ms,
                    float(packet_loss_pct),
                    details,
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM availability_events WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return _row_to_dict(row)

    def query_availability_events(
        self,
        target: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """สืบค้นประวัติการตรวจสอบความพร้อมใช้งาน"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM availability_events
                WHERE (? IS NULL OR target = ?)
                ORDER BY checked_at DESC, id DESC
                LIMIT ?
                """,
                (target, target, max(0, int(limit))),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]

    def compute_availability_stats(self, target: str) -> dict[str, Any]:
        """คำนวณสถิติ Uptime % และ Latency เฉลี่ยของเป้าหมาย"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM availability_events WHERE target = ? ORDER BY checked_at DESC, id DESC",
                (target,),
            ).fetchall()
        total = len(rows)
        if total == 0:
            return {
                "target": target,
                "total_checks": 0,
                "up_checks": 0,
                "down_checks": 0,
                "uptime_pct": 0.0,
                "avg_latency_ms": None,
                "min_latency_ms": None,
                "max_latency_ms": None,
                "last_status": None,
                "last_checked_at": None,
            }
        up_states = {"up", "ok", "warning"}
        up_checks = sum(1 for row in rows if str(row["status"]).lower() in up_states)
        down_checks = total - up_checks
        latencies = [float(row["latency_ms"]) for row in rows if row["latency_ms"] is not None]
        return {
            "target": target,
            "total_checks": total,
            "up_checks": up_checks,
            "down_checks": down_checks,
            "uptime_pct": round((up_checks / total) * 100.0, 4),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
            "min_latency_ms": round(min(latencies), 3) if latencies else None,
            "max_latency_ms": round(max(latencies), 3) if latencies else None,
            "last_status": rows[0]["status"],
            "last_checked_at": rows[0]["checked_at"],
        }

    def clear_availability_events(self, target: str | None = None) -> int:
        """ล้างประวัติการตรวจสอบความพร้อมใช้งาน"""
        with self.transaction() as conn:
            if target is not None:
                cur = conn.execute(
                    "DELETE FROM availability_events WHERE target = ?",
                    (target,),
                )
            else:
                cur = conn.execute("DELETE FROM availability_events")
            return cur.rowcount
