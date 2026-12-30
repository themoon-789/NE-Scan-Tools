#!/usr/bin/env python3
"""
NE_Scan Toolkit — Pure-Python Syslog Engine (RFC 3164 / RFC 5424 / Cisco)
==========================================================================
ตัวถอดรหัส จัดรูปแบบ ส่ง (UDP/TCP) และรับข้อความ Syslog แบบหลายเธรด
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import socket
import threading
from typing import Any

from ne_toolkit.models import ToolkitExecutionError, ToolkitValidationError, validate_bind_port


DEFAULT_SYSLOG_PORT = 1514

SYSLOG_FACILITIES: dict[int, str] = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "cron",
    10: "authpriv",
    11: "ftp",
    12: "ntp",
    13: "security",
    14: "console",
    15: "solaris-cron",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}

SYSLOG_SEVERITIES: dict[int, str] = {
    0: "emerg",
    1: "alert",
    2: "crit",
    3: "err",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}

_FACILITY_LOOKUP: dict[str, int] = {
    name: code for code, name in SYSLOG_FACILITIES.items()
}
_FACILITY_LOOKUP.update({"kernel": 0, "audit": 13, "clock": 15, "auth-priv": 10})

_SEVERITY_LOOKUP: dict[str, int] = {
    name: code for code, name in SYSLOG_SEVERITIES.items()
}
_SEVERITY_LOOKUP.update(
    {
        "emergency": 0,
        "panic": 0,
        "critical": 2,
        "error": 3,
        "warn": 4,
        "informational": 6,
    }
)

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
_RFC3164_TS_RE = re.compile(
    r"^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(.*)$",
    re.DOTALL,
)
_CISCO_PREFIX_RE = re.compile(
    r"^(?:(\d+):\s+)?(\*?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+[A-Z]{2,5})?:\s+)(.*)$",
    re.DOTALL,
)
_TAG_RE = re.compile(r"^([A-Za-z0-9_.\-/]+)(?:\[([^\]]+)\])?:\s*(.*)$", re.DOTALL)
_CISCO_MNEMONIC_RE = re.compile(r"^(%[A-Z0-9_\-]+):\s*(.*)$", re.DOTALL)


def parse_facility(value: int | str) -> int:
    """แปลงชื่อหรือหมายเลข Syslog facility เป็นค่าตัวเลข 0-23"""
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 <= value <= 23:
            return value
        raise ToolkitValidationError(
            f"Syslog facility out of range 0-23: {value}", param_name="facility"
        )
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned.isdigit():
            return parse_facility(int(cleaned))
        if cleaned in _FACILITY_LOOKUP:
            return _FACILITY_LOOKUP[cleaned]
    raise ToolkitValidationError(
        f"Unsupported syslog facility '{value}'.", param_name="facility"
    )


def parse_severity(value: int | str) -> int:
    """แปลงชื่อหรือหมายเลข Syslog severity เป็นค่าตัวเลข 0-7"""
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 <= value <= 7:
            return value
        raise ToolkitValidationError(
            f"Syslog severity out of range 0-7: {value}", param_name="severity"
        )
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned.isdigit():
            return parse_severity(int(cleaned))
        if cleaned in _SEVERITY_LOOKUP:
            return _SEVERITY_LOOKUP[cleaned]
    raise ToolkitValidationError(
        f"Unsupported syslog severity '{value}'.", param_name="severity"
    )


@dataclass(frozen=True)
class SyslogMessage:
    """ข้อความ Syslog ที่แยกโครงสร้างแล้ว"""

    rfc_version: str
    priority: int
    facility: int
    facility_name: str
    severity: int
    severity_name: str
    timestamp: str
    hostname: str
    tag: str
    proc_id: str
    msg_id: str
    structured_data: dict[str, dict[str, str]] = field(default_factory=dict)
    message: str = ""
    raw_packet: str = ""
    source_ip: str = "127.0.0.1"
    received_at: str = ""

    def to_db_dict(self) -> dict[str, Any]:
        """แปลงเป็น dict สำหรับเก็บลงฐานข้อมูล SQLite"""
        return {
            "source_ip": self.source_ip,
            "message": self.message,
            "facility": self.facility,
            "severity": self.severity,
            "hostname": self.hostname,
            "tag": self.tag,
            "raw_packet": self.raw_packet,
            "received_at": self.received_at,
        }


def _scan_structured_data(text: str) -> tuple[dict[str, dict[str, str]], str]:
    if not text or text == "-":
        return {}, ""
    if text.startswith("- "):
        return {}, text[2:]
    if not text.startswith("["):
        return {}, text

    sd: dict[str, dict[str, str]] = {}
    i = 0
    n = len(text)
    while i < n and text[i] == "[":
        i += 1
        id_start = i
        while i < n and text[i] not in (" ", "]"):
            i += 1
        sd_id = text[id_start:i]
        params: dict[str, str] = {}
        while i < n and text[i] != "]":
            while i < n and text[i] == " ":
                i += 1
            if i >= n or text[i] == "]":
                break
            key_start = i
            while i < n and text[i] not in ("=", " ", "]"):
                i += 1
            key = text[key_start:i]
            if i < n and text[i] == "=":
                i += 1
            val = ""
            if i < n and text[i] == '"':
                i += 1
                val_chars: list[str] = []
                while i < n:
                    ch = text[i]
                    if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "]"):
                        val_chars.append(text[i + 1])
                        i += 2
                        continue
                    if ch == '"':
                        i += 1
                        break
                    val_chars.append(ch)
                    i += 1
                val = "".join(val_chars)
            else:
                val_start = i
                while i < n and text[i] not in (" ", "]"):
                    i += 1
                val = text[val_start:i]
            if key:
                params[key] = val
        if i < n and text[i] == "]":
            i += 1
        if sd_id:
            sd[sd_id] = params

    msg = text[i:]
    if msg.startswith(" "):
        msg = msg[1:]
    return sd, msg


def _nil_to_empty(token: str) -> str:
    return "" if token == "-" else token


def parse_syslog_message(
    raw_data: bytes | str,
    *,
    source_ip: str = "127.0.0.1",
    received_at: str = "",
) -> SyslogMessage:
    """ถอดรหัสข้อความ Syslog (RFC 5424, RFC 3164 หรือ Cisco IOS)"""
    raw_text = (
        raw_data.decode("utf-8", errors="replace")
        if isinstance(raw_data, (bytes, bytearray))
        else str(raw_data)
    )
    cleaned = raw_text.rstrip("\r\n\x00")
    ts_received = received_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    pri = 14
    body = cleaned
    pri_match = _PRI_RE.match(cleaned)
    if pri_match:
        pri = int(pri_match.group(1))
        body = pri_match.group(2)

    facility = pri >> 3
    severity = pri & 0x07
    facility_name = SYSLOG_FACILITIES.get(facility, f"facility{facility}")
    severity_name = SYSLOG_SEVERITIES.get(severity, f"severity{severity}")

    if body.startswith("1 "):
        header_rest = body[2:]
        tokens = header_rest.split(" ", 5)
        if len(tokens) >= 5:
            timestamp = _nil_to_empty(tokens[0])
            hostname = _nil_to_empty(tokens[1])
            app_name = _nil_to_empty(tokens[2])
            proc_id = _nil_to_empty(tokens[3])
            msg_id = _nil_to_empty(tokens[4])
            sd_and_msg = tokens[5] if len(tokens) == 6 else ""
            structured_data, msg = _scan_structured_data(sd_and_msg)
            if msg.startswith("\ufeff"):
                msg = msg[1:]
            return SyslogMessage(
                rfc_version="5424",
                priority=pri,
                facility=facility,
                facility_name=facility_name,
                severity=severity,
                severity_name=severity_name,
                timestamp=timestamp,
                hostname=hostname,
                tag=app_name,
                proc_id=proc_id,
                msg_id=msg_id,
                structured_data=structured_data,
                message=msg,
                raw_packet=cleaned,
                source_ip=source_ip,
                received_at=ts_received,
            )

    rest = body.lstrip()
    timestamp = ""
    hostname = ""
    tag = ""
    proc_id = ""

    cisco_match = _CISCO_PREFIX_RE.match(rest)
    if cisco_match:
        timestamp = cisco_match.group(2).rstrip(": ")
        rest = cisco_match.group(3)
    else:
        ts_match = _RFC3164_TS_RE.match(rest)
        if ts_match:
            timestamp = " ".join(ts_match.group(1).split())
            rest = ts_match.group(2)
            parts = rest.split(" ", 1)
            if len(parts) == 2 and not parts[0].endswith(":"):
                hostname = parts[0]
                rest = parts[1]

    mnemonic_match = _CISCO_MNEMONIC_RE.match(rest)
    if mnemonic_match:
        tag = mnemonic_match.group(1)
        message = mnemonic_match.group(2)
    else:
        tag_match = _TAG_RE.match(rest)
        if tag_match:
            tag = tag_match.group(1)
            proc_id = tag_match.group(2) or ""
            message = tag_match.group(3)
        else:
            message = rest

    return SyslogMessage(
        rfc_version="3164",
        priority=pri,
        facility=facility,
        facility_name=facility_name,
        severity=severity,
        severity_name=severity_name,
        timestamp=timestamp,
        hostname=hostname,
        tag=tag,
        proc_id=proc_id,
        msg_id="",
        structured_data={},
        message=message,
        raw_packet=cleaned,
        source_ip=source_ip,
        received_at=ts_received,
    )


def _escape_sd_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_rfc3164(
    message: str,
    *,
    facility: int | str = "local0",
    severity: int | str = "info",
    hostname: str | None = None,
    tag: str = "ne_scan",
    proc_id: str = "",
    timestamp: str | None = None,
) -> str:
    """จัดรูปแบบข้อความ Syslog ตามมาตรฐาน RFC 3164"""
    fac = parse_facility(facility)
    sev = parse_severity(severity)
    pri = (fac << 3) | sev
    now = datetime.now(timezone.utc)
    ts = timestamp or f"{now.strftime('%b')} {now.day:2d} {now.strftime('%H:%M:%S')}"
    host = hostname or socket.gethostname() or "localhost"
    tag_part = f"{tag}[{proc_id}]" if proc_id else tag
    return f"<{pri}>{ts} {host} {tag_part}: {message}"


def format_rfc5424(
    message: str,
    *,
    facility: int | str = "local0",
    severity: int | str = "info",
    hostname: str | None = None,
    app_name: str = "ne_scan",
    proc_id: str = "-",
    msg_id: str = "-",
    structured_data: dict[str, dict[str, str]] | None = None,
    timestamp: str | None = None,
) -> str:
    """จัดรูปแบบข้อความ Syslog ตามมาตรฐาน RFC 5424"""
    fac = parse_facility(facility)
    sev = parse_severity(severity)
    pri = (fac << 3) | sev
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = (hostname or socket.gethostname() or "-").replace(" ", "_")
    app = (app_name or "-").replace(" ", "_")
    pid = (proc_id or "-").replace(" ", "_")
    mid = (msg_id or "-").replace(" ", "_")
    if structured_data:
        parts: list[str] = []
        for sd_id, params in structured_data.items():
            kv_list = [f'{k}="{_escape_sd_value(str(v))}"' for k, v in params.items()]
            parts.append(f"[{sd_id} {' '.join(kv_list)}]" if kv_list else f"[{sd_id}]")
        sd_str = "".join(parts)
    else:
        sd_str = "-"
    if message:
        return f"<{pri}>1 {ts} {host} {app} {pid} {mid} {sd_str} {message}"
    return f"<{pri}>1 {ts} {host} {app} {pid} {mid} {sd_str}"


class SyslogSender:
    """ไคลเอนต์ส่งข้อความ Syslog ผ่าน UDP หรือ TCP"""

    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = float(timeout)

    def send(
        self,
        host: str,
        message: str,
        *,
        port: int = DEFAULT_SYSLOG_PORT,
        facility: int | str = "local0",
        severity: int | str = "info",
        protocol: str = "udp",
        rfc: str = "5424",
        hostname: str | None = None,
        tag: str = "ne_scan",
        proc_id: str = "-",
        msg_id: str = "-",
        structured_data: dict[str, dict[str, str]] | None = None,
        framing: str = "octet",
    ) -> int:
        """ส่งข้อความ Syslog ไปยังปลายทาง"""
        if rfc == "3164":
            formatted = format_rfc3164(
                message,
                facility=facility,
                severity=severity,
                hostname=hostname,
                tag=tag,
                proc_id="" if proc_id == "-" else proc_id,
            )
        else:
            formatted = format_rfc5424(
                message,
                facility=facility,
                severity=severity,
                hostname=hostname,
                app_name=tag,
                proc_id=proc_id,
                msg_id=msg_id,
                structured_data=structured_data,
            )
        raw = formatted.encode("utf-8")
        proto = protocol.strip().lower()
        if proto == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                try:
                    sock.settimeout(self.timeout)
                    return sock.sendto(raw, (host, port))
                except PermissionError as exc:
                    raise ToolkitExecutionError(
                        f"Permission denied sending syslog to {host}:{port}: {exc}",
                        reason="permission_denied",
                    ) from exc
                except OSError as exc:
                    raise ToolkitExecutionError(
                        f"Network unreachable for '{host}': {exc}",
                        reason="network_unreachable",
                    ) from exc

        if proto == "tcp":
            framed = (
                raw + b"\n"
                if framing == "newline"
                else f"{len(raw)} ".encode("ascii") + raw
            )
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                try:
                    sock.settimeout(self.timeout)
                    sock.connect((host, port))
                    sock.sendall(framed)
                    return len(framed)
                except PermissionError as exc:
                    raise ToolkitExecutionError(
                        f"Permission denied sending syslog TCP to {host}:{port}: {exc}",
                        reason="permission_denied",
                    ) from exc
                except (TimeoutError, socket.timeout) as exc:
                    raise ToolkitExecutionError(
                        f"Syslog TCP send timed out after {self.timeout}s",
                        reason="timeout",
                    ) from exc
                except OSError as exc:
                    raise ToolkitExecutionError(
                        f"Network unreachable for '{host}': {exc}",
                        reason="network_unreachable",
                    ) from exc

        raise ToolkitValidationError(
            f"Unsupported syslog protocol '{protocol}'.", param_name="protocol"
        )


class SyslogReceiver:
    """เซิร์ฟเวอร์รับข้อความ Syslog บน UDP หรือ TCP พร้อมบัฟเฟอร์แบบ thread-safe"""

    def __init__(
        self,
        listen_ip: str = "127.0.0.1",
        port: int = DEFAULT_SYSLOG_PORT,
        protocol: str = "udp",
        max_messages: int = 5000,
    ) -> None:
        self.listen_ip = listen_ip
        self.port = validate_bind_port(port)
        self.protocol = protocol.strip().lower()
        if self.protocol not in ("udp", "tcp"):
            raise ToolkitValidationError(
                f"Unsupported syslog protocol '{protocol}'.", param_name="protocol"
            )
        self.max_messages = int(max_messages)
        self._lock = threading.RLock()
        self._messages: list[SyslogMessage] = []
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def ingest_packet(
        self,
        data: bytes | str,
        source_ip: str = "127.0.0.1",
        source_port: int = 0,
    ) -> SyslogMessage:
        """ถอดรหัสและเก็บข้อความ Syslog เข้าบัฟเฟอร์"""
        del source_port
        msg = parse_syslog_message(data, source_ip=source_ip)
        with self._lock:
            self._messages.append(msg)
            if len(self._messages) > self.max_messages:
                del self._messages[: -self.max_messages]
        return msg

    def get_messages(
        self,
        *,
        facility: int | str | None = None,
        max_severity: int | str | None = None,
        source_ip: str | None = None,
        search: str = "",
        limit: int = 100,
    ) -> list[SyslogMessage]:
        """ดึงข้อความ Syslog ล่าสุดพร้อมตัวกรอง"""
        fac_filter = (
            parse_facility(facility) if facility is not None and facility != "" else None
        )
        sev_filter = (
            parse_severity(max_severity)
            if max_severity is not None and max_severity != ""
            else None
        )
        needle = search.strip().lower()
        with self._lock:
            items = list(self._messages)
        if fac_filter is not None:
            items = [m for m in items if m.facility == fac_filter]
        if sev_filter is not None:
            items = [m for m in items if m.severity <= sev_filter]
        if source_ip:
            items = [m for m in items if m.source_ip == source_ip]
        if needle:
            items = [
                m
                for m in items
                if needle in m.message.lower()
                or needle in m.tag.lower()
                or needle in m.hostname.lower()
            ]
        items.reverse()
        return items[: max(0, int(limit))]

    def clear(self) -> int:
        """ล้างข้อความในบัฟเฟอร์"""
        with self._lock:
            count = len(self._messages)
            self._messages.clear()
            return count

    def start(self) -> int:
        """เริ่มฟังรับข้อความ Syslog"""
        if self._sock is not None:
            assert self.bound_port is not None
            return self.bound_port
        sock_type = socket.SOCK_STREAM if self.protocol == "tcp" else socket.SOCK_DGRAM
        sock = socket.socket(socket.AF_INET, sock_type)
        if self.protocol == "tcp":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.listen_ip, self.port))
            if self.protocol == "tcp":
                sock.listen(32)
        except PermissionError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Permission denied binding syslog {self.protocol} on {self.listen_ip}:{self.port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Failed to bind syslog {self.protocol} on {self.listen_ip}:{self.port}: {exc}",
                reason="execution_failed",
            ) from exc
        sock.settimeout(0.1)
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop_event.clear()
        target = (
            self._serve_tcp_loop if self.protocol == "tcp" else self._serve_udp_loop
        )
        self._thread = threading.Thread(target=target, daemon=True)
        self._thread.start()
        return self.bound_port

    def _serve_udp_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(65535)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            self.ingest_packet(data, source_ip=str(addr[0]), source_port=int(addr[1]))

    def _serve_tcp_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                conn, addr = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_tcp_client,
                args=(conn, str(addr[0]), int(addr[1])),
                daemon=True,
            )
            with self._lock:
                self._client_threads = [
                    c for c in self._client_threads if c.is_alive()
                ]
                self._client_threads.append(t)
            t.start()

    def _handle_tcp_client(
        self, conn: socket.socket, client_ip: str, client_port: int
    ) -> None:
        conn.settimeout(0.2)
        buf = bytearray()
        try:
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(8192)
                except (TimeoutError, socket.timeout):
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                self._drain_tcp_buffer(buf, client_ip, client_port)
            if buf:
                remaining = bytes(buf).strip(b"\r\n\x00")
                if remaining:
                    self.ingest_packet(
                        remaining, source_ip=client_ip, source_port=client_port
                    )
        finally:
            conn.close()

    def _drain_tcp_buffer(
        self, buf: bytearray, client_ip: str, client_port: int
    ) -> None:
        while buf:
            if ord("1") <= buf[0] <= ord("9"):
                sp_idx = buf.find(b" ")
                if sp_idx != -1 and buf[:sp_idx].isdigit():
                    msg_len = int(buf[:sp_idx].decode("ascii"))
                    total_len = sp_idx + 1 + msg_len
                    if len(buf) < total_len:
                        return
                    frame = bytes(buf[sp_idx + 1 : total_len])
                    del buf[:total_len]
                    self.ingest_packet(
                        frame, source_ip=client_ip, source_port=client_port
                    )
                    continue
            nl_idx = buf.find(b"\n")
            nul_idx = buf.find(b"\x00")
            candidates = [i for i in (nl_idx, nul_idx) if i != -1]
            if not candidates:
                return
            sep_idx = min(candidates)
            frame = bytes(buf[:sep_idx]).rstrip(b"\r")
            del buf[: sep_idx + 1]
            if frame:
                self.ingest_packet(
                    frame, source_ip=client_ip, source_port=client_port
                )

    def stop(self) -> None:
        """หยุดเซิร์ฟเวอร์และปิดซ็อกเก็ต"""
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        with self._lock:
            clients = list(self._client_threads)
        for c in clients:
            c.join(timeout=1.0)

    def __enter__(self) -> SyslogReceiver:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
