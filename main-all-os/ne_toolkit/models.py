#!/usr/bin/env python3
"""
NE_Scan Toolkit — Shared Errors, Validation & CSV Safety Helpers
=================================================================
กำหนดโครงสร้างข้อผิดพลาด การตรวจสอบพารามิเตอร์ และการป้องกัน CSV Formula Injection
สำหรับระบบย่อย `ne_toolkit` (Pure Python Standard Library)
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Sequence


def utc_timestamp() -> str:
    """คืนค่าเวลา UTC ปัจจุบันในรูปแบบ ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ToolkitError(Exception):
    """ข้อผิดพลาดพื้นฐานของโมดูล ne_toolkit"""

    def __init__(
        self,
        message: str,
        *,
        code: str = "toolkit_error",
        reason: str = "execution_failed",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.reason = reason
        self.details = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        """แปลงข้อผิดพลาดเป็น dict สำหรับ JSON/API"""
        return {
            "code": self.code,
            "reason": self.reason,
            "message": self.message,
            "details": dict(self.details),
        }


class ToolkitValidationError(ToolkitError):
    """ข้อผิดพลาดจากการตรวจสอบค่าพารามิเตอร์อินพุต"""

    def __init__(
        self,
        message: str,
        *,
        param_name: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        merged = dict(details or {})
        if param_name is not None:
            merged.setdefault("param", param_name)
        super().__init__(
            message,
            code="validation_error",
            reason="validation_error",
            details=merged,
        )
        self.param_name = param_name


class ToolkitExecutionError(ToolkitError):
    """ข้อผิดพลาดระหว่างการทำงานหรือเชื่อมต่อเครือข่าย"""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "execution_failed",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message,
            code="execution_error",
            reason=reason,
            details=details,
        )


def is_ip_address(value: str) -> bool:
    """ตรวจสอบว่าเป็น IPv4 หรือ IPv6 ที่ถูกต้องหรือไม่"""
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def validate_port(port: int | str, param_name: str = "port") -> int:
    """ตรวจสอบว่าหมายเลขพอร์ตอยู่ในช่วง 1-65535"""
    if isinstance(port, bool):
        raise ToolkitValidationError(
            f"Invalid port number: '{port}' (must be 1-65535).",
            param_name=param_name,
        )
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ToolkitValidationError(
            f"Invalid port number: '{port}' (must be 1-65535).",
            param_name=param_name,
        ) from exc
    if not (1 <= port_int <= 65535):
        raise ToolkitValidationError(
            f"Invalid port number: '{port}' (must be 1-65535).",
            param_name=param_name,
        )
    return port_int


def validate_bind_port(port: int | str, param_name: str = "port") -> int:
    """ตรวจสอบหมายเลขพอร์ตสำหรับ bind เซิร์ฟเวอร์ (0-65535, รองรับ 0 = ephemeral)"""
    if isinstance(port, bool):
        raise ToolkitValidationError(
            f"Invalid bind port: '{port}' (must be 0-65535).",
            param_name=param_name,
        )
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ToolkitValidationError(
            f"Invalid bind port: '{port}' (must be 0-65535).",
            param_name=param_name,
        ) from exc
    if not (0 <= port_int <= 65535):
        raise ToolkitValidationError(
            f"Invalid bind port: '{port}' (must be 0-65535).",
            param_name=param_name,
        )
    return port_int


_HOST_LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$"
)


def validate_host_or_ip(target: str, param_name: str = "target") -> str:
    """ตรวจสอบว่าเป็น IP หรือ Hostname ที่ปลอดภัยและไม่ว่าง"""
    cleaned = str(target or "").strip()
    if not cleaned:
        raise ToolkitValidationError(
            f"Missing required parameter '{param_name}'.",
            param_name=param_name,
        )
    if any(ch.isspace() for ch in cleaned) or len(cleaned) > 253:
        raise ToolkitValidationError(
            f"Invalid host or IP address: '{target}'.",
            param_name=param_name,
        )
    if is_ip_address(cleaned):
        return str(ipaddress.ip_address(cleaned))
    stripped = cleaned.rstrip(".")
    labels = stripped.split(".")
    if stripped and all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return cleaned
    raise ToolkitValidationError(
        f"Invalid host or IP address: '{target}'.",
        param_name=param_name,
    )


def csv_safe(value: Any) -> str:
    """ป้องกัน CSV Formula Injection (prefix ' หน้า =, +, -, @, tab, CR, LF)"""
    text = "" if value is None else str(value)
    if not text:
        return text
    stripped = text.lstrip(" \t\r\n")
    if text[0] in ("\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return "'" + text
    return text


def rows_to_csv(rows: Sequence[dict[str, Any]], columns: Sequence[str]) -> str:
    """แปลงรายการแถวข้อมูลเป็นสตริง CSV พร้อมป้องกัน Formula Injection ทุกเซลล์"""
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([csv_safe(col) for col in columns])
    for row in rows:
        writer.writerow([csv_safe(row.get(col, "")) for col in columns])
    return buf.getvalue()
