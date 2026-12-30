#!/usr/bin/env python3
"""
NE_Scan Toolkit — Pure-Python SNMP BER Protocol Engine (v1/v2c + SNMPv3 CLI)
=============================================================================
ตัวเข้ารหัส/ถอดรหัส SNMP BER (ASN.1), ไคลเอนต์ Get/GetNext/GetBulk/Set/Walk/Trap,
ตัวรับ SNMP Trap (UDP) และเอเจนต์ขนาดเล็กสำหรับทดสอบภายในเครื่อง
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
import shutil
import socket
import subprocess
import threading
from typing import Any, Callable, ClassVar, Iterator, Sequence

from ne_toolkit.models import ToolkitExecutionError, ToolkitValidationError, validate_bind_port


SNMP_V1 = 0
SNMP_V2C = 1
SNMP_WIRE_VERSIONS: dict[str, int] = {
    "v1": SNMP_V1,
    "v2c": SNMP_V2C,
}

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

TAG_IP_ADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_SET = 0xA3
PDU_TRAP_V1 = 0xA4
PDU_GETBULK = 0xA5
PDU_INFORM = 0xA6
PDU_TRAP_V2 = 0xA7

TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

NO_ERROR = 0
TOO_BIG = 1
NO_SUCH_NAME = 2
BAD_VALUE = 3
READ_ONLY = 4
GEN_ERR = 5
NO_ACCESS = 6
WRONG_TYPE = 7
WRONG_LENGTH = 8
WRONG_ENCODING = 9
WRONG_VALUE = 10
NO_CREATION = 11
INCONSISTENT_VALUE = 12
RESOURCE_UNAVAILABLE = 13
COMMIT_FAILED = 14
UNDO_FAILED = 15
AUTHORIZATION_ERROR = 16
NOT_WRITABLE = 17
INCONSISTENT_NAME = 18

SNMP_ERROR_NAMES: dict[int, str] = {
    NO_ERROR: "noError",
    TOO_BIG: "tooBig",
    NO_SUCH_NAME: "noSuchName",
    BAD_VALUE: "badValue",
    READ_ONLY: "readOnly",
    GEN_ERR: "genErr",
    NO_ACCESS: "noAccess",
    WRONG_TYPE: "wrongType",
    WRONG_LENGTH: "wrongLength",
    WRONG_ENCODING: "wrongEncoding",
    WRONG_VALUE: "wrongValue",
    NO_CREATION: "noCreation",
    INCONSISTENT_VALUE: "inconsistentValue",
    RESOURCE_UNAVAILABLE: "resourceUnavailable",
    COMMIT_FAILED: "commitFailed",
    UNDO_FAILED: "undoFailed",
    AUTHORIZATION_ERROR: "authorizationError",
    NOT_WRITABLE: "notWritable",
    INCONSISTENT_NAME: "inconsistentName",
}

COLD_START = 0
WARM_START = 1
LINK_DOWN = 2
LINK_UP = 3
AUTH_FAILURE = 4
EGP_NEIGHBOR_LOSS = 5
ENTERPRISE_SPECIFIC = 6

GENERIC_TRAP_NAMES: dict[int, str] = {
    COLD_START: "coldStart",
    WARM_START: "warmStart",
    LINK_DOWN: "linkDown",
    LINK_UP: "linkUp",
    AUTH_FAILURE: "authenticationFailure",
    EGP_NEIGHBOR_LOSS: "egpNeighborLoss",
    ENTERPRISE_SPECIFIC: "enterpriseSpecific",
}

SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"

TRAP_TEMPLATES: dict[str, tuple[int, str, str, str, tuple[tuple[str, str], ...]]] = {
    "cold_start": (
        COLD_START,
        "1.3.6.1.4.1.9.1.1",
        "1.3.6.1.6.3.1.1.5.1",
        "warning",
        (("1.3.6.1.2.1.1.5.0", "device"),),
    ),
    "warm_start": (
        WARM_START,
        "1.3.6.1.4.1.9.1.1",
        "1.3.6.1.6.3.1.1.5.2",
        "info",
        (("1.3.6.1.2.1.1.5.0", "device"),),
    ),
    "link_down": (
        LINK_DOWN,
        "1.3.6.1.4.1.9.1.1",
        "1.3.6.1.6.3.1.1.5.3",
        "critical",
        (("1.3.6.1.2.1.2.2.1.1.1", "1"), ("1.3.6.1.2.1.2.2.1.8.1", "down")),
    ),
    "link_up": (
        LINK_UP,
        "1.3.6.1.4.1.9.1.1",
        "1.3.6.1.6.3.1.1.5.4",
        "info",
        (("1.3.6.1.2.1.2.2.1.1.1", "1"), ("1.3.6.1.2.1.2.2.1.8.1", "up")),
    ),
    "auth_failure": (
        AUTH_FAILURE,
        "1.3.6.1.4.1.9.1.1",
        "1.3.6.1.6.3.1.1.5.5",
        "warning",
        (("1.3.6.1.4.1.9.2.1.5.0", "unauthorized"),),
    ),
    "high_cpu": (
        ENTERPRISE_SPECIFIC,
        "1.3.6.1.4.1.9.9.109",
        "1.3.6.1.4.1.9.9.109.2.0.1",
        "critical",
        (("1.3.6.1.4.1.9.9.109.1.1.1.1.5.1", "95"),),
    ),
}


class SnmpCodecError(ToolkitExecutionError):
    """ข้อผิดพลาดในการเข้ารหัส/ถอดรหัส BER ของ SNMP"""

    def __init__(self, detail: str) -> None:
        super().__init__(detail, reason="codec_error", details={"detail": detail})


def parse_oid(oid: str | Sequence[int]) -> tuple[int, ...]:
    """แปลง OID (สตริงหรือลำดับตัวเลข) เป็น tuple ของจำนวนเต็มไม่ติดลบ"""
    if isinstance(oid, ObjectIdentifier):
        return oid.value
    if isinstance(oid, (tuple, list)):
        parts: list[int] = []
        for item in oid:
            if isinstance(item, bool) or not isinstance(item, int) or item < 0:
                raise SnmpCodecError(f"Invalid OID component: {item!r}")
            parts.append(item)
        if len(parts) < 2:
            raise SnmpCodecError("OID must contain at least 2 sub-identifiers.")
        return tuple(parts)
    if isinstance(oid, str):
        cleaned = oid.strip()
        if cleaned.startswith("."):
            cleaned = cleaned[1:]
        if not cleaned:
            raise SnmpCodecError("Empty OID string.")
        raw_parts = cleaned.split(".")
        parts = []
        for segment in raw_parts:
            if not segment.isdigit():
                raise SnmpCodecError(f"Invalid OID segment '{segment}' in '{oid}'.")
            parts.append(int(segment, 10))
        if len(parts) < 2:
            raise SnmpCodecError(f"OID '{oid}' must contain at least 2 sub-identifiers.")
        return tuple(parts)
    raise SnmpCodecError(f"Unsupported OID type: {type(oid).__name__}")


def format_oid(oid: str | Sequence[int], leading_dot: bool = False) -> str:
    """จัดรูป OID เป็นสตริงแบบจุด"""
    parsed = parse_oid(oid)
    body = ".".join(str(part) for part in parsed)
    return f".{body}" if leading_dot else body


def oid_cmp(a: str | Sequence[int], b: str | Sequence[int]) -> int:
    """เปรียบเทียบ OID สองตัวแบบพจนานุกรม (-1, 0, 1)"""
    ta = parse_oid(a)
    tb = parse_oid(b)
    if ta < tb:
        return -1
    if ta > tb:
        return 1
    return 0


def is_oid_prefix(prefix: str | Sequence[int], oid: str | Sequence[int]) -> bool:
    """คืนค่า True หาก prefix เป็นต้นทางของ oid"""
    tp = parse_oid(prefix)
    to = parse_oid(oid)
    return len(to) >= len(tp) and to[: len(tp)] == tp


def normalize_snmp_version(version: int | str) -> str:
    """ปรับเวอร์ชัน SNMP เป็น 'v1', 'v2c' หรือ 'v3'"""
    if isinstance(version, bool):
        raise ToolkitValidationError(
            f"Unsupported SNMP version: '{version}'.",
            param_name="version",
        )
    if isinstance(version, int):
        if version == 1:
            return "v1"
        if version == 2:
            return "v2c"
        if version == 3:
            return "v3"
    if isinstance(version, str):
        v = version.strip().lower()
        if v in {"1", "v1", "snmpv1"}:
            return "v1"
        if v in {"2", "2c", "v2", "v2c", "snmpv2c"}:
            return "v2c"
        if v in {"3", "v3", "snmpv3"}:
            return "v3"
    raise ToolkitValidationError(
        f"Unsupported SNMP version: '{version}'.",
        param_name="version",
    )


def snmp_wire_version(version: int | str) -> int:
    """คืนรหัสเวอร์ชัน SNMP สำหรับ BER v1/v2c"""
    norm = normalize_snmp_version(version)
    if norm not in SNMP_WIRE_VERSIONS:
        raise ToolkitValidationError(
            f"SNMP version '{version}' does not use BER v1/v2c wire encoding.",
            param_name="version",
        )
    return SNMP_WIRE_VERSIONS[norm]


class SnmpValue:
    """คลาสฐานของชนิดข้อมูล SNMP ASN.1/SMI"""

    tag: ClassVar[int] = TAG_NULL
    type_name: ClassVar[str] = "Null"
    is_exception: ClassVar[bool] = False

    def to_python(self) -> Any:
        """แปลงเป็นค่า Python พื้นฐาน"""
        return None


@dataclass(frozen=True)
class Integer(SnmpValue):
    """ค่า ASN.1 INTEGER"""

    tag: ClassVar[int] = TAG_INTEGER
    type_name: ClassVar[str] = "Integer"
    value: int

    def __post_init__(self) -> None:
        if isinstance(self.value, bool) or not isinstance(self.value, int):
            raise SnmpCodecError(f"Integer value must be int, got {self.value!r}")

    def to_python(self) -> int:
        return self.value


@dataclass(frozen=True)
class OctetString(SnmpValue):
    """ค่า ASN.1 OCTET STRING"""

    tag: ClassVar[int] = TAG_OCTET_STRING
    type_name: ClassVar[str] = "OctetString"
    value: bytes

    def __post_init__(self) -> None:
        if isinstance(self.value, str):
            object.__setattr__(self, "value", self.value.encode("utf-8"))
        elif isinstance(self.value, (bytes, bytearray)):
            object.__setattr__(self, "value", bytes(self.value))
        else:
            raise SnmpCodecError(
                f"OctetString value must be bytes or str, got {type(self.value).__name__}"
            )

    def as_str(self) -> str:
        """ถอดรหัสไบต์เป็นสตริง UTF-8"""
        return self.value.decode("utf-8", errors="replace")

    def as_hex(self) -> str:
        """แปลงไบต์เป็นเลขฐานสิบหก"""
        return self.value.hex()

    def to_python(self) -> str:
        return self.as_str()


@dataclass(frozen=True)
class Null(SnmpValue):
    """ค่า ASN.1 NULL"""

    tag: ClassVar[int] = TAG_NULL
    type_name: ClassVar[str] = "Null"
    value: None = None


@dataclass(frozen=True)
class ObjectIdentifier(SnmpValue):
    """ค่า ASN.1 OBJECT IDENTIFIER"""

    tag: ClassVar[int] = TAG_OID
    type_name: ClassVar[str] = "ObjectIdentifier"
    value: tuple[int, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", parse_oid(self.value))

    @property
    def dotted(self) -> str:
        """คืน OID ในรูปสตริงจุด"""
        return ".".join(str(x) for x in self.value)

    def to_python(self) -> str:
        return self.dotted


@dataclass(frozen=True)
class IpAddress(SnmpValue):
    """ค่า SMI IpAddress (IPv4 4 ไบต์)"""

    tag: ClassVar[int] = TAG_IP_ADDRESS
    type_name: ClassVar[str] = "IpAddress"
    value: str

    def __post_init__(self) -> None:
        try:
            addr = ipaddress.IPv4Address(str(self.value).strip())
        except ValueError as exc:
            raise ToolkitValidationError(
                f"Invalid IP address: '{self.value}'.",
                param_name="ip",
            ) from exc
        object.__setattr__(self, "value", str(addr))

    def to_python(self) -> str:
        return self.value


@dataclass(frozen=True)
class Counter32(SnmpValue):
    """ค่า SMI Counter32"""

    tag: ClassVar[int] = TAG_COUNTER32
    type_name: ClassVar[str] = "Counter32"
    value: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.value, bool)
            or not isinstance(self.value, int)
            or not (0 <= self.value <= 0xFFFFFFFF)
        ):
            raise SnmpCodecError(f"Counter32 out of 32-bit range: {self.value!r}")

    def to_python(self) -> int:
        return self.value


@dataclass(frozen=True)
class Gauge32(SnmpValue):
    """ค่า SMI Gauge32"""

    tag: ClassVar[int] = TAG_GAUGE32
    type_name: ClassVar[str] = "Gauge32"
    value: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.value, bool)
            or not isinstance(self.value, int)
            or not (0 <= self.value <= 0xFFFFFFFF)
        ):
            raise SnmpCodecError(f"Gauge32 out of 32-bit range: {self.value!r}")

    def to_python(self) -> int:
        return self.value


@dataclass(frozen=True)
class TimeTicks(SnmpValue):
    """ค่า SMI TimeTicks (หน่วย 1/100 วินาที)"""

    tag: ClassVar[int] = TAG_TIMETICKS
    type_name: ClassVar[str] = "TimeTicks"
    value: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.value, bool)
            or not isinstance(self.value, int)
            or not (0 <= self.value <= 0xFFFFFFFF)
        ):
            raise SnmpCodecError(f"TimeTicks out of 32-bit range: {self.value!r}")

    def to_python(self) -> int:
        return self.value


@dataclass(frozen=True)
class Opaque(SnmpValue):
    """ค่า SMI Opaque"""

    tag: ClassVar[int] = TAG_OPAQUE
    type_name: ClassVar[str] = "Opaque"
    value: bytes

    def __post_init__(self) -> None:
        if isinstance(self.value, (bytes, bytearray)):
            object.__setattr__(self, "value", bytes(self.value))
        else:
            raise SnmpCodecError("Opaque value must be bytes.")

    def to_python(self) -> str:
        return self.value.hex()


@dataclass(frozen=True)
class Counter64(SnmpValue):
    """ค่า SMI Counter64"""

    tag: ClassVar[int] = TAG_COUNTER64
    type_name: ClassVar[str] = "Counter64"
    value: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.value, bool)
            or not isinstance(self.value, int)
            or not (0 <= self.value <= 0xFFFFFFFFFFFFFFFF)
        ):
            raise SnmpCodecError(f"Counter64 out of 64-bit range: {self.value!r}")

    def to_python(self) -> int:
        return self.value


@dataclass(frozen=True)
class NoSuchObject(SnmpValue):
    """ข้อยกเว้น SNMPv2c noSuchObject"""

    tag: ClassVar[int] = TAG_NO_SUCH_OBJECT
    type_name: ClassVar[str] = "NoSuchObject"
    is_exception: ClassVar[bool] = True
    value: None = None


@dataclass(frozen=True)
class NoSuchInstance(SnmpValue):
    """ข้อยกเว้น SNMPv2c noSuchInstance"""

    tag: ClassVar[int] = TAG_NO_SUCH_INSTANCE
    type_name: ClassVar[str] = "NoSuchInstance"
    is_exception: ClassVar[bool] = True
    value: None = None


@dataclass(frozen=True)
class EndOfMibView(SnmpValue):
    """ข้อยกเว้น SNMPv2c endOfMibView"""

    tag: ClassVar[int] = TAG_END_OF_MIB_VIEW
    type_name: ClassVar[str] = "EndOfMibView"
    is_exception: ClassVar[bool] = True
    value: None = None


@dataclass(frozen=True)
class SnmpVarBind:
    """คู่ OID และค่า SNMP VarBind"""

    oid: tuple[int, ...]
    value: SnmpValue = field(default_factory=Null)

    def __post_init__(self) -> None:
        object.__setattr__(self, "oid", parse_oid(self.oid))

    @property
    def oid_str(self) -> str:
        """คืน OID ในรูปสตริงจุด"""
        return ".".join(str(part) for part in self.oid)

    def to_dict(self) -> dict[str, Any]:
        """แปลง VarBind เป็น dict สำหรับแสดงผลและบันทึก"""
        return {
            "oid": self.oid_str,
            "type": self.value.type_name,
            "value": self.value.to_python(),
        }


@dataclass(frozen=True)
class SnmpPdu:
    """โครงสร้าง SNMP PDU (v1/v2c ยกเว้น Trap v1)"""

    pdu_type: int
    request_id: int
    error_status: int = 0
    error_index: int = 0
    varbinds: tuple[SnmpVarBind, ...] = ()
    non_repeaters: int = 0
    max_repetitions: int = 0


@dataclass(frozen=True)
class SnmpV1TrapPdu:
    """โครงสร้าง SNMPv1 Trap PDU"""

    enterprise: tuple[int, ...]
    agent_addr: str
    generic_trap: int
    specific_trap: int
    time_stamp: int
    varbinds: tuple[SnmpVarBind, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "enterprise", parse_oid(self.enterprise))
        try:
            addr = str(ipaddress.IPv4Address(str(self.agent_addr).strip()))
        except ValueError as exc:
            raise ToolkitValidationError(
                f"Invalid agent IPv4 address: '{self.agent_addr}'.",
                param_name="agent_addr",
            ) from exc
        object.__setattr__(self, "agent_addr", addr)


@dataclass(frozen=True)
class SnmpMessage:
    """ข้อความ SNMP ระดับบนสุด"""

    version: int
    community: str
    pdu: SnmpPdu | SnmpV1TrapPdu


@dataclass(frozen=True)
class SnmpTrapEvent:
    """เหตุการณ์ SNMP Trap ที่ถอดรหัสแล้ว"""

    received_at: str
    source_ip: str
    snmp_version: str
    community: str
    enterprise_oid: str
    trap_oid: str
    generic_trap: int | None
    specific_trap: int | None
    time_ticks: int
    severity: str
    varbinds: list[dict[str, Any]]

    def to_db_dict(self) -> dict[str, Any]:
        """แปลงเป็น dict สำหรับเก็บลงตาราง snmp_traps"""
        return {
            "received_at": self.received_at,
            "source_ip": self.source_ip,
            "snmp_version": self.snmp_version,
            "community": self.community,
            "enterprise_oid": self.enterprise_oid,
            "trap_oid": self.trap_oid,
            "generic_trap": self.generic_trap,
            "specific_trap": self.specific_trap,
            "severity": self.severity,
            "varbinds": list(self.varbinds),
        }


@dataclass(frozen=True)
class SnmpV3Credentials:
    """ข้อมูลประจำตัวสำหรับ SNMPv3 USM (ใช้ร่วมกับคำสั่ง Net-SNMP CLI)"""

    username: str
    security_level: str = "noAuthNoPriv"
    auth_protocol: str = "SHA"
    auth_passphrase: str = ""
    priv_protocol: str = "AES"
    priv_passphrase: str = ""
    context_name: str = ""
    engine_id: str = ""


def encode_ber_length(length: int) -> bytes:
    """เข้ารหัสความยาวแบบ ASN.1 BER"""
    if length < 0:
        raise SnmpCodecError(f"Negative BER length: {length}")
    if length < 128:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def decode_ber_length(buf: bytes, offset: int) -> tuple[int, int]:
    """ถอดรหัสความยาวแบบ ASN.1 BER พร้อมคืน offset ถัดไป"""
    if offset >= len(buf):
        raise SnmpCodecError("Truncated BER length.")
    first = buf[offset]
    offset += 1
    if (first & 0x80) == 0:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0:
        raise SnmpCodecError("Indefinite BER length is not allowed in SNMP.")
    if offset + num_bytes > len(buf):
        raise SnmpCodecError("Truncated long-form BER length.")
    length = int.from_bytes(buf[offset : offset + num_bytes], "big")
    offset += num_bytes
    if offset + length > len(buf):
        raise SnmpCodecError("BER length exceeds packet boundary.")
    return length, offset


def encode_tlv(tag: int, value_bytes: bytes) -> bytes:
    """ประกอบ TLV (Tag-Length-Value)"""
    return bytes([tag]) + encode_ber_length(len(value_bytes)) + value_bytes


def decode_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    """ถอดรหัส TLV (Tag-Length-Value)"""
    if offset >= len(buf):
        raise SnmpCodecError("Truncated BER tag.")
    tag = buf[offset]
    length, pos = decode_ber_length(buf, offset + 1)
    if pos + length > len(buf):
        raise SnmpCodecError("Truncated BER value.")
    return tag, buf[pos : pos + length], pos + length


def _encode_vlq(sub_id: int) -> bytes:
    if sub_id < 0:
        raise SnmpCodecError(f"Negative OID sub-identifier: {sub_id}")
    if sub_id == 0:
        return b"\x00"
    chunks: list[int] = []
    val = sub_id
    while val > 0:
        chunks.append(val & 0x7F)
        val >>= 7
    chunks.reverse()
    out = bytearray()
    for idx, chunk in enumerate(chunks):
        out.append(chunk | 0x80 if idx < len(chunks) - 1 else chunk)
    return bytes(out)


def _decode_vlq(raw: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(raw):
        raise SnmpCodecError("Truncated OID sub-identifier.")
    val = 0
    while offset < len(raw):
        b = raw[offset]
        offset += 1
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            return val, offset
    raise SnmpCodecError("Unterminated base-128 VLQ in OID.")


def encode_oid_value(oid: tuple[int, ...] | str) -> bytes:
    """เข้ารหัส OID เป็นไบต์ BER"""
    parts = parse_oid(oid)
    if parts[0] not in (0, 1, 2):
        raise SnmpCodecError(f"First OID arc must be 0, 1, or 2; got {parts[0]}.")
    if parts[0] < 2 and parts[1] > 39:
        raise SnmpCodecError(
            f"Second OID arc must be <= 39 for arc {parts[0]}; got {parts[1]}."
        )
    out = bytearray()
    out.extend(_encode_vlq(40 * parts[0] + parts[1]))
    for sub_id in parts[2:]:
        out.extend(_encode_vlq(sub_id))
    return bytes(out)


def decode_oid_value(raw: bytes) -> tuple[int, ...]:
    """ถอดรหัสไบต์ BER เป็น OID tuple"""
    if not raw:
        raise SnmpCodecError("Empty OID value.")
    first_val, pos = _decode_vlq(raw, 0)
    if first_val < 40:
        parts = [0, first_val]
    elif first_val < 80:
        parts = [1, first_val - 40]
    else:
        parts = [2, first_val - 80]
    while pos < len(raw):
        sub_id, pos = _decode_vlq(raw, pos)
        parts.append(sub_id)
    return tuple(parts)


def encode_signed_int_value(value: int) -> bytes:
    """เข้ารหัสจำนวนเต็มมีเครื่องหมายแบบ BER"""
    if value == 0:
        return b"\x00"
    nbytes = max(1, (value.bit_length() + 8) // 8)
    raw = value.to_bytes(nbytes, "big", signed=True)
    while len(raw) > 1 and (
        (raw[0] == 0x00 and (raw[1] & 0x80) == 0)
        or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
    ):
        raw = raw[1:]
    return raw


def decode_signed_int_value(raw: bytes) -> int:
    """ถอดรหัสจำนวนเต็มมีเครื่องหมายแบบ BER"""
    if not raw:
        raise SnmpCodecError("Empty INTEGER value.")
    return int.from_bytes(raw, "big", signed=True)


def encode_unsigned_int_value(value: int, max_bits: int) -> bytes:
    """เข้ารหัสจำนวนเต็มไม่คิดเครื่องหมายแบบ BER"""
    if value < 0 or value >= (1 << max_bits):
        raise SnmpCodecError(f"Unsigned value {value} out of {max_bits}-bit range.")
    if value == 0:
        return b"\x00"
    nbytes = (value.bit_length() + 7) // 8
    raw = value.to_bytes(nbytes, "big", signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def decode_unsigned_int_value(raw: bytes) -> int:
    """ถอดรหัสจำนวนเต็มไม่คิดเครื่องหมายแบบ BER"""
    if not raw:
        raise SnmpCodecError("Empty unsigned integer value.")
    return int.from_bytes(raw, "big", signed=False)


def encode_snmp_value(val: SnmpValue) -> bytes:
    """เข้ารหัส SnmpValue เป็น TLV"""
    if isinstance(val, Integer):
        return encode_tlv(TAG_INTEGER, encode_signed_int_value(val.value))
    if isinstance(val, OctetString):
        return encode_tlv(TAG_OCTET_STRING, val.value)
    if isinstance(val, Null):
        return encode_tlv(TAG_NULL, b"")
    if isinstance(val, ObjectIdentifier):
        return encode_tlv(TAG_OID, encode_oid_value(val.value))
    if isinstance(val, IpAddress):
        return encode_tlv(TAG_IP_ADDRESS, ipaddress.IPv4Address(val.value).packed)
    if isinstance(val, Counter32):
        return encode_tlv(TAG_COUNTER32, encode_unsigned_int_value(val.value, 32))
    if isinstance(val, Gauge32):
        return encode_tlv(TAG_GAUGE32, encode_unsigned_int_value(val.value, 32))
    if isinstance(val, TimeTicks):
        return encode_tlv(TAG_TIMETICKS, encode_unsigned_int_value(val.value, 32))
    if isinstance(val, Opaque):
        return encode_tlv(TAG_OPAQUE, val.value)
    if isinstance(val, Counter64):
        return encode_tlv(TAG_COUNTER64, encode_unsigned_int_value(val.value, 64))
    if isinstance(val, NoSuchObject):
        return encode_tlv(TAG_NO_SUCH_OBJECT, b"")
    if isinstance(val, NoSuchInstance):
        return encode_tlv(TAG_NO_SUCH_INSTANCE, b"")
    if isinstance(val, EndOfMibView):
        return encode_tlv(TAG_END_OF_MIB_VIEW, b"")
    raise SnmpCodecError(f"Unsupported SnmpValue type: {type(val).__name__}")


def decode_snmp_value(tag: int, raw: bytes) -> SnmpValue:
    """ถอดรหัส TLV tag และ raw bytes เป็น SnmpValue"""
    if tag == TAG_INTEGER:
        return Integer(decode_signed_int_value(raw))
    if tag == TAG_OCTET_STRING:
        return OctetString(raw)
    if tag == TAG_NULL:
        return Null()
    if tag == TAG_OID:
        return ObjectIdentifier(decode_oid_value(raw))
    if tag == TAG_IP_ADDRESS:
        if len(raw) != 4:
            raise SnmpCodecError(f"IpAddress must be 4 bytes, got {len(raw)}.")
        return IpAddress(str(ipaddress.IPv4Address(raw)))
    if tag == TAG_COUNTER32:
        return Counter32(decode_unsigned_int_value(raw) & 0xFFFFFFFF)
    if tag == TAG_GAUGE32:
        return Gauge32(decode_unsigned_int_value(raw) & 0xFFFFFFFF)
    if tag == TAG_TIMETICKS:
        return TimeTicks(decode_unsigned_int_value(raw) & 0xFFFFFFFF)
    if tag == TAG_OPAQUE:
        return Opaque(raw)
    if tag == TAG_COUNTER64:
        return Counter64(decode_unsigned_int_value(raw) & 0xFFFFFFFFFFFFFFFF)
    if tag == TAG_NO_SUCH_OBJECT:
        return NoSuchObject()
    if tag == TAG_NO_SUCH_INSTANCE:
        return NoSuchInstance()
    if tag == TAG_END_OF_MIB_VIEW:
        return EndOfMibView()
    raise SnmpCodecError(f"Unsupported ASN.1/SMI tag 0x{tag:02x}.")


def _encode_varbind_list(varbinds: Sequence[SnmpVarBind]) -> bytes:
    items: list[bytes] = []
    for vb in varbinds:
        oid_tlv = encode_tlv(TAG_OID, encode_oid_value(vb.oid))
        val_tlv = encode_snmp_value(vb.value)
        items.append(encode_tlv(TAG_SEQUENCE, oid_tlv + val_tlv))
    return encode_tlv(TAG_SEQUENCE, b"".join(items))


def _decode_varbind_list(raw: bytes) -> tuple[SnmpVarBind, ...]:
    varbinds: list[SnmpVarBind] = []
    pos = 0
    while pos < len(raw):
        seq_tag, seq_raw, pos = decode_tlv(raw, pos)
        if seq_tag != TAG_SEQUENCE:
            raise SnmpCodecError(f"Expected VarBind SEQUENCE (0x30), got 0x{seq_tag:02x}.")
        oid_tag, oid_raw, vpos = decode_tlv(seq_raw, 0)
        if oid_tag != TAG_OID:
            raise SnmpCodecError(f"Expected VarBind OID (0x06), got 0x{oid_tag:02x}.")
        val_tag, val_raw, end_pos = decode_tlv(seq_raw, vpos)
        if end_pos != len(seq_raw):
            raise SnmpCodecError("Trailing bytes in VarBind SEQUENCE.")
        varbinds.append(
            SnmpVarBind(decode_oid_value(oid_raw), decode_snmp_value(val_tag, val_raw))
        )
    return tuple(varbinds)


def encode_snmp_message(msg: SnmpMessage) -> bytes:
    """เข้ารหัส SnmpMessage เป็นแพ็กเก็ต BER"""
    ver_tlv = encode_tlv(TAG_INTEGER, encode_signed_int_value(msg.version))
    comm_tlv = encode_tlv(TAG_OCTET_STRING, msg.community.encode("utf-8"))
    if isinstance(msg.pdu, SnmpV1TrapPdu):
        pdu = msg.pdu
        body = (
            encode_tlv(TAG_OID, encode_oid_value(pdu.enterprise))
            + encode_tlv(TAG_IP_ADDRESS, ipaddress.IPv4Address(pdu.agent_addr).packed)
            + encode_tlv(TAG_INTEGER, encode_signed_int_value(pdu.generic_trap))
            + encode_tlv(TAG_INTEGER, encode_signed_int_value(pdu.specific_trap))
            + encode_tlv(TAG_TIMETICKS, encode_unsigned_int_value(pdu.time_stamp, 32))
            + _encode_varbind_list(pdu.varbinds)
        )
        pdu_tlv = encode_tlv(PDU_TRAP_V1, body)
    else:
        pdu = msg.pdu
        slot1 = pdu.non_repeaters if pdu.pdu_type == PDU_GETBULK else pdu.error_status
        slot2 = pdu.max_repetitions if pdu.pdu_type == PDU_GETBULK else pdu.error_index
        body = (
            encode_tlv(TAG_INTEGER, encode_signed_int_value(pdu.request_id))
            + encode_tlv(TAG_INTEGER, encode_signed_int_value(slot1))
            + encode_tlv(TAG_INTEGER, encode_signed_int_value(slot2))
            + _encode_varbind_list(pdu.varbinds)
        )
        pdu_tlv = encode_tlv(pdu.pdu_type, body)
    return encode_tlv(TAG_SEQUENCE, ver_tlv + comm_tlv + pdu_tlv)


def decode_snmp_message(data: bytes) -> SnmpMessage:
    """ถอดรหัสแพ็กเก็ต BER เป็น SnmpMessage"""
    msg_tag, msg_raw, end_pos = decode_tlv(data, 0)
    if msg_tag != TAG_SEQUENCE:
        raise SnmpCodecError(f"Expected top-level SEQUENCE (0x30), got 0x{msg_tag:02x}.")
    if end_pos != len(data):
        raise SnmpCodecError("Trailing bytes after SNMP message.")

    ver_tag, ver_raw, pos = decode_tlv(msg_raw, 0)
    if ver_tag != TAG_INTEGER:
        raise SnmpCodecError("SNMP version must be INTEGER.")
    version = decode_signed_int_value(ver_raw)
    if version not in (SNMP_V1, SNMP_V2C):
        raise SnmpCodecError(f"Unsupported SNMP version code in packet: {version}")

    comm_tag, comm_raw, pos = decode_tlv(msg_raw, pos)
    if comm_tag != TAG_OCTET_STRING:
        raise SnmpCodecError("SNMP community must be OCTET STRING.")
    community = comm_raw.decode("utf-8", errors="replace")

    pdu_tag, pdu_raw, pdu_end = decode_tlv(msg_raw, pos)
    if pdu_end != len(msg_raw):
        raise SnmpCodecError("Trailing bytes after SNMP PDU.")

    if pdu_tag == PDU_TRAP_V1:
        t_ent, raw_ent, p = decode_tlv(pdu_raw, 0)
        if t_ent != TAG_OID:
            raise SnmpCodecError("v1 Trap enterprise must be OID.")
        t_ip, raw_ip, p = decode_tlv(pdu_raw, p)
        if t_ip != TAG_IP_ADDRESS or len(raw_ip) != 4:
            raise SnmpCodecError("v1 Trap agent-addr must be 4-byte IpAddress.")
        t_gen, raw_gen, p = decode_tlv(pdu_raw, p)
        t_spec, raw_spec, p = decode_tlv(pdu_raw, p)
        t_ticks, raw_ticks, p = decode_tlv(pdu_raw, p)
        t_vbs, raw_vbs, p = decode_tlv(pdu_raw, p)
        if (
            t_gen != TAG_INTEGER
            or t_spec != TAG_INTEGER
            or t_ticks != TAG_TIMETICKS
            or t_vbs != TAG_SEQUENCE
        ):
            raise SnmpCodecError("Malformed SNMPv1 Trap PDU fields.")
        if p != len(pdu_raw):
            raise SnmpCodecError("Trailing bytes in SNMPv1 Trap PDU.")
        return SnmpMessage(
            version=version,
            community=community,
            pdu=SnmpV1TrapPdu(
                enterprise=decode_oid_value(raw_ent),
                agent_addr=str(ipaddress.IPv4Address(raw_ip)),
                generic_trap=decode_signed_int_value(raw_gen),
                specific_trap=decode_signed_int_value(raw_spec),
                time_stamp=decode_unsigned_int_value(raw_ticks),
                varbinds=_decode_varbind_list(raw_vbs),
            ),
        )

    if pdu_tag not in (
        PDU_GET,
        PDU_GETNEXT,
        PDU_RESPONSE,
        PDU_SET,
        PDU_GETBULK,
        PDU_INFORM,
        PDU_TRAP_V2,
    ):
        raise SnmpCodecError(f"Unsupported SNMP PDU tag 0x{pdu_tag:02x}.")

    t_req, raw_req, p = decode_tlv(pdu_raw, 0)
    t_s1, raw_s1, p = decode_tlv(pdu_raw, p)
    t_s2, raw_s2, p = decode_tlv(pdu_raw, p)
    t_vbs, raw_vbs, p = decode_tlv(pdu_raw, p)
    if (
        t_req != TAG_INTEGER
        or t_s1 != TAG_INTEGER
        or t_s2 != TAG_INTEGER
        or t_vbs != TAG_SEQUENCE
    ):
        raise SnmpCodecError("Malformed SNMP PDU header fields.")
    if p != len(pdu_raw):
        raise SnmpCodecError("Trailing bytes in SNMP PDU.")

    req_id = decode_signed_int_value(raw_req)
    slot1 = decode_signed_int_value(raw_s1)
    slot2 = decode_signed_int_value(raw_s2)
    varbinds = _decode_varbind_list(raw_vbs)

    if pdu_tag == PDU_GETBULK:
        pdu_obj = SnmpPdu(
            pdu_type=pdu_tag,
            request_id=req_id,
            varbinds=varbinds,
            non_repeaters=max(0, slot1),
            max_repetitions=max(0, slot2),
        )
    else:
        pdu_obj = SnmpPdu(
            pdu_type=pdu_tag,
            request_id=req_id,
            error_status=slot1,
            error_index=slot2,
            varbinds=varbinds,
        )
    return SnmpMessage(version=version, community=community, pdu=pdu_obj)


def _infer_trap_severity(generic_trap: int | None, trap_oid: str) -> str:
    if generic_trap == LINK_DOWN:
        return "critical"
    if generic_trap in (COLD_START, AUTH_FAILURE):
        return "warning"
    if generic_trap in (WARM_START, LINK_UP):
        return "info"
    lowered = trap_oid.lower()
    if lowered.endswith(".1.1.5.3") or "109.2.0.1" in lowered:
        return "critical"
    if lowered.endswith(".1.1.5.1") or lowered.endswith(".1.1.5.5"):
        return "warning"
    return "info"


def decode_trap_event(
    data: bytes, source_ip: str = "127.0.0.1", received_at: str = ""
) -> SnmpTrapEvent:
    """ถอดรหัสแพ็กเก็ต SNMPv1/v2c Trap เป็น SnmpTrapEvent"""
    ts = received_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    msg = decode_snmp_message(data)
    if isinstance(msg.pdu, SnmpV1TrapPdu):
        enterprise_oid = format_oid(msg.pdu.enterprise)
        generic = msg.pdu.generic_trap
        specific = msg.pdu.specific_trap
        if generic == ENTERPRISE_SPECIFIC:
            trap_oid = f"{enterprise_oid}.0.{specific}"
        else:
            trap_oid = f"1.3.6.1.6.3.1.1.5.{generic + 1}"
        return SnmpTrapEvent(
            received_at=ts,
            source_ip=source_ip,
            snmp_version="v1",
            community=msg.community,
            enterprise_oid=enterprise_oid,
            trap_oid=trap_oid,
            generic_trap=generic,
            specific_trap=specific,
            time_ticks=msg.pdu.time_stamp,
            severity=_infer_trap_severity(generic, trap_oid),
            varbinds=[vb.to_dict() for vb in msg.pdu.varbinds],
        )

    if msg.pdu.pdu_type not in (PDU_TRAP_V2, PDU_INFORM):
        raise SnmpCodecError(f"Expected TRAP PDU, got 0x{msg.pdu.pdu_type:02x}.")

    time_ticks = 0
    trap_oid = ""
    extra_vbs: list[dict[str, Any]] = []
    for vb in msg.pdu.varbinds:
        oid_s = vb.oid_str
        if oid_s == SYS_UPTIME_OID and isinstance(
            vb.value, (TimeTicks, Integer, Counter32, Gauge32)
        ):
            time_ticks = int(vb.value.value)
        elif oid_s == SNMP_TRAP_OID and isinstance(vb.value, ObjectIdentifier):
            trap_oid = vb.value.dotted
        else:
            extra_vbs.append(vb.to_dict())
    enterprise_oid = trap_oid.rsplit(".", 2)[0] if ".0." in trap_oid else trap_oid
    return SnmpTrapEvent(
        received_at=ts,
        source_ip=source_ip,
        snmp_version="v2c",
        community=msg.community,
        enterprise_oid=enterprise_oid,
        trap_oid=trap_oid,
        generic_trap=None,
        specific_trap=None,
        time_ticks=time_ticks,
        severity=_infer_trap_severity(None, trap_oid),
        varbinds=extra_vbs,
    )


_SNMP_CLI_LINE_RE = re.compile(
    r"^\.?([0-9]+(?:\.[0-9]+)+)\s*=\s*(?:([A-Za-z0-9\-]+):\s*)?(.*)$"
)


def _resolve_snmp_cli_binary(tool_name: str) -> str:
    found = shutil.which(tool_name)
    if not found:
        raise ToolkitExecutionError(
            f"Net-SNMP CLI binary '{tool_name}' not found on PATH for SNMPv3.",
            reason="missing_binary",
            details={"binary": tool_name},
        )
    return found


def build_snmpv3_argv(
    binary: str,
    host: str,
    oids: Sequence[str],
    v3: SnmpV3Credentials,
    *,
    port: int = 161,
    timeout: float = 2.0,
    retries: int = 1,
    non_repeaters: int | None = None,
    max_repetitions: int | None = None,
    set_varbinds: Sequence[SnmpVarBind] | None = None,
) -> list[str]:
    """สร้างอาร์กิวเมนต์คำสั่ง Net-SNMP CLI สำหรับ SNMPv3"""
    argv = [
        binary,
        "-v",
        "3",
        "-O",
        "ne",
        "-t",
        str(max(1, int(round(timeout)))),
        "-r",
        str(max(0, int(retries))),
        "-u",
        v3.username,
        "-l",
        v3.security_level,
    ]
    if v3.security_level in ("authNoPriv", "authPriv"):
        argv.extend(["-a", v3.auth_protocol, "-A", v3.auth_passphrase])
    if v3.security_level == "authPriv":
        argv.extend(["-x", v3.priv_protocol, "-X", v3.priv_passphrase])
    if v3.context_name:
        argv.extend(["-n", v3.context_name])
    if v3.engine_id:
        argv.extend(["-e", v3.engine_id])
    if non_repeaters is not None:
        argv.append(f"-Cn{int(non_repeaters)}")
    if max_repetitions is not None:
        argv.append(f"-Cr{int(max_repetitions)}")
    argv.append(f"{host}:{int(port)}")
    if set_varbinds is not None:
        for vb in set_varbinds:
            argv.append(vb.oid_str)
            if isinstance(vb.value, Integer):
                argv.extend(["i", str(vb.value.value)])
            elif isinstance(vb.value, Counter32):
                argv.extend(["c", str(vb.value.value)])
            elif isinstance(vb.value, Gauge32):
                argv.extend(["u", str(vb.value.value)])
            elif isinstance(vb.value, TimeTicks):
                argv.extend(["t", str(vb.value.value)])
            elif isinstance(vb.value, IpAddress):
                argv.extend(["a", vb.value.value])
            elif isinstance(vb.value, ObjectIdentifier):
                argv.extend(["o", vb.value.dotted])
            else:
                py_val = vb.value.to_python()
                argv.extend(["s", str(py_val) if py_val is not None else ""])
    else:
        argv.extend(format_oid(o) for o in oids)
    return argv


def parse_snmp_cli_output(output: str) -> list[SnmpVarBind]:
    """แปลงข้อความผลลัพธ์จาก snmpget/snmpwalk CLI เป็นรายการ SnmpVarBind"""
    results: list[SnmpVarBind] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SNMP_CLI_LINE_RE.match(line)
        if not match:
            continue
        oid_str = match.group(1)
        type_str = (match.group(2) or "").strip()
        raw_val = match.group(3).strip()
        lowered_type = type_str.lower()
        lowered_val = raw_val.lower()
        if "no such object" in lowered_val:
            val: SnmpValue = NoSuchObject()
        elif "no such instance" in lowered_val:
            val = NoSuchInstance()
        elif "no more variables left" in lowered_val or "end of mib" in lowered_val:
            val = EndOfMibView()
        elif lowered_type in ("integer", "integer32"):
            m_enum = re.match(r"^[A-Za-z0-9_\-]+\((-?\d+)\)$", raw_val)
            val = Integer(int(m_enum.group(1)) if m_enum else int(raw_val))
        elif lowered_type == "counter32":
            val = Counter32(int(raw_val))
        elif lowered_type in ("gauge32", "unsigned32"):
            val = Gauge32(int(raw_val))
        elif lowered_type == "counter64":
            val = Counter64(int(raw_val))
        elif lowered_type == "timeticks":
            m_ticks = re.search(r"\((\d+)\)", raw_val)
            val = TimeTicks(int(m_ticks.group(1)) if m_ticks else int(raw_val))
        elif lowered_type == "ipaddress":
            val = IpAddress(raw_val)
        elif lowered_type == "oid":
            val = ObjectIdentifier(raw_val)
        elif lowered_type == "hex-string":
            val = OctetString(bytes.fromhex(raw_val.replace(" ", "")))
        else:
            if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
                raw_val = raw_val[1:-1]
            val = OctetString(raw_val)
        results.append(SnmpVarBind(parse_oid(oid_str), val))
    return results


class SnmpClient:
    """ไคลเอนต์ SNMP (UDP v1/v2c BER และ SNMPv3 ผ่าน Net-SNMP CLI)"""

    def __init__(self, timeout: float = 2.0, retries: int = 1) -> None:
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self._lock = threading.Lock()
        self._req_counter = 1

    def _next_request_id(self) -> int:
        with self._lock:
            self._req_counter = (self._req_counter % 0x7FFFFFFF) + 1
            return self._req_counter

    def _send_and_recv_udp(self, host: str, port: int, payload: bytes) -> bytes:
        last_exc: Exception | None = None
        for _ in range(self.retries + 1):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                try:
                    sock.settimeout(self.timeout)
                    sock.sendto(payload, (host, port))
                    reply, _ = sock.recvfrom(65535)
                    return reply
                except (TimeoutError, socket.timeout) as exc:
                    last_exc = ToolkitExecutionError(
                        f"SNMP request to {host}:{port} timed out after {self.timeout}s",
                        reason="timeout",
                        details={"timeout": self.timeout},
                    )
                except PermissionError as exc:
                    raise ToolkitExecutionError(
                        f"Permission denied for SNMP {host}:{port}: {exc}",
                        reason="permission_denied",
                    ) from exc
                except OSError as exc:
                    raise ToolkitExecutionError(
                        f"Network unreachable for '{host}': {exc}",
                        reason="network_unreachable",
                    ) from exc
        assert last_exc is not None
        raise last_exc

    def _send_one_way_udp(self, host: str, port: int, payload: bytes) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.settimeout(self.timeout)
                return sock.sendto(payload, (host, port))
            except PermissionError as exc:
                raise ToolkitExecutionError(
                    f"Permission denied sending SNMP trap to {host}:{port}: {exc}",
                    reason="permission_denied",
                ) from exc
            except OSError as exc:
                raise ToolkitExecutionError(
                    f"Network unreachable for '{host}': {exc}",
                    reason="network_unreachable",
                ) from exc

    def _request_pdu(
        self,
        host: str,
        port: int,
        version: int,
        community: str,
        pdu: SnmpPdu,
    ) -> SnmpPdu:
        wire_req = encode_snmp_message(
            SnmpMessage(version=version, community=community, pdu=pdu)
        )
        wire_resp = self._send_and_recv_udp(host, port, wire_req)
        resp_msg = decode_snmp_message(wire_resp)
        if not isinstance(resp_msg.pdu, SnmpPdu) or resp_msg.pdu.pdu_type != PDU_RESPONSE:
            raise SnmpCodecError("Expected SNMP Response PDU.")
        if resp_msg.pdu.request_id != pdu.request_id:
            raise SnmpCodecError(
                f"Mismatched SNMP request-id: expected {pdu.request_id}, got {resp_msg.pdu.request_id}."
            )
        return resp_msg.pdu

    def _run_v3_cli(self, argv: list[str]) -> list[SnmpVarBind]:
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self.timeout + 1.0,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolkitExecutionError(
                f"SNMPv3 command timed out after {self.timeout}s",
                reason="timeout",
            ) from exc
        except OSError as exc:
            raise ToolkitExecutionError(
                f"Failed to execute SNMPv3 CLI '{argv[0]}': {exc}",
                reason="execution_failed",
            ) from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
            raise ToolkitExecutionError(
                f"SNMPv3 CLI error: {detail}",
                reason="execution_failed",
            )
        return parse_snmp_cli_output(proc.stdout)

    def get(
        self,
        host: str,
        community: str,
        oids: str | Sequence[str | Sequence[int]],
        *,
        port: int = 161,
        version: int | str = "2c",
        v3: SnmpV3Credentials | None = None,
    ) -> list[SnmpVarBind]:
        """ส่งคำขอ SNMP GET"""
        oid_list = [oids] if isinstance(oids, str) else list(oids)
        norm_ver = normalize_snmp_version(version)
        if norm_ver == "v3" or v3 is not None:
            if v3 is None:
                raise ToolkitValidationError(
                    "SNMPv3 requires SnmpV3Credentials.", param_name="v3"
                )
            binary = _resolve_snmp_cli_binary("snmpget")
            argv = build_snmpv3_argv(
                binary,
                host,
                [format_oid(o) for o in oid_list],
                v3,
                port=port,
                timeout=self.timeout,
                retries=self.retries,
            )
            return self._run_v3_cli(argv)

        varbinds = tuple(SnmpVarBind(parse_oid(o), Null()) for o in oid_list)
        pdu = SnmpPdu(pdu_type=PDU_GET, request_id=self._next_request_id(), varbinds=varbinds)
        wire_ver = SNMP_WIRE_VERSIONS[norm_ver]
        resp = self._request_pdu(host, port, wire_ver, community, pdu)
        if resp.error_status != NO_ERROR:
            if wire_ver == SNMP_V1 and resp.error_status == NO_SUCH_NAME:
                return [SnmpVarBind(vb.oid, NoSuchObject()) for vb in varbinds]
            err_name = SNMP_ERROR_NAMES.get(resp.error_status, str(resp.error_status))
            raise SnmpCodecError(f"SNMP GET error: {err_name} at index {resp.error_index}")
        return list(resp.varbinds)

    def get_next(
        self,
        host: str,
        community: str,
        oids: str | Sequence[str | Sequence[int]],
        *,
        port: int = 161,
        version: int | str = "2c",
        v3: SnmpV3Credentials | None = None,
    ) -> list[SnmpVarBind]:
        """ส่งคำขอ SNMP GETNEXT"""
        oid_list = [oids] if isinstance(oids, str) else list(oids)
        norm_ver = normalize_snmp_version(version)
        if norm_ver == "v3" or v3 is not None:
            if v3 is None:
                raise ToolkitValidationError(
                    "SNMPv3 requires SnmpV3Credentials.", param_name="v3"
                )
            binary = _resolve_snmp_cli_binary("snmpgetnext")
            argv = build_snmpv3_argv(
                binary,
                host,
                [format_oid(o) for o in oid_list],
                v3,
                port=port,
                timeout=self.timeout,
                retries=self.retries,
            )
            return self._run_v3_cli(argv)

        varbinds = tuple(SnmpVarBind(parse_oid(o), Null()) for o in oid_list)
        pdu = SnmpPdu(
            pdu_type=PDU_GETNEXT, request_id=self._next_request_id(), varbinds=varbinds
        )
        wire_ver = SNMP_WIRE_VERSIONS[norm_ver]
        resp = self._request_pdu(host, port, wire_ver, community, pdu)
        if resp.error_status != NO_ERROR:
            if wire_ver == SNMP_V1 and resp.error_status == NO_SUCH_NAME:
                return [SnmpVarBind(vb.oid, EndOfMibView()) for vb in varbinds]
            err_name = SNMP_ERROR_NAMES.get(resp.error_status, str(resp.error_status))
            raise SnmpCodecError(f"SNMP GETNEXT error: {err_name} at index {resp.error_index}")
        return list(resp.varbinds)

    def get_bulk(
        self,
        host: str,
        community: str,
        oids: str | Sequence[str | Sequence[int]],
        *,
        non_repeaters: int = 0,
        max_repetitions: int = 10,
        port: int = 161,
        version: int | str = "2c",
        v3: SnmpV3Credentials | None = None,
    ) -> list[SnmpVarBind]:
        """ส่งคำขอ SNMP GETBULK"""
        oid_list = [oids] if isinstance(oids, str) else list(oids)
        norm_ver = normalize_snmp_version(version)
        if norm_ver == "v3" or v3 is not None:
            if v3 is None:
                raise ToolkitValidationError(
                    "SNMPv3 requires SnmpV3Credentials.", param_name="v3"
                )
            binary = _resolve_snmp_cli_binary("snmpbulkget")
            argv = build_snmpv3_argv(
                binary,
                host,
                [format_oid(o) for o in oid_list],
                v3,
                port=port,
                timeout=self.timeout,
                retries=self.retries,
                non_repeaters=non_repeaters,
                max_repetitions=max_repetitions,
            )
            return self._run_v3_cli(argv)

        if norm_ver == "v1":
            return self.get_next(host, community, oid_list, port=port, version=norm_ver)

        varbinds = tuple(SnmpVarBind(parse_oid(o), Null()) for o in oid_list)
        pdu = SnmpPdu(
            pdu_type=PDU_GETBULK,
            request_id=self._next_request_id(),
            varbinds=varbinds,
            non_repeaters=max(0, int(non_repeaters)),
            max_repetitions=max(0, int(max_repetitions)),
        )
        resp = self._request_pdu(host, port, SNMP_V2C, community, pdu)
        if resp.error_status != NO_ERROR:
            err_name = SNMP_ERROR_NAMES.get(resp.error_status, str(resp.error_status))
            raise SnmpCodecError(f"SNMP GETBULK error: {err_name} at index {resp.error_index}")
        return list(resp.varbinds)

    def set(
        self,
        host: str,
        community: str,
        varbinds: Sequence[SnmpVarBind],
        *,
        port: int = 161,
        version: int | str = "2c",
        v3: SnmpV3Credentials | None = None,
    ) -> list[SnmpVarBind]:
        """ส่งคำขอ SNMP SET"""
        vb_tuple = tuple(varbinds)
        norm_ver = normalize_snmp_version(version)
        if norm_ver == "v3" or v3 is not None:
            if v3 is None:
                raise ToolkitValidationError(
                    "SNMPv3 requires SnmpV3Credentials.", param_name="v3"
                )
            binary = _resolve_snmp_cli_binary("snmpset")
            argv = build_snmpv3_argv(
                binary,
                host,
                [],
                v3,
                port=port,
                timeout=self.timeout,
                retries=self.retries,
                set_varbinds=vb_tuple,
            )
            return self._run_v3_cli(argv)

        pdu = SnmpPdu(pdu_type=PDU_SET, request_id=self._next_request_id(), varbinds=vb_tuple)
        wire_ver = SNMP_WIRE_VERSIONS[norm_ver]
        resp = self._request_pdu(host, port, wire_ver, community, pdu)
        if resp.error_status != NO_ERROR:
            err_name = SNMP_ERROR_NAMES.get(resp.error_status, str(resp.error_status))
            raise SnmpCodecError(f"SNMP SET error ({resp.error_status}): {err_name}")
        return list(resp.varbinds)

    def iter_walk(
        self,
        host: str,
        community: str,
        root_oid: str | Sequence[int],
        *,
        port: int = 161,
        version: int | str = "2c",
        max_objects: int = 200,
        use_bulk: bool = True,
        v3: SnmpV3Credentials | None = None,
    ) -> Iterator[SnmpVarBind]:
        """ไล่สำรวจ MIB subtree แบบ iterator (รองรับ GETBULK และป้องกันลูป)"""
        norm_ver = normalize_snmp_version(version)
        if norm_ver == "v3" or v3 is not None:
            if v3 is None:
                raise ToolkitValidationError(
                    "SNMPv3 requires SnmpV3Credentials.", param_name="v3"
                )
            binary = _resolve_snmp_cli_binary("snmpwalk")
            argv = build_snmpv3_argv(
                binary,
                host,
                [format_oid(root_oid)],
                v3,
                port=port,
                timeout=self.timeout,
                retries=self.retries,
            )
            for item in self._run_v3_cli(argv)[:max_objects]:
                yield item
            return

        root_tuple = parse_oid(root_oid)
        curr_oid = root_tuple
        prev_oid: tuple[int, ...] | None = None
        yielded = 0
        limit = max(1, int(max_objects))

        while yielded < limit:
            if norm_ver == "v2c" and use_bulk:
                batch = self.get_bulk(
                    host,
                    community,
                    [curr_oid],
                    non_repeaters=0,
                    max_repetitions=min(25, limit - yielded),
                    port=port,
                    version=norm_ver,
                )
            else:
                batch = self.get_next(
                    host,
                    community,
                    [curr_oid],
                    port=port,
                    version=norm_ver,
                )
            if not batch:
                break
            progressed = False
            for vb in batch:
                if vb.value.is_exception:
                    return
                if not is_oid_prefix(root_tuple, vb.oid):
                    return
                if oid_cmp(vb.oid, curr_oid) <= 0 or (
                    prev_oid is not None and oid_cmp(vb.oid, prev_oid) <= 0
                ):
                    return
                prev_oid = vb.oid
                curr_oid = vb.oid
                progressed = True
                yield vb
                yielded += 1
                if yielded >= limit:
                    return
            if not progressed:
                return

    def walk(
        self,
        host: str,
        community: str,
        root_oid: str | Sequence[int],
        *,
        port: int = 161,
        version: int | str = "2c",
        max_objects: int = 200,
        use_bulk: bool = True,
        v3: SnmpV3Credentials | None = None,
    ) -> list[SnmpVarBind]:
        """ไล่สำรวจ MIB subtree แล้วคืนค่าเป็นรายการ"""
        return list(
            self.iter_walk(
                host,
                community,
                root_oid,
                port=port,
                version=version,
                max_objects=max_objects,
                use_bulk=use_bulk,
                v3=v3,
            )
        )

    def send_trap_v1(
        self,
        host: str,
        community: str,
        enterprise_oid: str | Sequence[int],
        agent_addr: str,
        generic_trap: int,
        specific_trap: int,
        time_ticks: int,
        varbinds: Sequence[SnmpVarBind] = (),
        *,
        port: int = 1162,
    ) -> int:
        """ส่ง SNMPv1 Trap"""
        pdu = SnmpV1TrapPdu(
            enterprise=parse_oid(enterprise_oid),
            agent_addr=agent_addr,
            generic_trap=int(generic_trap),
            specific_trap=int(specific_trap),
            time_stamp=int(time_ticks),
            varbinds=tuple(varbinds),
        )
        wire = encode_snmp_message(
            SnmpMessage(version=SNMP_V1, community=community, pdu=pdu)
        )
        return self._send_one_way_udp(host, port, wire)

    def send_trap_v2c(
        self,
        host: str,
        community: str,
        trap_oid: str | Sequence[int],
        *,
        time_ticks: int = 0,
        varbinds: Sequence[SnmpVarBind] = (),
        port: int = 1162,
    ) -> int:
        """ส่ง SNMPv2c Trap"""
        all_vbs = [
            SnmpVarBind(parse_oid(SYS_UPTIME_OID), TimeTicks(int(time_ticks))),
            SnmpVarBind(parse_oid(SNMP_TRAP_OID), ObjectIdentifier(parse_oid(trap_oid))),
            *varbinds,
        ]
        pdu = SnmpPdu(
            pdu_type=PDU_TRAP_V2,
            request_id=self._next_request_id(),
            varbinds=tuple(all_vbs),
        )
        wire = encode_snmp_message(
            SnmpMessage(version=SNMP_V2C, community=community, pdu=pdu)
        )
        return self._send_one_way_udp(host, port, wire)


class SnmpAgent:
    """SNMP Agent จำลองบน loopback UDP สำหรับทดสอบในหน่วยความจำและภายในเครื่อง"""

    def __init__(
        self,
        ro_communities: Sequence[str] = ("public",),
        rw_communities: Sequence[str] = ("private",),
        mib: dict[tuple[int, ...], SnmpValue] | None = None,
        *,
        get_cb: Callable[[tuple[int, ...]], SnmpValue | None] | None = None,
        get_next_cb: Callable[[tuple[int, ...]], SnmpVarBind | None] | None = None,
        set_cb: Callable[[tuple[int, ...], SnmpValue], int] | None = None,
    ) -> None:
        self.ro_communities = set(ro_communities)
        self.rw_communities = set(rw_communities)
        self._lock = threading.RLock()
        self.mib: dict[tuple[int, ...], SnmpValue] = {}
        if mib:
            for k, v in mib.items():
                self.mib[parse_oid(k)] = v
        self.get_cb = get_cb
        self.get_next_cb = get_next_cb
        self.set_cb = set_cb
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def set_oid(self, oid: str | Sequence[int], value: SnmpValue) -> None:
        """กำหนดค่า OID ใน MIB"""
        with self._lock:
            self.mib[parse_oid(oid)] = value

    def get_oid(self, oid: str | Sequence[int]) -> SnmpValue | None:
        """อ่านค่า OID จาก MIB"""
        with self._lock:
            return self.mib.get(parse_oid(oid))

    def delete_oid(self, oid: str | Sequence[int]) -> bool:
        """ลบ OID ออกจาก MIB"""
        with self._lock:
            return self.mib.pop(parse_oid(oid), None) is not None

    def _resolve_get(self, oid: tuple[int, ...]) -> SnmpValue | None:
        if self.get_cb is not None:
            return self.get_cb(oid)
        with self._lock:
            return self.mib.get(oid)

    def _resolve_get_next(self, oid: tuple[int, ...]) -> SnmpVarBind | None:
        if self.get_next_cb is not None:
            return self.get_next_cb(oid)
        with self._lock:
            for candidate in sorted(self.mib):
                if candidate > oid:
                    return SnmpVarBind(candidate, self.mib[candidate])
        return None

    def _resolve_set(self, oid: tuple[int, ...], value: SnmpValue) -> int:
        if self.set_cb is not None:
            return self.set_cb(oid, value)
        with self._lock:
            self.mib[oid] = value
        return NO_ERROR

    def handle_packet(self, packet: bytes) -> bytes | None:
        """ประมวลผลแพ็กเก็ตคำขอ SNMP และสร้างแพ็กเก็ตตอบกลับ"""
        try:
            msg = decode_snmp_message(packet)
        except SnmpCodecError:
            return None

        if isinstance(msg.pdu, SnmpV1TrapPdu):
            return None

        if (
            msg.community not in self.ro_communities
            and msg.community not in self.rw_communities
        ):
            return None

        pdu = msg.pdu
        is_v1 = msg.version == SNMP_V1
        out_vbs: list[SnmpVarBind] = []
        err_status = NO_ERROR
        err_index = 0

        if pdu.pdu_type == PDU_GET:
            for idx, vb in enumerate(pdu.varbinds, start=1):
                val = self._resolve_get(vb.oid)
                if val is None:
                    if is_v1:
                        err_status = NO_SUCH_NAME
                        err_index = idx
                        out_vbs = list(pdu.varbinds)
                        break
                    out_vbs.append(SnmpVarBind(vb.oid, NoSuchInstance()))
                else:
                    out_vbs.append(SnmpVarBind(vb.oid, val))

        elif pdu.pdu_type == PDU_GETNEXT:
            for idx, vb in enumerate(pdu.varbinds, start=1):
                nxt = self._resolve_get_next(vb.oid)
                if nxt is None:
                    if is_v1:
                        err_status = NO_SUCH_NAME
                        err_index = idx
                        out_vbs = list(pdu.varbinds)
                        break
                    out_vbs.append(SnmpVarBind(vb.oid, EndOfMibView()))
                else:
                    out_vbs.append(nxt)

        elif pdu.pdu_type == PDU_GETBULK:
            n_non_rep = min(max(0, pdu.non_repeaters), len(pdu.varbinds))
            max_rep = max(0, pdu.max_repetitions)
            for vb in pdu.varbinds[:n_non_rep]:
                nxt = self._resolve_get_next(vb.oid)
                if nxt is None:
                    out_vbs.append(SnmpVarBind(vb.oid, EndOfMibView()))
                else:
                    out_vbs.append(nxt)
            repeaters = [vb.oid for vb in pdu.varbinds[n_non_rep:]]
            active = [True] * len(repeaters)
            for _ in range(max_rep):
                if not any(active):
                    break
                for r_idx, curr_oid in enumerate(repeaters):
                    if not active[r_idx]:
                        continue
                    nxt = self._resolve_get_next(curr_oid)
                    if nxt is None:
                        out_vbs.append(SnmpVarBind(curr_oid, EndOfMibView()))
                        active[r_idx] = False
                    else:
                        out_vbs.append(nxt)
                        repeaters[r_idx] = nxt.oid

        elif pdu.pdu_type == PDU_SET:
            if msg.community not in self.rw_communities:
                err_status = NO_SUCH_NAME if is_v1 else NO_ACCESS
                err_index = 1 if pdu.varbinds else 0
                out_vbs = list(pdu.varbinds)
            else:
                for idx, vb in enumerate(pdu.varbinds, start=1):
                    status = self._resolve_set(vb.oid, vb.value)
                    if status != NO_ERROR:
                        err_status = status
                        err_index = idx
                        out_vbs = list(pdu.varbinds)
                        break
                    out_vbs.append(vb)
        else:
            return None

        resp_pdu = SnmpPdu(
            pdu_type=PDU_RESPONSE,
            request_id=pdu.request_id,
            error_status=err_status,
            error_index=err_index,
            varbinds=tuple(out_vbs),
        )
        return encode_snmp_message(
            SnmpMessage(version=msg.version, community=msg.community, pdu=resp_pdu)
        )

    def start(self, listen_ip: str = "127.0.0.1", port: int = 0) -> int:
        """เริ่มเปิดพอร์ต UDP ของ SNMP Agent"""
        if self._sock is not None:
            assert self.bound_port is not None
            return self.bound_port
        bind_port = validate_bind_port(port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((listen_ip, bind_port))
        except PermissionError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Permission denied binding SNMP agent on {listen_ip}:{port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Failed to bind SNMP agent on {listen_ip}:{port}: {exc}",
                reason="execution_failed",
            ) from exc
        sock.settimeout(0.1)
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self.bound_port

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(65535)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            reply = self.handle_packet(data)
            if reply is not None and self._sock is not None:
                try:
                    self._sock.sendto(reply, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        """หยุด SNMP Agent และปิดซ็อกเก็ต"""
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

    def __enter__(self) -> SnmpAgent:
        if self._sock is None:
            self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class SnmpTrapReceiver:
    """ตัวรับ SNMP Trap บน UDP พร้อมบัฟเฟอร์เหตุการณ์แบบ thread-safe"""

    def __init__(
        self,
        listen_ip: str = "127.0.0.1",
        port: int = 1162,
        max_events: int = 2000,
    ) -> None:
        self.listen_ip = listen_ip
        self.port = validate_bind_port(port)
        self.max_events = int(max_events)
        self._lock = threading.RLock()
        self._events: list[SnmpTrapEvent] = []
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def ingest_packet(
        self,
        data: bytes,
        source_ip: str = "127.0.0.1",
        source_port: int = 0,
    ) -> SnmpTrapEvent:
        """ถอดรหัสและเก็บแพ็กเก็ต SNMP Trap ที่ได้รับ"""
        del source_port
        event = decode_trap_event(data, source_ip=source_ip)
        with self._lock:
            self._events.append(event)
            if len(self._events) > self.max_events:
                del self._events[: -self.max_events]
        return event

    def get_traps(
        self,
        *,
        community_filter: str = "",
        trap_oid_filter: str = "",
        limit: int = 100,
    ) -> list[SnmpTrapEvent]:
        """ดึงรายการ SNMP Trap ล่าสุดพร้อมตัวกรอง"""
        with self._lock:
            items = list(self._events)
        if community_filter:
            items = [e for e in items if e.community == community_filter]
        if trap_oid_filter:
            items = [e for e in items if trap_oid_filter in e.trap_oid]
        items.reverse()
        return items[: max(0, int(limit))]

    def clear(self) -> int:
        """ล้างรายการ Trap ในบัฟเฟอร์"""
        with self._lock:
            count = len(self._events)
            self._events.clear()
            return count

    def start(self) -> int:
        """เริ่มฟังรับ SNMP Trap บนพอร์ต UDP"""
        if self._sock is not None:
            assert self.bound_port is not None
            return self.bound_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.listen_ip, self.port))
        except PermissionError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Permission denied binding SNMP trap receiver on {self.listen_ip}:{self.port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Failed to bind SNMP trap receiver on {self.listen_ip}:{self.port}: {exc}",
                reason="execution_failed",
            ) from exc
        sock.settimeout(0.1)
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self.bound_port

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(65535)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            try:
                self.ingest_packet(
                    data, source_ip=str(addr[0]), source_port=int(addr[1])
                )
            except SnmpCodecError:
                pass

    def stop(self) -> None:
        """หยุดการฟังและปิดซ็อกเก็ต"""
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

    def __enter__(self) -> SnmpTrapReceiver:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
