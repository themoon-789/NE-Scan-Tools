#!/usr/bin/env python3
"""
NE_Scan Toolkit — Pure-Python DNS Wire & WHOIS Engine
======================================================
ตัวเข้ารหัส/ถอดรหัส DNS (RFC 1035), ตัวเรียก dig/socket ข้ามระบบปฏิบัติการ
และตัวค้นหา WHOIS ผ่าน TCP/43 หรือ whois CLI (Pure Python Standard Library)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import time
from typing import Any
from urllib.parse import urlsplit

from ne_toolkit.models import ToolkitExecutionError, ToolkitValidationError, validate_port


DNS_TYPE_CODES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}
DNS_CODE_TO_TYPE: dict[int, str] = {
    code: name for name, code in DNS_TYPE_CODES.items()
}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

TLD_WHOIS_SERVERS: dict[str, str] = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "info": "whois.afilias.net",
    "io": "whois.nic.io",
    "edu": "whois.educause.edu",
    "gov": "whois.dotgov.gov",
    "th": "whois.thnic.co.th",
}


@dataclass(frozen=True)
class ParsedTarget:
    """ผลลัพธ์การแยกองค์ประกอบเป้าหมาย (IP, CIDR, URL, Email, Domain)"""

    raw: str
    kind: str
    host: str
    domain: str
    port: int | None = None
    ip: str | None = None


@dataclass(frozen=True)
class DnsRecord:
    """เรคอร์ด DNS ที่ถอดรหัสแล้ว"""

    name: str
    record_type: str
    ttl: int
    value: str
    priority: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DnsQueryResult:
    """ผลลัพธ์การสอบถาม DNS"""

    qname: str
    qtype: str
    server: str
    rcode: int
    rcode_name: str
    records: list[DnsRecord]
    authority: list[DnsRecord] = field(default_factory=list)
    additional: list[DnsRecord] = field(default_factory=list)
    latency_ms: float = 0.0
    source: str = "wire"


@dataclass(frozen=True)
class WhoisResult:
    """ผลลัพธ์การค้นหา WHOIS"""

    query: str
    normalized_target: str
    target_type: str
    whois_server: str
    raw_text: str
    registrar: str = ""
    registrant: str = ""
    organization: str = ""
    country: str = ""
    created_date: str = ""
    updated_date: str = ""
    expiry_date: str = ""
    name_servers: list[str] = field(default_factory=list)
    netblock: str = ""
    cidr: str = ""
    abuse_email: str = ""
    status: list[str] = field(default_factory=list)
    source: str = "tcp43"


def _split_host_port(spec: str, default_port: int) -> tuple[str, int]:
    cleaned = spec.strip()
    if not cleaned:
        raise ToolkitValidationError(
            "Target host specification must not be empty.", param_name="target"
        )
    if "[" in cleaned or "]" in cleaned:
        if not cleaned.startswith("["):
            raise ToolkitValidationError(
                f"Malformed bracketed host specification: '{spec}'.", param_name="target"
            )
        close_idx = cleaned.find("]")
        if close_idx == -1:
            raise ToolkitValidationError(
                f"Unclosed bracket in host specification: '{spec}'.", param_name="target"
            )
        host_part = cleaned[1:close_idx].strip()
        rest = cleaned[close_idx + 1 :]
        if not host_part or "[" in host_part or "]" in host_part:
            raise ToolkitValidationError(
                f"Invalid bracketed host specification: '{spec}'.", param_name="target"
            )
        try:
            ipaddress.ip_address(host_part)
        except ValueError as exc:
            raise ToolkitValidationError(
                f"Invalid IP address in brackets: '{spec}'.", param_name="target"
            ) from exc
        if not rest:
            return host_part, default_port
        if rest.startswith(":") and rest[1:].isdigit():
            return host_part, validate_port(int(rest[1:]))
        raise ToolkitValidationError(
            f"Malformed host specification: '{spec}'.", param_name="target"
        )
    try:
        ipaddress.ip_address(cleaned)
        return cleaned, default_port
    except ValueError:
        pass
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.split(":", 1)
        host_part = host_part.strip()
        if not host_part:
            raise ToolkitValidationError(
                f"Missing host before port in '{spec}'.", param_name="target"
            )
        if not port_part.isdigit():
            raise ToolkitValidationError(
                f"Invalid port number in '{spec}'.", param_name="port"
            )
        return host_part, validate_port(int(port_part))
    if ":" in cleaned:
        raise ToolkitValidationError(
            f"Malformed host or IPv6 specification: '{spec}'.", param_name="target"
        )
    return cleaned, default_port


def parse_target(raw_query: str) -> ParsedTarget:
    """แยกชนิดของเป้าหมายว่าเป็น IP, CIDR, Email, URL หรือ Domain"""
    if not isinstance(raw_query, str) or not raw_query.strip():
        raise ToolkitValidationError(
            "Target query must be a non-empty string.", param_name="query"
        )
    text = raw_query.strip()
    try:
        ip_obj = ipaddress.ip_address(text)
        return ParsedTarget(
            raw=text, kind="ip", host=str(ip_obj), domain="", ip=str(ip_obj)
        )
    except ValueError:
        pass

    if "/" in text and "://" not in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
            net_ip = str(net.network_address)
            return ParsedTarget(
                raw=text, kind="cidr", host=net_ip, domain="", ip=net_ip
            )
        except ValueError:
            pass

    if "@" in text and "://" not in text:
        local_part, domain_part = text.rsplit("@", 1)
        if local_part and domain_part and not any(ch.isspace() for ch in domain_part):
            domain_clean = domain_part.rstrip(".")
            return ParsedTarget(
                raw=text, kind="email", host=domain_clean, domain=domain_clean
            )

    if "://" in text:
        try:
            parsed = urlsplit(text)
            host = (parsed.hostname or "").strip()
            port_val = parsed.port
        except ValueError as exc:
            raise ToolkitValidationError(
                f"Invalid URL target: '{text}'.", param_name="query"
            ) from exc
        if not host or any(ch.isspace() for ch in host):
            raise ToolkitValidationError(
                f"Invalid URL target: '{text}'.", param_name="query"
            )
        if port_val is not None:
            validate_port(port_val)
        ip_val: str | None = None
        try:
            ip_val = str(ipaddress.ip_address(host))
        except ValueError:
            ip_val = None
        return ParsedTarget(
            raw=text,
            kind="url",
            host=host,
            domain="" if ip_val else host,
            port=port_val,
            ip=ip_val,
        )

    host_only, parsed_port = _split_host_port(text, 0)
    clean_host = host_only.rstrip(".")
    if not clean_host or any(ch.isspace() for ch in clean_host):
        raise ToolkitValidationError(
            f"Invalid target host: '{text}'.", param_name="query"
        )
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        return ParsedTarget(
            raw=text,
            kind="ip",
            host=str(ip_obj),
            domain="",
            port=parsed_port or None,
            ip=str(ip_obj),
        )
    except ValueError:
        return ParsedTarget(
            raw=text,
            kind="domain",
            host=clean_host,
            domain=clean_host,
            port=parsed_port or None,
        )


def reverse_dns_name(ip_str: str) -> str:
    """แปลง IP เป็นชื่อ Reverse PTR (.in-addr.arpa หรือ .ip6.arpa)"""
    try:
        return ipaddress.ip_address(ip_str.strip()).reverse_pointer
    except ValueError as exc:
        raise ToolkitValidationError(
            f"Invalid IP address: '{ip_str}'.", param_name="target"
        ) from exc


def encode_dns_name(qname: str) -> bytes:
    """เข้ารหัสชื่อโดเมนตามมาตรฐาน DNS wire"""
    cleaned = qname.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        raw_label = label.encode("idna")
        if len(raw_label) == 0 or len(raw_label) > 63:
            raise ToolkitValidationError(
                f"Invalid DNS label '{label}' in '{qname}'.", param_name="name"
            )
        out.append(len(raw_label))
        out.extend(raw_label)
    out.append(0)
    return bytes(out)


def encode_dns_query(
    qname: str,
    qtype: str | int = "A",
    *,
    tx_id: int | None = None,
    recursion_desired: bool = True,
) -> tuple[int, bytes]:
    """สร้างแพ็กเก็ตคำถาม DNS (Query) แบบไบต์"""
    if isinstance(qtype, int):
        type_code = qtype
    else:
        norm = str(qtype).strip().upper()
        if norm not in DNS_TYPE_CODES:
            raise ToolkitValidationError(
                f"Unsupported DNS record type '{qtype}'.", param_name="record_type"
            )
        type_code = DNS_TYPE_CODES[norm]

    req_id = (
        secrets.randbelow(0xFFFF) + 1
        if tx_id is None
        else (int(tx_id) & 0xFFFF)
    )
    flags = 0x0100 if recursion_desired else 0x0000
    header = struct.pack("!HHHHHH", req_id, flags, 1, 0, 0, 0)
    question = encode_dns_name(qname) + struct.pack("!HH", type_code, 1)
    return req_id, header + question


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """ถอดรหัสชื่อโดเมนจากแพ็กเก็ต DNS รองรับ compression pointer"""
    labels: list[str] = []
    visited: set[int] = set()
    curr = offset
    end_offset: int | None = None

    while True:
        if curr >= len(packet):
            raise ToolkitExecutionError(
                "Truncated DNS domain name in response packet.", reason="codec_error"
            )
        length = packet[curr]
        if length == 0:
            if end_offset is None:
                end_offset = curr + 1
            break
        if (length & 0xC0) == 0xC0:
            if curr + 1 >= len(packet):
                raise ToolkitExecutionError(
                    "Truncated DNS compression pointer.", reason="codec_error"
                )
            pointer = ((length & 0x3F) << 8) | packet[curr + 1]
            if pointer in visited or pointer >= len(packet):
                raise ToolkitExecutionError(
                    "Invalid or cyclic DNS compression pointer.", reason="codec_error"
                )
            visited.add(curr)
            visited.add(pointer)
            if end_offset is None:
                end_offset = curr + 2
            curr = pointer
            continue
        if (length & 0xC0) != 0:
            raise ToolkitExecutionError(
                f"Unsupported DNS label prefix bits: 0x{length:02x}",
                reason="codec_error",
            )
        curr += 1
        if curr + length > len(packet):
            raise ToolkitExecutionError(
                "Truncated DNS label payload.", reason="codec_error"
            )
        labels.append(packet[curr : curr + length].decode("utf-8", errors="replace"))
        curr += length

    return ".".join(labels) if labels else ".", (
        end_offset if end_offset is not None else curr
    )


def _decode_dns_rdata(
    packet: bytes, rtype_code: int, rdata_offset: int, rdlength: int
) -> tuple[str, int | None, dict[str, Any]]:
    end = rdata_offset + rdlength
    if end > len(packet):
        raise ToolkitExecutionError("Truncated DNS RR RDATA.", reason="codec_error")
    raw = packet[rdata_offset:end]
    if rtype_code == 1 and rdlength == 4:
        return str(ipaddress.IPv4Address(raw)), None, {}
    if rtype_code == 28 and rdlength == 16:
        return str(ipaddress.IPv6Address(raw)), None, {}
    if rtype_code in (2, 5, 12):
        name, _ = decode_dns_name(packet, rdata_offset)
        return name, None, {}
    if rtype_code == 15:
        if rdlength < 3:
            return raw.hex(), None, {}
        (pref,) = struct.unpack("!H", packet[rdata_offset : rdata_offset + 2])
        exchange, _ = decode_dns_name(packet, rdata_offset + 2)
        return exchange, pref, {"preference": pref, "exchange": exchange}
    if rtype_code == 6:
        mname, pos = decode_dns_name(packet, rdata_offset)
        rname, pos = decode_dns_name(packet, pos)
        if pos + 20 <= end:
            serial, refresh, retry, expire, minimum = struct.unpack(
                "!IIIII", packet[pos : pos + 20]
            )
            val = f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
            extra = {
                "mname": mname,
                "rname": rname,
                "serial": serial,
                "refresh": refresh,
                "retry": retry,
                "expire": expire,
                "minimum": minimum,
            }
            return val, None, extra
        return f"{mname} {rname}", None, {}
    if rtype_code == 16:
        pos = 0
        parts: list[str] = []
        while pos < len(raw):
            seg_len = raw[pos]
            pos += 1
            parts.append(raw[pos : pos + seg_len].decode("utf-8", errors="replace"))
            pos += seg_len
        return "".join(parts), None, {}
    return raw.hex(), None, {}


def decode_dns_response(
    packet: bytes,
    *,
    expected_tx_id: int | None = None,
    server: str = "",
    latency_ms: float = 0.0,
) -> DnsQueryResult:
    """ถอดรหัสแพ็กเก็ตตอบกลับ DNS เป็น DnsQueryResult"""
    if len(packet) < 12:
        raise ToolkitExecutionError(
            "Truncated DNS packet (< 12 bytes).", reason="codec_error"
        )
    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    if expected_tx_id is not None and tx_id != (expected_tx_id & 0xFFFF):
        raise ToolkitExecutionError(
            f"DNS transaction ID mismatch: expected {expected_tx_id}, got {tx_id}.",
            reason="codec_error",
        )
    rcode = flags & 0x0F
    rcode_name = DNS_RCODE_NAMES.get(rcode, f"RCODE_{rcode}")

    pos = 12
    qname = ""
    qtype = "A"
    for idx in range(qdcount):
        name, pos = decode_dns_name(packet, pos)
        if pos + 4 > len(packet):
            raise ToolkitExecutionError(
                "Truncated DNS question section.", reason="codec_error"
            )
        qtype_code, _qclass = struct.unpack("!HH", packet[pos : pos + 4])
        pos += 4
        if idx == 0:
            qname = name
            qtype = DNS_CODE_TO_TYPE.get(qtype_code, f"TYPE{qtype_code}")

    def _read_section(count: int) -> list[DnsRecord]:
        nonlocal pos
        items: list[DnsRecord] = []
        for _ in range(count):
            rname, pos = decode_dns_name(packet, pos)
            if pos + 10 > len(packet):
                raise ToolkitExecutionError(
                    "Truncated DNS RR header.", reason="codec_error"
                )
            rtype_code, _rclass, ttl, rdlength = struct.unpack(
                "!HHIH", packet[pos : pos + 10]
            )
            pos += 10
            val, prio, extra = _decode_dns_rdata(packet, rtype_code, pos, rdlength)
            pos += rdlength
            rtype_str = DNS_CODE_TO_TYPE.get(rtype_code, f"TYPE{rtype_code}")
            items.append(
                DnsRecord(
                    name=rname,
                    record_type=rtype_str,
                    ttl=ttl,
                    value=val,
                    priority=prio,
                    extra=extra,
                )
            )
        return items

    answers = _read_section(ancount)
    authority = _read_section(nscount)
    additional = _read_section(arcount)

    return DnsQueryResult(
        qname=qname,
        qtype=qtype,
        server=server,
        rcode=rcode,
        rcode_name=rcode_name,
        records=answers,
        authority=authority,
        additional=additional,
        latency_ms=latency_ms,
        source="wire",
    )


def parse_dig_output(
    output: str,
    default_qname: str = "",
    default_qtype: str = "",
) -> list[DnsRecord]:
    """แปลงผลลัพธ์จากคำสั่ง dig เป็นรายการ DnsRecord"""
    records: list[DnsRecord] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        if len(tokens) < 5:
            continue
        name = tokens[0].rstrip(".") or default_qname
        try:
            ttl = int(tokens[1])
        except ValueError:
            continue
        rec_class = tokens[2].upper()
        if rec_class not in ("IN", "CH", "HS"):
            continue
        rtype = tokens[3].upper()
        rdata_tokens = tokens[4:]
        prio: int | None = None
        extra: dict[str, Any] = {}
        if rtype == "MX" and len(rdata_tokens) >= 2:
            try:
                prio = int(rdata_tokens[0])
            except ValueError:
                prio = None
            val = rdata_tokens[1].rstrip(".")
            extra = {"preference": prio, "exchange": val}
        elif rtype == "SOA" and len(rdata_tokens) >= 7:
            val = " ".join(rdata_tokens)
            extra = {
                "mname": rdata_tokens[0].rstrip("."),
                "rname": rdata_tokens[1].rstrip("."),
                "serial": int(rdata_tokens[2])
                if rdata_tokens[2].isdigit()
                else rdata_tokens[2],
            }
        elif rtype in ("NS", "CNAME", "PTR"):
            val = rdata_tokens[0].rstrip(".")
        elif rtype == "TXT":
            val = "".join(rdata_tokens)
        else:
            val = " ".join(rdata_tokens)
        records.append(
            DnsRecord(
                name=name,
                record_type=rtype or default_qtype,
                ttl=ttl,
                value=val,
                priority=prio,
                extra=extra,
            )
        )
    return records


def _udp_dns_exchange(
    host: str, port: int, query_bytes: bytes, timeout: float
) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.settimeout(timeout)
            sock.sendto(query_bytes, (host, port))
            reply, _ = sock.recvfrom(65535)
            return reply
        except (TimeoutError, socket.timeout) as exc:
            raise ToolkitExecutionError(
                f"DNS query to {host}:{port} timed out after {timeout}s",
                reason="timeout",
            ) from exc
        except PermissionError as exc:
            raise ToolkitExecutionError(
                f"Permission denied querying DNS {host}:{port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            raise ToolkitExecutionError(
                f"Network unreachable for DNS '{host}:{port}': {exc}",
                reason="network_unreachable",
            ) from exc


def resolve_dns(
    name: str,
    record_type: str = "A",
    *,
    dns_server: str = "",
    port: int = 53,
    timeout: float = 2.0,
) -> DnsQueryResult:
    """สอบถาม DNS ข้ามระบบปฏิบัติการ (Wire UDP -> dig CLI -> OS socket fallback)"""
    norm_type = record_type.strip().upper()
    if norm_type not in DNS_TYPE_CODES:
        raise ToolkitValidationError(
            f"Unsupported DNS record type '{record_type}'.", param_name="record_type"
        )

    qname = name.strip()
    if norm_type == "PTR" and not qname.lower().endswith(
        (".in-addr.arpa", ".ip6.arpa")
    ):
        qname = reverse_dns_name(qname)

    server_spec = dns_server.strip()
    t0 = time.perf_counter()
    if server_spec:
        server_host, server_port = _split_host_port(server_spec, int(port))
        tx_id, query_bytes = encode_dns_query(qname, norm_type)
        reply_bytes = _udp_dns_exchange(server_host, server_port, query_bytes, timeout)
        latency = round((time.perf_counter() - t0) * 1000.0, 3)
        return decode_dns_response(
            reply_bytes,
            expected_tx_id=tx_id,
            server=f"{server_host}:{server_port}",
            latency_ms=latency,
        )

    dig_bin = shutil.which("dig")
    dig_ok = False
    if dig_bin:
        dig_cmd = [
            dig_bin,
            "+noall",
            "+answer",
            "+authority",
            f"+time={max(1, int(timeout))}",
            "+tries=1",
            qname,
            norm_type,
        ]
        try:
            proc = subprocess.run(
                dig_cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 1.0,
                check=False,
            )
            dig_ok = proc.returncode == 0
            latency = round((time.perf_counter() - t0) * 1000.0, 3)
            if dig_ok:
                recs = parse_dig_output(
                    proc.stdout, default_qname=qname, default_qtype=norm_type
                )
                if recs:
                    return DnsQueryResult(
                        qname=qname,
                        qtype=norm_type,
                        server="system",
                        rcode=0,
                        rcode_name="NOERROR",
                        records=recs,
                        latency_ms=latency,
                        source="dig",
                    )
        except (OSError, subprocess.TimeoutExpired):
            dig_ok = False

    if norm_type in ("A", "AAAA"):
        family = socket.AF_INET if norm_type == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(
                qname.rstrip("."), None, family=family, type=socket.SOCK_STREAM
            )
            seen: set[str] = set()
            fallback_recs: list[DnsRecord] = []
            for info in infos:
                ip_val = str(info[4][0])
                if ip_val in seen:
                    continue
                seen.add(ip_val)
                fallback_recs.append(
                    DnsRecord(
                        name=qname.rstrip("."),
                        record_type=norm_type,
                        ttl=60,
                        value=ip_val,
                    )
                )
            if fallback_recs:
                return DnsQueryResult(
                    qname=qname,
                    qtype=norm_type,
                    server="system-hosts",
                    rcode=0,
                    rcode_name="NOERROR",
                    records=fallback_recs,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                    source="socket",
                )
        except OSError:
            pass

    if norm_type == "PTR":
        raw_ip = name.strip()
        try:
            host_res, _aliases, _addrs = socket.gethostbyaddr(raw_ip)
            return DnsQueryResult(
                qname=qname,
                qtype="PTR",
                server="system-hosts",
                rcode=0,
                rcode_name="NOERROR",
                records=[
                    DnsRecord(name=qname, record_type="PTR", ttl=60, value=host_res)
                ],
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                source="socket",
            )
        except OSError:
            pass

    return DnsQueryResult(
        qname=qname,
        qtype=norm_type,
        server="system",
        rcode=0 if dig_ok else 2,
        rcode_name="NOERROR" if dig_ok else "SERVFAIL",
        records=[],
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        source="dig" if dig_bin else "socket",
    )


def select_whois_server(target: str, target_type: str) -> str:
    """เลือก WHOIS server อัตโนมัติตามชนิดเป้าหมายหรือ TLD"""
    if target_type in ("ip", "cidr"):
        return "whois.arin.net"
    parts = target.lower().rstrip(".").split(".")
    if len(parts) >= 2:
        tld = parts[-1]
        if tld in TLD_WHOIS_SERVERS:
            return TLD_WHOIS_SERVERS[tld]
    return "whois.iana.org"


def parse_whois_text(
    raw_text: str,
    *,
    query: str = "",
    normalized_target: str = "",
    target_type: str = "",
    whois_server: str = "",
    source: str = "tcp43",
) -> WhoisResult:
    """แยกฟิลด์สำคัญจากข้อความ WHOIS"""
    registrar = ""
    registrant = ""
    organization = ""
    country = ""
    created_date = ""
    updated_date = ""
    expiry_date = ""
    name_servers: list[str] = []
    netblock = ""
    cidr = ""
    abuse_email = ""
    statuses: list[str] = []

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("%", "#")) or ":" not in stripped:
            continue
        key_raw, val_raw = stripped.split(":", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()
        if not val:
            continue
        if key in ("registrar", "registrar name") and not registrar:
            registrar = val
        elif key in ("registrant name", "registrant") and not registrant:
            registrant = val
        elif (
            key
            in (
                "registrant organization",
                "orgname",
                "org-name",
                "organization",
                "descr",
            )
            and not organization
        ):
            organization = val
        elif key == "country" and not country:
            country = val
        elif key in ("creation date", "created", "regdate") and not created_date:
            created_date = val
        elif (
            key in ("updated date", "last updated", "updated", "changed")
            and not updated_date
        ):
            updated_date = val
        elif (
            key
            in (
                "registry expiry date",
                "registrar registration expiration date",
                "expiry date",
                "expires",
            )
            and not expiry_date
        ):
            expiry_date = val
        elif key in ("name server", "nserver"):
            ns_clean = val.split()[0].lower().rstrip(".")
            if ns_clean not in name_servers:
                name_servers.append(ns_clean)
        elif key in ("netrange", "inetnum") and not netblock:
            netblock = val
        elif key == "cidr" and not cidr:
            cidr = val
        elif (
            key in ("registrar abuse contact email", "orgabuseemail", "e-mail")
            and not abuse_email
        ):
            abuse_email = val
        elif key in ("domain status", "status"):
            status_token = val.split()[0]
            if status_token not in statuses:
                statuses.append(status_token)

    return WhoisResult(
        query=query,
        normalized_target=normalized_target,
        target_type=target_type,
        whois_server=whois_server,
        raw_text=raw_text,
        registrar=registrar,
        registrant=registrant,
        organization=organization,
        country=country,
        created_date=created_date,
        updated_date=updated_date,
        expiry_date=expiry_date,
        name_servers=name_servers,
        netblock=netblock,
        cidr=cidr,
        abuse_email=abuse_email,
        status=statuses,
        source=source,
    )


def _extract_whois_referral(raw_text: str) -> str:
    for line in raw_text.splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        for prefix in ("refer:", "registrar whois server:", "whois:"):
            if lowered.startswith(prefix):
                candidate = stripped[len(prefix) :].strip()
                if candidate and " " not in candidate:
                    return candidate
    return ""


def _tcp43_exchange(query: str, host: str, port: int, timeout: float) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.sendall((query + "\r\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
        except PermissionError as exc:
            raise ToolkitExecutionError(
                f"Permission denied connecting to WHOIS {host}:{port}: {exc}",
                reason="permission_denied",
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise ToolkitExecutionError(
                f"WHOIS query to {host}:{port} timed out after {timeout}s",
                reason="timeout",
            ) from exc
        except OSError as exc:
            raise ToolkitExecutionError(
                f"Network unreachable for WHOIS '{host}:{port}': {exc}",
                reason="network_unreachable",
            ) from exc


def whois_tcp_query(
    query: str,
    server: str,
    *,
    port: int = 43,
    timeout: float = 5.0,
    follow_referrals: bool = True,
) -> tuple[str, str]:
    """ส่งคำขอ WHOIS ผ่าน TCP พอร์ต 43 และติดตาม referral อัตโนมัติ"""
    host, eff_port = _split_host_port(server, port)
    raw_text = _tcp43_exchange(query, host, eff_port, timeout)
    used_server = f"{host}:{eff_port}" if eff_port != 43 else host
    if follow_referrals:
        referral = _extract_whois_referral(raw_text)
        if referral and referral.lower() != host.lower():
            try:
                ref_host, ref_port = _split_host_port(referral, 43)
                ref_text = _tcp43_exchange(query, ref_host, ref_port, timeout)
                if ref_text.strip():
                    return ref_text, referral
            except (ToolkitExecutionError, ToolkitValidationError):
                pass
    return raw_text, used_server


def lookup_whois(
    raw_query: str,
    *,
    whois_server: str = "",
    timeout: float = 5.0,
) -> WhoisResult:
    """ค้นหา WHOIS ข้ามระบบปฏิบัติการ (TCP/43 หรือ whois CLI)"""
    parsed = parse_target(raw_query)
    normalized = parsed.ip or parsed.domain or parsed.host
    server_spec = whois_server.strip()
    eff_server = server_spec or select_whois_server(normalized, parsed.kind)
    host_only, port_num = _split_host_port(eff_server, 43)

    if port_num != 43 or host_only in ("127.0.0.1", "localhost", "::1"):
        raw_text, used_server = whois_tcp_query(
            normalized, eff_server, timeout=timeout, follow_referrals=True
        )
        return parse_whois_text(
            raw_text,
            query=raw_query,
            normalized_target=normalized,
            target_type=parsed.kind,
            whois_server=used_server,
            source="tcp43",
        )

    whois_bin = shutil.which("whois")
    if whois_bin:
        cmd = [whois_bin]
        if server_spec:
            cmd.extend(["-h", host_only])
        cmd.append(normalized)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return parse_whois_text(
                    proc.stdout,
                    query=raw_query,
                    normalized_target=normalized,
                    target_type=parsed.kind,
                    whois_server=eff_server,
                    source="whois-cli",
                )
        except subprocess.TimeoutExpired as exc:
            raise ToolkitExecutionError(
                f"WHOIS query for '{normalized}' timed out after {timeout}s",
                reason="timeout",
            ) from exc
        except OSError:
            pass

    raw_text, used_server = whois_tcp_query(
        normalized, eff_server, timeout=timeout, follow_referrals=True
    )
    return parse_whois_text(
        raw_text,
        query=raw_query,
        normalized_target=normalized,
        target_type=parsed.kind,
        whois_server=used_server,
        source="tcp43",
    )
