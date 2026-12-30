#!/usr/bin/env python3
"""
NE_Scan Toolkit — Cross-OS Network & System Utility Helpers
============================================================
ตัวช่วยข้ามระบบปฏิบัติการ (macOS / Linux / Windows) สำหรับ Ping (RTT/Jitter),
Traceroute, ARP, Network Interface, TCP Sockets, CPU/Memory, Wake-on-LAN และ Cisco Type-7
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Any

from ne_toolkit.models import ToolkitExecutionError, ToolkitValidationError, validate_port


CISCO_TYPE7_KEY = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"


@dataclass(frozen=True)
class PingReply:
    """ผลตอบกลับ Echo ของแพ็กเก็ต Ping หนึ่งรายการ"""

    seq: int
    bytes_len: int
    ttl: int | None
    time_ms: float
    from_ip: str = ""


@dataclass(frozen=True)
class PingResult:
    """ผลสรุป Ping รวมค่า min/avg/max/stddev และ Jitter (ms)"""

    target: str
    resolved_ip: str
    transmitted: int
    received: int
    packet_loss_pct: float
    min_ms: float | None
    avg_ms: float | None
    max_ms: float | None
    stddev_ms: float | None
    jitter_ms: float | None
    replies: list[PingReply] = field(default_factory=list)
    raw_output: str = ""
    source: str = "ping"


@dataclass(frozen=True)
class TraceHop:
    """ข้อมูลแต่ละฮอปของ Traceroute"""

    hop: int
    ip: str
    hostname: str
    rtts_ms: list[float]
    avg_ms: float | None
    loss_pct: float
    timeout_count: int = 0


@dataclass(frozen=True)
class TraceRouteResult:
    """ผลสรุป Traceroute"""

    target: str
    resolved_ip: str
    max_hops: int
    hops: list[TraceHop]
    reached: bool
    raw_output: str = ""
    source: str = "traceroute"


@dataclass(frozen=True)
class ArpEntry:
    """รายการตาราง ARP (IP <-> MAC)"""

    ip: str
    mac: str
    interface: str
    entry_type: str
    incomplete: bool = False


@dataclass(frozen=True)
class InterfaceInfo:
    """ข้อมูลและตัวนับปริมาณทราฟฟิกของ Network Interface"""

    name: str
    mtu: int | None
    mac: str
    ipv4: str
    netmask: str
    ipv6: str
    status: str
    flags: list[str] = field(default_factory=list)
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    rx_errors: int = 0
    tx_errors: int = 0


@dataclass(frozen=True)
class TcpSocketEntry:
    """รายการซ็อกเก็ต TCP ที่กำลังเปิดใช้งาน"""

    protocol: str
    local_addr: str
    local_port: int | None
    remote_addr: str
    remote_port: int | None
    state: str
    pid: int | None = None
    process: str = ""


@dataclass(frozen=True)
class WolResult:
    """ผลลัพธ์การส่งแพ็กเก็ต Wake-on-LAN"""

    mac: str
    broadcast_ip: str
    port: int
    packets_sent: int
    packet_size: int


def _find_binary(name: str, extra_paths: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in extra_paths:
        if Path(candidate).is_file():
            return candidate
    return None


def _run_cmd(
    argv: list[str], *, timeout: float = 5.0
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolkitExecutionError(
            f"Command '{argv[0]}' timed out after {timeout}s", reason="timeout"
        ) from exc
    except PermissionError as exc:
        raise ToolkitExecutionError(
            f"Permission denied running '{argv[0]}': {exc}", reason="permission_denied"
        ) from exc
    except OSError as exc:
        raise ToolkitExecutionError(
            f"Failed executing '{argv[0]}': {exc}", reason="execution_failed"
        ) from exc


# ---------------------------------------------------------------------------
# Cross-OS Ping & Traceroute
# ---------------------------------------------------------------------------

_PING_UNIX_HDR_RE = re.compile(r"^PING\s+(\S+)\s+\(([^)]+)\)", re.IGNORECASE)
_PING_WIN_HDR_RE = re.compile(
    r"^Pinging\s+(\S+)(?:\s+\[([^\]]+)\])?", re.IGNORECASE
)
_PING_UNIX_REPLY_RE = re.compile(
    r"(\d+)\s+bytes\s+from\s+(?:[^\s:(]+\s+\(([^)]+)\)|([^\s,:]+))[:,]?\s+icmp_seq=(\d+)\s+(?:(?:ttl|hlim)=(\d+)\s+)?time=([0-9.]+)\s*ms",
    re.IGNORECASE,
)
_PING_WIN_REPLY_RE = re.compile(
    r"Reply\s+from\s+([^\s:]+):\s+bytes=(\d+)\s+time(?:=|<)([0-9.]+)ms(?:\s+TTL=(\d+))?",
    re.IGNORECASE,
)
_PING_UNIX_STATS_RE = re.compile(
    r"(\d+)\s+packets?\s+transmitted,\s+(\d+)\s+(?:packets?\s+)?received.*?([0-9.]+)%\s+packet\s+loss",
    re.IGNORECASE,
)
_PING_WIN_STATS_RE = re.compile(
    r"Packets:\s+Sent\s*=\s*(\d+),\s+Received\s*=\s*(\d+),\s+Lost\s*=\s*\d+\s*\(([0-9.]+)%\s+loss\)",
    re.IGNORECASE,
)
_PING_UNIX_RTT_RE = re.compile(
    r"(?:round-trip|rtt)\s+min/avg/max/(?:stddev|std-dev|mdev)\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms",
    re.IGNORECASE,
)
_PING_WIN_RTT_RE = re.compile(
    r"Minimum\s*=\s*([0-9.]+)ms,\s+Maximum\s*=\s*([0-9.]+)ms,\s+Average\s*=\s*([0-9.]+)ms",
    re.IGNORECASE,
)


def parse_ping_output(output: str, target: str = "") -> PingResult:
    """แปลงผลลัพธ์ Ping จาก macOS, Linux และ Windows พร้อมคำนวณ Jitter"""
    resolved_ip = ""
    replies: list[PingReply] = []
    transmitted = 0
    received = 0
    loss_pct = 0.0
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    stddev_ms: float | None = None

    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        m_uhdr = _PING_UNIX_HDR_RE.match(s)
        if m_uhdr:
            target = target or m_uhdr.group(1)
            resolved_ip = m_uhdr.group(2)
            continue
        m_whdr = _PING_WIN_HDR_RE.match(s)
        if m_whdr:
            target = target or m_whdr.group(1)
            resolved_ip = m_whdr.group(2) or m_whdr.group(1)
            continue
        m_urep = _PING_UNIX_REPLY_RE.search(s)
        if m_urep:
            from_addr = m_urep.group(2) or m_urep.group(3) or ""
            replies.append(
                PingReply(
                    seq=int(m_urep.group(4)),
                    bytes_len=int(m_urep.group(1)),
                    ttl=int(m_urep.group(5)) if m_urep.group(5) else None,
                    time_ms=float(m_urep.group(6)),
                    from_ip=from_addr,
                )
            )
            continue
        m_wrep = _PING_WIN_REPLY_RE.search(s)
        if m_wrep:
            replies.append(
                PingReply(
                    seq=len(replies) + 1,
                    bytes_len=int(m_wrep.group(2)),
                    ttl=int(m_wrep.group(4)) if m_wrep.group(4) else None,
                    time_ms=float(m_wrep.group(3)),
                    from_ip=m_wrep.group(1),
                )
            )
            continue
        m_ustat = _PING_UNIX_STATS_RE.search(s)
        if m_ustat:
            transmitted = int(m_ustat.group(1))
            received = int(m_ustat.group(2))
            loss_pct = float(m_ustat.group(3))
            continue
        m_wstat = _PING_WIN_STATS_RE.search(s)
        if m_wstat:
            transmitted = int(m_wstat.group(1))
            received = int(m_wstat.group(2))
            loss_pct = float(m_wstat.group(3))
            continue
        m_urtt = _PING_UNIX_RTT_RE.search(s)
        if m_urtt:
            min_ms = float(m_urtt.group(1))
            avg_ms = float(m_urtt.group(2))
            max_ms = float(m_urtt.group(3))
            stddev_ms = float(m_urtt.group(4))
            continue
        m_wrtt = _PING_WIN_RTT_RE.search(s)
        if m_wrtt:
            min_ms = float(m_wrtt.group(1))
            max_ms = float(m_wrtt.group(2))
            avg_ms = float(m_wrtt.group(3))

    if transmitted == 0 and replies:
        transmitted = len(replies)
        received = len(replies)
        loss_pct = 0.0

    rtts = [r.time_ms for r in replies]
    if rtts and min_ms is None:
        min_ms = min(rtts)
        max_ms = max(rtts)
        avg_ms = round(sum(rtts) / len(rtts), 3)
    if len(rtts) >= 2:
        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter_ms: float | None = round(sum(diffs) / len(diffs), 3)
    elif len(rtts) == 1:
        jitter_ms = 0.0
    else:
        jitter_ms = None

    return PingResult(
        target=target,
        resolved_ip=resolved_ip or target,
        transmitted=transmitted,
        received=received,
        packet_loss_pct=loss_pct,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        stddev_ms=stddev_ms,
        jitter_ms=jitter_ms,
        replies=replies,
        raw_output=output,
        source="ping",
    )


def _build_ping_command(
    binary: str,
    target: str,
    *,
    platform_name: str,
    count: int,
    interval_sec: float,
    packet_size: int,
    timeout_sec: float,
    ttl: int,
) -> list[str]:
    eff_count = max(1, int(count))
    eff_size = max(8, int(packet_size))
    eff_ttl = max(1, min(255, int(ttl)))
    if platform_name.startswith("win"):
        wait_ms = max(100, int(round(float(timeout_sec) * 1000)))
        return [
            binary,
            "-n",
            str(eff_count),
            "-l",
            str(eff_size),
            "-i",
            str(eff_ttl),
            "-w",
            str(wait_ms),
            target,
        ]
    if platform_name.startswith("linux"):
        wait_s = max(1, int(round(float(timeout_sec))))
        return [
            binary,
            "-c",
            str(eff_count),
            "-i",
            f"{max(0.2, float(interval_sec)):.2f}",
            "-s",
            str(eff_size),
            "-t",
            str(eff_ttl),
            "-W",
            str(wait_s),
            target,
        ]
    wait_ms = max(1, int(round(float(timeout_sec) * 1000)))
    return [
        binary,
        "-c",
        str(eff_count),
        "-i",
        f"{max(0.05, float(interval_sec)):.3f}",
        "-s",
        str(eff_size),
        "-m",
        str(eff_ttl),
        "-W",
        str(wait_ms),
        target,
    ]


def ping_host(
    target: str,
    *,
    count: int = 4,
    interval_sec: float = 0.2,
    packet_size: int = 56,
    timeout_sec: float = 1.0,
    ttl: int = 64,
) -> PingResult:
    """ทดสอบ Ping ไปยังเป้าหมายข้ามระบบปฏิบัติการและคำนวณ RTT / Jitter"""
    cleaned = str(target).strip()
    if not cleaned:
        raise ToolkitValidationError("Target must not be empty.", param_name="target")

    binary = _find_binary("ping", ("/sbin/ping", "/bin/ping"))
    if not binary:
        raise ToolkitExecutionError("Ping command not found.", reason="missing_binary")

    cmd = _build_ping_command(
        binary,
        cleaned,
        platform_name=sys.platform,
        count=count,
        interval_sec=interval_sec,
        packet_size=packet_size,
        timeout_sec=timeout_sec,
        ttl=ttl,
    )
    total_timeout = max(
        2.5, int(count) * (float(interval_sec) + float(timeout_sec)) + 2.0
    )
    res = _run_cmd(cmd, timeout=total_timeout)
    parsed = parse_ping_output(res.stdout, target=cleaned)
    if res.returncode != 0 and parsed.transmitted == 0 and not parsed.replies:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit {res.returncode}"
        raise ToolkitExecutionError(
            f"Ping failed for '{cleaned}': {detail}", reason="network_unreachable"
        )
    return parsed


_TRACE_UNIX_HDR_RE = re.compile(
    r"^traceroute\s+to\s+(\S+)\s+\(([^)]+)\),\s+(\d+)\s+hops\s+max", re.IGNORECASE
)
_TRACE_WIN_HDR_RE = re.compile(
    r"^Tracing\s+route\s+to\s+(\S+)(?:\s+\[([^\]]+)\])?\s+over\s+a\s+maximum\s+of\s+(\d+)\s+hops",
    re.IGNORECASE,
)
_TRACE_HOP_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_TRACE_IP_PAREN_RE = re.compile(r"\(([0-9a-fA-F:.]+)\)|\[([0-9a-fA-F:.]+)\]")


def parse_traceroute_output(
    output: str,
    target: str = "",
    probes_per_hop: int = 3,
) -> TraceRouteResult:
    """แปลงผลลัพธ์ traceroute / tracert ของ macOS, Linux และ Windows"""
    resolved_ip = ""
    max_hops = 30
    hops: list[TraceHop] = []

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m_uhdr = _TRACE_UNIX_HDR_RE.match(stripped)
        if m_uhdr:
            target = target or m_uhdr.group(1)
            resolved_ip = m_uhdr.group(2)
            max_hops = int(m_uhdr.group(3))
            continue
        m_whdr = _TRACE_WIN_HDR_RE.match(stripped)
        if m_whdr:
            target = target or m_whdr.group(1)
            resolved_ip = m_whdr.group(2) or m_whdr.group(1)
            max_hops = int(m_whdr.group(3))
            continue
        m_hop = _TRACE_HOP_RE.match(line)
        if not m_hop:
            continue
        hop_num = int(m_hop.group(1))
        rest = m_hop.group(2).strip()
        tokens = rest.split()
        rtts: list[float] = []
        timeouts = 0
        hop_ip = ""
        hop_host = ""

        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "*":
                timeouts += 1
                idx += 1
                continue
            if idx + 1 < len(tokens) and tokens[idx + 1].lower() == "ms":
                val_tok = tok.lstrip("<")
                try:
                    rtts.append(float(val_tok))
                    idx += 2
                    continue
                except ValueError:
                    pass
            m_paren = _TRACE_IP_PAREN_RE.match(tok)
            if m_paren:
                found_ip = m_paren.group(1) or m_paren.group(2) or ""
                if not hop_ip and found_ip:
                    hop_ip = found_ip
                idx += 1
                continue
            try:
                ipaddress.ip_address(tok)
                if not hop_ip:
                    hop_ip = tok
                    if not hop_host:
                        hop_host = tok
                idx += 1
                continue
            except ValueError:
                pass
            if not hop_host and tok.lower() not in ("ms", "request", "timed", "out."):
                hop_host = tok
            idx += 1

        total_probes = max(
            len(rtts) + timeouts,
            probes_per_hop if timeouts and not rtts else len(rtts) + timeouts,
        )
        loss_pct = (
            round((timeouts / total_probes) * 100.0, 2) if total_probes > 0 else 0.0
        )
        avg_ms = round(sum(rtts) / len(rtts), 3) if rtts else None
        hops.append(
            TraceHop(
                hop=hop_num,
                ip=hop_ip or "*",
                hostname=hop_host or hop_ip or "*",
                rtts_ms=rtts,
                avg_ms=avg_ms,
                loss_pct=loss_pct,
                timeout_count=timeouts,
            )
        )

    reached = bool(hops and resolved_ip and hops[-1].ip == resolved_ip)
    return TraceRouteResult(
        target=target,
        resolved_ip=resolved_ip or target,
        max_hops=max_hops,
        hops=hops,
        reached=reached,
        raw_output=output,
        source="traceroute",
    )


def _build_traceroute_command(
    binary: str,
    target: str,
    *,
    platform_name: str,
    max_hops: int,
    probes: int,
    timeout_sec: float,
    protocol: str,
    numeric: bool,
) -> list[str]:
    eff_hops = max(1, min(64, int(max_hops)))
    if platform_name.startswith("win"):
        wait_ms = max(200, int(round(float(timeout_sec) * 1000)))
        cmd = [binary, "-h", str(eff_hops), "-w", str(wait_ms)]
        if numeric:
            cmd.append("-d")
        cmd.append(target)
        return cmd

    cmd = [
        binary,
        "-m",
        str(eff_hops),
        "-q",
        str(max(1, int(probes))),
        "-w",
        str(max(1, int(round(float(timeout_sec))))),
    ]
    if numeric:
        cmd.append("-n")
    proto = protocol.strip().lower()
    if platform_name == "darwin" and proto in ("icmp", "udp", "tcp"):
        cmd.extend(["-P", proto])
    elif platform_name.startswith("linux") and proto == "icmp":
        cmd.append("-I")
    cmd.append(target)
    return cmd


def traceroute_host(
    target: str,
    *,
    max_hops: int = 30,
    probes: int = 3,
    timeout_sec: float = 2.0,
    protocol: str = "icmp",
    numeric: bool = False,
) -> TraceRouteResult:
    """ติดตามเส้นทางเครือข่ายข้ามระบบปฏิบัติการ (traceroute / tracert)"""
    cleaned = str(target).strip()
    if not cleaned:
        raise ToolkitValidationError("Target must not be empty.", param_name="target")

    if sys.platform.startswith("win"):
        binary = _find_binary("tracert") or _find_binary("traceroute")
    else:
        binary = _find_binary(
            "traceroute", ("/usr/sbin/traceroute", "/usr/bin/traceroute")
        )
    if not binary:
        raise ToolkitExecutionError(
            "Traceroute command not found.", reason="missing_binary"
        )

    cmd = _build_traceroute_command(
        binary,
        cleaned,
        platform_name=sys.platform,
        max_hops=max_hops,
        probes=probes,
        timeout_sec=timeout_sec,
        protocol=protocol,
        numeric=numeric,
    )
    total_timeout = max(5.0, int(max_hops) * int(probes) * float(timeout_sec) + 2.0)
    res = _run_cmd(cmd, timeout=total_timeout)
    parsed = parse_traceroute_output(res.stdout, target=cleaned, probes_per_hop=probes)
    if (
        res.returncode != 0
        and not parsed.hops
        and sys.platform.startswith("linux")
        and "-I" in cmd
    ):
        udp_cmd = [tok for tok in cmd if tok != "-I"]
        res = _run_cmd(udp_cmd, timeout=total_timeout)
        parsed = parse_traceroute_output(res.stdout, target=cleaned, probes_per_hop=probes)
    if res.returncode != 0 and not parsed.hops:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit {res.returncode}"
        raise ToolkitExecutionError(
            f"Traceroute failed for '{cleaned}': {detail}",
            reason="network_unreachable",
        )
    return parsed


# ---------------------------------------------------------------------------
# MAC & Wake-on-LAN & Cisco Type-7
# ---------------------------------------------------------------------------


def parse_mac_address(mac: str) -> bytes:
    """แปลง MAC address เป็น 6 ไบต์"""
    if not isinstance(mac, str) or not mac.strip():
        raise ToolkitValidationError("Invalid MAC address: ''.", param_name="mac")
    cleaned = mac.strip()
    if ":" in cleaned and len(cleaned.split(":")) == 6:
        parts = cleaned.split(":")
        if all(1 <= len(p) <= 2 for p in parts):
            try:
                return bytes(int(p, 16) for p in parts)
            except ValueError as exc:
                raise ToolkitValidationError(
                    f"Invalid MAC address: '{mac}'.", param_name="mac"
                ) from exc
    hex_only = re.sub(r"[:\-.]", "", cleaned)
    if len(hex_only) != 12 or not re.fullmatch(r"[0-9a-fA-F]{12}", hex_only):
        raise ToolkitValidationError(
            f"Invalid MAC address: '{mac}'.", param_name="mac"
        )
    return bytes.fromhex(hex_only)


def format_mac(mac_bytes: bytes, sep: str = ":") -> str:
    """จัดรูปแบบ MAC 6 ไบต์เป็นสตริง"""
    if len(mac_bytes) != 6:
        raise ToolkitValidationError("MAC address must be 6 bytes.", param_name="mac")
    return sep.join(f"{b:02x}" for b in mac_bytes)


def normalize_mac(mac: str) -> str:
    """ปรับรูป MAC address เป็นตัวพิมพ์เล็กคั่นด้วยโคลอน (aa:bb:cc:dd:ee:ff)"""
    return format_mac(parse_mac_address(mac), sep=":")


def build_wol_magic_packet(mac: str) -> bytes:
    """สร้าง Wake-on-LAN Magic Packet (102 ไบต์: 6xFF + 16xMAC)"""
    return (b"\xff" * 6) + (parse_mac_address(mac) * 16)


def send_wake_on_lan(
    mac: str,
    *,
    broadcast_ip: str = "255.255.255.255",
    port: int = 9,
    repeat: int = 1,
) -> WolResult:
    """ส่งแพ็กเก็ต Wake-on-LAN UDP Broadcast"""
    validate_port(port)
    try:
        bcast = str(ipaddress.IPv4Address(broadcast_ip.strip()))
    except ValueError as exc:
        raise ToolkitValidationError(
            f"Invalid IP address: '{broadcast_ip}'.", param_name="broadcast_ip"
        ) from exc
    count = max(1, int(repeat))
    packet = build_wol_magic_packet(mac)
    norm_mac = normalize_mac(mac)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            for _ in range(count):
                sock.sendto(packet, (bcast, int(port)))
        except PermissionError as exc:
            raise ToolkitExecutionError(
                f"Permission denied sending WoL to {bcast}:{port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            raise ToolkitExecutionError(
                f"Failed sending WoL to {bcast}:{port}: {exc}",
                reason="network_unreachable",
            ) from exc

    return WolResult(
        mac=norm_mac,
        broadcast_ip=bcast,
        port=int(port),
        packets_sent=count,
        packet_size=len(packet),
    )


def decrypt_cisco_type7(encrypted: str) -> str:
    """ถอดรหัสผ่าน Cisco IOS Type-7 ด้วยตาราง Vigenere 53 ตัวอักษร"""
    if not isinstance(encrypted, str):
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 encrypted password.", param_name="encrypted"
        )
    cleaned = encrypted.strip()
    if len(cleaned) < 4 or len(cleaned) % 2 != 0:
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 encrypted password.", param_name="encrypted"
        )
    salt_str = cleaned[:2]
    if not salt_str.isdigit():
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 encrypted password.", param_name="encrypted"
        )
    salt = int(salt_str, 10)
    if not (0 <= salt < len(CISCO_TYPE7_KEY)):
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 encrypted password.", param_name="encrypted"
        )
    hex_body = cleaned[2:]
    if not re.fullmatch(r"[0-9a-fA-F]+", hex_body):
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 encrypted password.", param_name="encrypted"
        )
    chars: list[str] = []
    key_len = len(CISCO_TYPE7_KEY)
    idx = salt
    for i in range(0, len(hex_body), 2):
        byte_val = int(hex_body[i : i + 2], 16)
        chars.append(chr(byte_val ^ ord(CISCO_TYPE7_KEY[idx % key_len])))
        idx += 1
    return "".join(chars)


def encrypt_cisco_type7(plaintext: str, salt: int = 2) -> str:
    """เข้ารหัสข้อความเป็นรูปแบบ Cisco Type-7 (สำหรับทดสอบหรือสร้างตัวอย่าง)"""
    if not isinstance(plaintext, str) or not plaintext:
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 plaintext.", param_name="plaintext"
        )
    if (
        isinstance(salt, bool)
        or not isinstance(salt, int)
        or not (0 <= salt < len(CISCO_TYPE7_KEY))
    ):
        raise ToolkitValidationError(
            "Invalid Cisco Type-7 salt (must be 0..52).", param_name="salt"
        )
    key_len = len(CISCO_TYPE7_KEY)
    out = [f"{salt:02d}"]
    idx = salt
    for ch in plaintext:
        enc_byte = ord(ch) ^ ord(CISCO_TYPE7_KEY[idx % key_len])
        out.append(f"{enc_byte:02X}")
        idx += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Cross-OS ARP, Interfaces, TCP Sockets & Host CPU/Memory
# ---------------------------------------------------------------------------

_ARP_UNIX_RE = re.compile(
    r"^\S+\s+\(([^)]+)\)\s+at\s+(\(incomplete\)|[0-9a-fA-F:]+)\s+on\s+(\S+)(?:\s+(.*))?$"
)
_ARP_WIN_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F\-]{17})\s+(\S+)$"
)


def parse_arp_output(output: str) -> list[ArpEntry]:
    """แปลงตาราง ARP จาก macOS/BSD, Windows (arp -a) หรือ Linux (ip neigh)"""
    entries: list[ArpEntry] = []
    current_iface = ""
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("interface:"):
            parts = s.split()
            current_iface = parts[1] if len(parts) >= 2 else ""
            continue
        m_unix = _ARP_UNIX_RE.match(s)
        if m_unix:
            ip_str = m_unix.group(1)
            raw_mac = m_unix.group(2)
            iface = m_unix.group(3)
            rest = (m_unix.group(4) or "").lower()
            incomplete = raw_mac == "(incomplete)"
            mac_str = "" if incomplete else normalize_mac(raw_mac)
            entry_type = (
                "static"
                if "permanent" in rest
                else ("incomplete" if incomplete else "dynamic")
            )
            entries.append(
                ArpEntry(
                    ip=ip_str,
                    mac=mac_str,
                    interface=iface,
                    entry_type=entry_type,
                    incomplete=incomplete,
                )
            )
            continue
        m_win = _ARP_WIN_RE.match(s)
        if m_win:
            entries.append(
                ArpEntry(
                    ip=m_win.group(1),
                    mac=normalize_mac(m_win.group(2)),
                    interface=current_iface,
                    entry_type=m_win.group(3).lower(),
                    incomplete=False,
                )
            )
            continue
        if " lladdr " in s and " dev " in s:
            toks = s.split()
            ip_str = toks[0]
            iface = toks[toks.index("dev") + 1] if "dev" in toks else ""
            raw_mac = toks[toks.index("lladdr") + 1] if "lladdr" in toks else ""
            state = toks[-1].lower() if toks else "dynamic"
            if raw_mac:
                entries.append(
                    ArpEntry(
                        ip=ip_str,
                        mac=normalize_mac(raw_mac),
                        interface=iface,
                        entry_type="static" if "permanent" in state else "dynamic",
                        incomplete=False,
                    )
                )
    return entries


def get_arp_table() -> list[ArpEntry]:
    """อ่านตาราง ARP ของเครื่องปัจจุบันข้ามระบบปฏิบัติการ"""
    if sys.platform.startswith("linux"):
        proc_arp = Path("/proc/net/arp")
        if proc_arp.is_file():
            entries: list[ArpEntry] = []
            lines = proc_arp.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 6:
                    mac_raw = parts[3]
                    incomplete = mac_raw == "00:00:00:00:00:00"
                    entries.append(
                        ArpEntry(
                            ip=parts[0],
                            mac="" if incomplete else normalize_mac(mac_raw),
                            interface=parts[5],
                            entry_type="incomplete" if incomplete else "dynamic",
                            incomplete=incomplete,
                        )
                    )
            return entries
        ip_bin = _find_binary("ip", ("/sbin/ip", "/usr/sbin/ip"))
        if ip_bin:
            res = _run_cmd([ip_bin, "neigh", "show"], timeout=3.0)
            if res.returncode == 0:
                return parse_arp_output(res.stdout)

    arp_bin = _find_binary("arp", ("/usr/sbin/arp", "/sbin/arp"))
    if not arp_bin:
        raise ToolkitExecutionError("ARP command not found.", reason="missing_binary")
    argv = [arp_bin, "-a"] if sys.platform.startswith("win") else [arp_bin, "-an"]
    res = _run_cmd(argv, timeout=3.0)
    return parse_arp_output(res.stdout)


def _hex_netmask_to_dotted(raw_mask: str) -> str:
    cleaned = raw_mask.strip().lower()
    if cleaned.startswith("0x") and len(cleaned) == 10:
        try:
            return str(ipaddress.IPv4Address(int(cleaned, 16)))
        except ValueError:
            return raw_mask
    return raw_mask


_IFACE_HDR_RE = re.compile(
    r"^([A-Za-z0-9_.:-]+):\s+flags=\d+<([^>]*)>\s+mtu\s+(\d+)"
)


def parse_ifconfig_output(output: str) -> list[InterfaceInfo]:
    """แปลงเอาต์พุตจาก ifconfig -a (macOS / Linux / BSD)"""
    interfaces: list[InterfaceInfo] = []
    current: dict[str, Any] | None = None

    def _flush() -> None:
        if current is None:
            return
        interfaces.append(
            InterfaceInfo(
                name=current["name"],
                mtu=current["mtu"],
                mac=current["mac"],
                ipv4=current["ipv4"],
                netmask=current["netmask"],
                ipv6=current["ipv6"],
                status=current["status"],
                flags=current["flags"],
            )
        )

    for line in output.splitlines():
        m_hdr = _IFACE_HDR_RE.match(line)
        if m_hdr:
            _flush()
            flags_list = [f for f in m_hdr.group(2).split(",") if f]
            current = {
                "name": m_hdr.group(1),
                "mtu": int(m_hdr.group(3)),
                "flags": flags_list,
                "mac": "",
                "ipv4": "",
                "netmask": "",
                "ipv6": "",
                "status": "active" if "UP" in flags_list else "inactive",
            }
            continue
        if current is None:
            continue
        s = line.strip()
        if s.startswith("ether "):
            parts = s.split()
            if len(parts) >= 2:
                current["mac"] = normalize_mac(parts[1])
        elif s.startswith("inet "):
            parts = s.split()
            if len(parts) >= 2 and not current["ipv4"]:
                current["ipv4"] = parts[1]
            if "netmask" in parts:
                idx = parts.index("netmask")
                if idx + 1 < len(parts) and not current["netmask"]:
                    current["netmask"] = _hex_netmask_to_dotted(parts[idx + 1])
        elif s.startswith("inet6 "):
            parts = s.split()
            if len(parts) >= 2 and not current["ipv6"]:
                current["ipv6"] = parts[1].split("%", 1)[0]
        elif s.startswith("status:"):
            current["status"] = s.split(":", 1)[1].strip()

    _flush()
    return interfaces


def parse_netstat_interfaces(output: str) -> dict[str, dict[str, int]]:
    """แปลงสถิติ Interface จาก netstat -ibn"""
    stats: dict[str, dict[str, int]] = {}
    for line in output.splitlines():
        s = line.strip()
        if not s or s.startswith("Name "):
            continue
        parts = s.split()
        if len(parts) < 10:
            continue
        name = parts[0]
        if not parts[2].startswith("<Link#"):
            continue
        nums: list[int] = []
        for token in reversed(parts[3:]):
            if token.isdigit():
                nums.append(int(token))
            elif token == "-":
                nums.append(0)
            else:
                break
        nums.reverse()
        if len(nums) < 6:
            continue
        rx_pkts, rx_errs, rx_bytes, tx_pkts, tx_errs, tx_bytes = nums[:6]
        stats[name] = {
            "rx_packets": rx_pkts,
            "rx_errors": rx_errs,
            "rx_bytes": rx_bytes,
            "tx_packets": tx_pkts,
            "tx_errors": tx_errs,
            "tx_bytes": tx_bytes,
        }
    return stats


def _parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name_part, rest = line.split(":", 1)
        cols = rest.split()
        if len(cols) >= 11:
            stats[name_part.strip()] = {
                "rx_bytes": int(cols[0]),
                "rx_packets": int(cols[1]),
                "rx_errors": int(cols[2]),
                "tx_bytes": int(cols[8]),
                "tx_packets": int(cols[9]),
                "tx_errors": int(cols[10]),
            }
    return stats


def parse_windows_ipconfig(output: str) -> list[InterfaceInfo]:
    """แปลงผลลัพธ์ ipconfig /all ของ Windows"""
    interfaces: list[InterfaceInfo] = []
    cur: dict[str, Any] | None = None

    def _flush() -> None:
        if cur is None:
            return
        interfaces.append(
            InterfaceInfo(
                name=cur["name"],
                mtu=None,
                mac=cur["mac"],
                ipv4=cur["ipv4"],
                netmask=cur["netmask"],
                ipv6=cur["ipv6"],
                status="active" if (cur["ipv4"] or cur["ipv6"]) else "inactive",
                flags=["UP"] if (cur["ipv4"] or cur["ipv6"]) else [],
            )
        )

    for raw in output.splitlines():
        if raw and not raw[0].isspace() and raw.rstrip().endswith(":"):
            _flush()
            cur = {
                "name": raw.rstrip().rstrip(":").strip(),
                "mac": "",
                "ipv4": "",
                "netmask": "",
                "ipv6": "",
            }
            continue
        if cur is None or ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        key_l = k.strip().lower()
        val = v.strip()
        if "physical address" in key_l and val:
            try:
                cur["mac"] = normalize_mac(val)
            except ToolkitValidationError:
                pass
        elif "ipv4 address" in key_l and not cur["ipv4"]:
            cur["ipv4"] = val.split("(", 1)[0].strip()
        elif "subnet mask" in key_l and not cur["netmask"]:
            cur["netmask"] = val
        elif "ipv6 address" in key_l and not cur["ipv6"]:
            cur["ipv6"] = val.split("(", 1)[0].split("%", 1)[0].strip()
    _flush()
    return interfaces


def parse_linux_ip_output(link_output: str, addr_output: str) -> list[InterfaceInfo]:
    """แปลงผลลัพธ์จาก `ip -o link show` และ `ip -o addr show` บน Linux"""
    iface_map: dict[str, dict[str, Any]] = {}
    for line in link_output.splitlines():
        s = line.strip()
        if not s or ":" not in s:
            continue
        parts = s.split(":", 2)
        if len(parts) < 3:
            continue
        name = parts[1].strip().split("@", 1)[0]
        rest = parts[2]
        flags_m = re.search(r"<([^>]*)>", rest)
        flags = [f for f in flags_m.group(1).split(",") if f] if flags_m else []
        mtu_m = re.search(r"\bmtu\s+(\d+)", rest)
        mac_m = re.search(r"\blink/\S+\s+([0-9a-fA-F:]{17})", rest)
        mac_val = ""
        if mac_m:
            try:
                mac_val = normalize_mac(mac_m.group(1))
            except ToolkitValidationError:
                mac_val = ""
        iface_map[name] = {
            "name": name,
            "mtu": int(mtu_m.group(1)) if mtu_m else None,
            "mac": mac_val,
            "ipv4": "",
            "netmask": "",
            "ipv6": "",
            "status": "active" if "UP" in flags else "inactive",
            "flags": flags,
        }

    for line in addr_output.splitlines():
        toks = line.split()
        if len(toks) < 4:
            continue
        name = toks[1].split("@", 1)[0]
        entry = iface_map.setdefault(
            name,
            {
                "name": name,
                "mtu": None,
                "mac": "",
                "ipv4": "",
                "netmask": "",
                "ipv6": "",
                "status": "active",
                "flags": ["UP"],
            },
        )
        fam = toks[2]
        cidr = toks[3]
        if fam == "inet" and not entry["ipv4"]:
            try:
                iface_ip = ipaddress.IPv4Interface(cidr)
                entry["ipv4"] = str(iface_ip.ip)
                entry["netmask"] = str(iface_ip.netmask)
            except ValueError:
                pass
        elif fam == "inet6" and not entry["ipv6"]:
            entry["ipv6"] = cidr.split("/", 1)[0].split("%", 1)[0]

    return [
        InterfaceInfo(
            name=d["name"],
            mtu=d["mtu"],
            mac=d["mac"],
            ipv4=d["ipv4"],
            netmask=d["netmask"],
            ipv6=d["ipv6"],
            status=d["status"],
            flags=d["flags"],
        )
        for d in iface_map.values()
    ]


def get_local_interfaces() -> list[InterfaceInfo]:
    """อ่านข้อมูล Network Interfaces ของเครื่องปัจจุบันข้ามระบบปฏิบัติการ"""
    if sys.platform.startswith("win"):
        ipcfg = _find_binary("ipconfig")
        if ipcfg:
            res = _run_cmd([ipcfg, "/all"], timeout=4.0)
            if res.returncode == 0:
                return parse_windows_ipconfig(res.stdout)
        return []

    if_bin = _find_binary("ifconfig", ("/sbin/ifconfig", "/usr/sbin/ifconfig"))
    ifaces: list[InterfaceInfo] = []
    if if_bin:
        res = _run_cmd([if_bin, "-a"], timeout=3.0)
        if res.returncode == 0:
            ifaces = parse_ifconfig_output(res.stdout)
    elif sys.platform.startswith("linux"):
        ip_bin = _find_binary("ip", ("/sbin/ip", "/usr/sbin/ip"))
        if ip_bin:
            link_res = _run_cmd([ip_bin, "-o", "link", "show"], timeout=3.0)
            addr_res = _run_cmd([ip_bin, "-o", "addr", "show"], timeout=3.0)
            if link_res.returncode == 0 or addr_res.returncode == 0:
                ifaces = parse_linux_ip_output(link_res.stdout, addr_res.stdout)

    counters: dict[str, dict[str, int]] = {}
    if sys.platform.startswith("linux"):
        proc_dev = Path("/proc/net/dev")
        if proc_dev.is_file():
            counters = _parse_proc_net_dev(
                proc_dev.read_text(encoding="utf-8", errors="replace")
            )
    else:
        ns_bin = _find_binary("netstat", ("/usr/sbin/netstat",))
        if ns_bin:
            ns_res = _run_cmd([ns_bin, "-ibn"], timeout=3.0)
            if ns_res.returncode == 0:
                counters = parse_netstat_interfaces(ns_res.stdout)

    if not ifaces and counters:
        for name, c in counters.items():
            ifaces.append(
                InterfaceInfo(
                    name=name,
                    mtu=None,
                    mac="",
                    ipv4="",
                    netmask="",
                    ipv6="",
                    status="active",
                    flags=["UP"],
                    rx_bytes=c.get("rx_bytes", 0),
                    tx_bytes=c.get("tx_bytes", 0),
                    rx_packets=c.get("rx_packets", 0),
                    tx_packets=c.get("tx_packets", 0),
                    rx_errors=c.get("rx_errors", 0),
                    tx_errors=c.get("tx_errors", 0),
                )
            )
        return ifaces

    merged: list[InterfaceInfo] = []
    for iface in ifaces:
        c = counters.get(iface.name, {})
        merged.append(
            InterfaceInfo(
                name=iface.name,
                mtu=iface.mtu,
                mac=iface.mac,
                ipv4=iface.ipv4,
                netmask=iface.netmask,
                ipv6=iface.ipv6,
                status=iface.status,
                flags=iface.flags,
                rx_bytes=c.get("rx_bytes", 0),
                tx_bytes=c.get("tx_bytes", 0),
                rx_packets=c.get("rx_packets", 0),
                tx_packets=c.get("tx_packets", 0),
                rx_errors=c.get("rx_errors", 0),
                tx_errors=c.get("tx_errors", 0),
            )
        )
    return merged


def _split_netstat_addr_port(token: str) -> tuple[str, int | None]:
    if token in ("*.*", "*"):
        return "*", None
    if token.startswith("[") and "]:" in token:
        h, p = token.rsplit("]:", 1)
        return h.lstrip("[") or "*", int(p) if p.isdigit() else None
    if token.count(":") == 1:
        h, p = token.rsplit(":", 1)
        return h or "*", int(p) if p.isdigit() else None
    if "." in token:
        addr_part, port_part = token.rsplit(".", 1)
        if (port_part == "*" or port_part.isdigit()) and (
            addr_part == "*" or ":" in addr_part or addr_part.count(".") == 3
        ):
            return addr_part, int(port_part) if port_part.isdigit() else None
    if ":" in token:
        h, p = token.rsplit(":", 1)
        h = h.strip("[]")
        return h or "*", int(p) if p.isdigit() else None
    return token, None


def parse_ss_tcp_output(output: str) -> list[TcpSocketEntry]:
    """แปลงรายการซ็อกเก็ต TCP จากคำสั่ง `ss -tan` บน Linux"""
    entries: list[TcpSocketEntry] = []
    for line in output.splitlines():
        s = line.strip()
        if not s or s.lower().startswith("state"):
            continue
        parts = s.split()
        if len(parts) < 5:
            continue
        state = parts[0].upper()
        local_addr, local_port = _split_netstat_addr_port(parts[3])
        remote_addr, remote_port = _split_netstat_addr_port(parts[4])
        entries.append(
            TcpSocketEntry(
                protocol="tcp",
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                state=state,
            )
        )
    return entries


def parse_netstat_tcp_output(output: str) -> list[TcpSocketEntry]:
    """แปลงรายการซ็อกเก็ต TCP จาก netstat (รองรับทั้ง UNIX และ Windows)"""
    entries: list[TcpSocketEntry] = []
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if not proto.startswith("tcp"):
            continue
        if len(parts) in (4, 5) and (":" in parts[1]):
            local_addr, local_port = _split_netstat_addr_port(parts[1])
            remote_addr, remote_port = _split_netstat_addr_port(parts[2])
            state = parts[3].upper()
            pid = int(parts[4]) if len(parts) == 5 and parts[4].isdigit() else None
        elif len(parts) >= 6:
            local_addr, local_port = _split_netstat_addr_port(parts[3])
            remote_addr, remote_port = _split_netstat_addr_port(parts[4])
            state = parts[5].upper()
            pid = None
        else:
            continue
        entries.append(
            TcpSocketEntry(
                protocol=proto,
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                state=state,
                pid=pid,
            )
        )
    return entries


def get_local_tcp_connections() -> list[TcpSocketEntry]:
    """ดึงรายการเชื่อมต่อ TCP บนเครื่องปัจจุบันข้ามระบบปฏิบัติการ"""
    ns_bin = _find_binary("netstat", ("/usr/sbin/netstat", "/bin/netstat"))
    if ns_bin:
        if sys.platform.startswith("win"):
            argv = [ns_bin, "-ano", "-p", "TCP"]
        elif sys.platform == "darwin":
            argv = [ns_bin, "-an", "-p", "tcp"]
        else:
            argv = [ns_bin, "-an"]
        res = _run_cmd(argv, timeout=3.0)
        if res.returncode == 0:
            return parse_netstat_tcp_output(res.stdout)
    if sys.platform.startswith("linux"):
        ss_bin = _find_binary("ss", ("/sbin/ss", "/usr/sbin/ss", "/bin/ss"))
        if ss_bin:
            res = _run_cmd([ss_bin, "-tan"], timeout=3.0)
            if res.returncode == 0:
                return parse_ss_tcp_output(res.stdout)
    return []


def _poll_windows_cpu_pct() -> float | None:
    if not (sys.platform.startswith("win") and hasattr(ctypes, "windll")):
        return None

    class _FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]

    def _read_times() -> tuple[int, int, int] | None:
        idle, kernel, user = _FileTime(), _FileTime(), _FileTime()
        ok = ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        )
        if not ok:
            return None
        to_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        return to_int(idle), to_int(kernel), to_int(user)

    t1 = _read_times()
    if t1 is None:
        return None
    time.sleep(0.05)
    t2 = _read_times()
    if t2 is None:
        return None
    d_idle = t2[0] - t1[0]
    d_total = (t2[1] - t1[1]) + (t2[2] - t1[2])
    if d_total <= 0:
        return 0.0
    busy = max(0, d_total - d_idle)
    return round(min(100.0, (busy / d_total) * 100.0), 2)


def poll_local_cpu() -> tuple[float, tuple[float, float, float], int]:
    """อ่านภาระ CPU ของเครื่องปัจจุบันข้ามระบบปฏิบัติการ (% load1/cores)"""
    cpus = max(1, os.cpu_count() or 1)
    if hasattr(os, "getloadavg"):
        load1, load5, load15 = os.getloadavg()
        pct = round(max(0.0, min(100.0, (load1 / cpus) * 100.0)), 2)
        return pct, (round(load1, 2), round(load5, 2), round(load15, 2)), cpus
    proc_load = Path("/proc/loadavg")
    if proc_load.is_file():
        toks = proc_load.read_text(encoding="utf-8", errors="replace").split()
        load1 = float(toks[0]) if len(toks) >= 1 else 0.0
        load5 = float(toks[1]) if len(toks) >= 2 else load1
        load15 = float(toks[2]) if len(toks) >= 3 else load5
        pct = round(max(0.0, min(100.0, (load1 / cpus) * 100.0)), 2)
        return pct, (round(load1, 2), round(load5, 2), round(load15, 2)), cpus
    win_pct = _poll_windows_cpu_pct()
    if win_pct is not None:
        return win_pct, (0.0, 0.0, 0.0), cpus
    return 0.0, (0.0, 0.0, 0.0), cpus


_VMSTAT_PAGE_RE = re.compile(r"page size of\s+(\d+)\s+bytes", re.IGNORECASE)
_VMSTAT_LINE_RE = re.compile(r"^\s*([^:]+):\s+(\d+)\.")


def _parse_proc_meminfo(text: str) -> tuple[int, int, float]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        toks = rest.strip().split()
        if toks and toks[0].isdigit():
            values[k.strip()] = int(toks[0]) * 1024
    total_b = values.get("MemTotal", 0)
    avail_b = values.get("MemAvailable", values.get("MemFree", 0))
    used_b = max(0, total_b - avail_b)
    pct = round((used_b / total_b) * 100.0, 2) if total_b > 0 else 0.0
    return used_b, total_b, pct


def poll_local_memory() -> tuple[int, int, float]:
    """อ่านการใช้หน่วยความจำของเครื่องปัจจุบันข้ามระบบปฏิบัติการ (used_bytes, total_bytes, pct)"""
    proc_mem = Path("/proc/meminfo")
    if proc_mem.is_file():
        return _parse_proc_meminfo(
            proc_mem.read_text(encoding="utf-8", errors="replace")
        )

    if sys.platform.startswith("win") and hasattr(ctypes, "windll"):
        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem_st = _MemoryStatusEx()
        mem_st.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem_st)):
            total_b = int(mem_st.ullTotalPhys)
            used_b = max(0, total_b - int(mem_st.ullAvailPhys))
            pct = round((used_b / total_b) * 100.0, 2) if total_b > 0 else 0.0
            return used_b, total_b, pct

    sysctl_bin = _find_binary("sysctl", ("/usr/sbin/sysctl", "/sbin/sysctl"))
    vmstat_bin = _find_binary("vm_stat", ("/usr/bin/vm_stat",))
    if sysctl_bin and vmstat_bin:
        sys_res = _run_cmd([sysctl_bin, "-n", "hw.memsize"], timeout=2.0)
        vm_res = _run_cmd([vmstat_bin], timeout=2.0)
        if sys_res.returncode == 0 and sys_res.stdout.strip().isdigit():
            total_bytes = int(sys_res.stdout.strip())
            page_size = 4096
            m_page = _VMSTAT_PAGE_RE.search(vm_res.stdout)
            if m_page:
                page_size = int(m_page.group(1))
            counters: dict[str, int] = {}
            for line in vm_res.stdout.splitlines():
                m_line = _VMSTAT_LINE_RE.match(line)
                if m_line:
                    counters[m_line.group(1).strip().lower()] = int(m_line.group(2))
            used_pages = (
                counters.get("pages active", 0)
                + counters.get("pages wired down", 0)
                + counters.get("pages occupied by compressor", 0)
            )
            if used_pages > 0:
                used_bytes = min(total_bytes, used_pages * page_size)
            else:
                free_pages = counters.get("pages free", 0) + counters.get(
                    "pages speculative", 0
                )
                used_bytes = max(0, total_bytes - (free_pages * page_size))
            pct = (
                round((used_bytes / total_bytes) * 100.0, 2)
                if total_bytes > 0
                else 0.0
            )
            return used_bytes, total_bytes, pct

    return 0, 0, 0.0


def can_bind_udp(host: str = "127.0.0.1", port: int = 0) -> bool:
    """ตรวจสอบว่าสามารถ bind พอร์ต UDP ได้หรือไม่"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((host, int(port)))
            return True
        except OSError:
            return False


def can_bind_tcp(host: str = "127.0.0.1", port: int = 0) -> bool:
    """ตรวจสอบว่าสามารถ bind พอร์ต TCP ได้หรือไม่"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, int(port)))
            return True
        except OSError:
            return False
