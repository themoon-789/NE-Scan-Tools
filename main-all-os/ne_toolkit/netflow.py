#!/usr/bin/env python3
"""
NE_Scan Toolkit — Pure-Python NetFlow v5 Collector, Exporter & Aggregator
=========================================================================
ตัวเข้ารหัส/ถอดรหัส NetFlow v5, ตัวรวบรวมบนพอร์ต UDP (พอร์ตเริ่มต้น 2055) และตัววิเคราะห์ Top Talkers/Ports
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import socket
import struct
import threading
from typing import Any, Sequence

from ne_toolkit.models import ToolkitExecutionError, validate_bind_port

_UNSPECIFIED_NEXT_HOP = str(ipaddress.IPv4Address(0))


HEADER_STRUCT = struct.Struct("!HHIIIIBBH")
RECORD_STRUCT = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
HEADER_SIZE = HEADER_STRUCT.size
RECORD_SIZE = RECORD_STRUCT.size
MAX_RECORDS_PER_PACKET = 30
DEFAULT_NETFLOW_PORT = 2055

PROTOCOL_NAMES: dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    89: "OSPF",
}

NETFLOW_PORT_NAMES: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    69: "TFTP",
    80: "HTTP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP-Trap",
    443: "HTTPS",
    514: "Syslog",
    2055: "NetFlow",
    3389: "RDP",
    8080: "HTTP-Alt",
}


class NetFlowCodecError(ToolkitExecutionError):
    """ข้อผิดพลาดในการถอดหรือเข้ารหัส NetFlow v5"""

    def __init__(self, detail: str) -> None:
        super().__init__(detail, reason="codec_error", details={"detail": detail})


@dataclass(frozen=True)
class NetFlowHeader:
    """ส่วนหัวของแพ็กเก็ต NetFlow v5"""

    version: int = 5
    count: int = 0
    sys_uptime: int = 0
    unix_secs: int = 0
    unix_nsecs: int = 0
    flow_sequence: int = 0
    engine_type: int = 0
    engine_id: int = 0
    sampling_interval: int = 0


@dataclass(frozen=True)
class NetFlowRecord:
    """เรคอร์ดการไหลของข้อมูล NetFlow v5 หนึ่งรายการ"""

    src_ip: str
    dst_ip: str
    next_hop: str = _UNSPECIFIED_NEXT_HOP
    input_if: int = 0
    output_if: int = 0
    packets: int = 0
    octets: int = 0
    first_ms: int = 0
    last_ms: int = 0
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0
    protocol: int = 6
    tos: int = 0
    src_as: int = 0
    dst_as: int = 0
    src_mask: int = 24
    dst_mask: int = 24
    exporter_ip: str = ""
    captured_at: str = ""

    def to_db_dict(
        self,
        exporter_ip: str | None = None,
        captured_at: str | None = None,
    ) -> dict[str, Any]:
        """แปลงเรคอร์ดเป็น dict สำหรับบันทึกลง SQLite"""
        ts = (
            captured_at
            or self.captured_at
            or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        exp = exporter_ip if exporter_ip is not None else self.exporter_ip
        return {
            "captured_at": ts,
            "exporter_ip": exp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packets": self.packets,
            "octets": self.octets,
            "tcp_flags": self.tcp_flags,
            "tos": self.tos,
            "input_if": self.input_if,
            "output_if": self.output_if,
        }


def _pack_ipv4(addr: str) -> bytes:
    try:
        return ipaddress.IPv4Address(addr.strip()).packed
    except ValueError as exc:
        raise NetFlowCodecError(
            f"Invalid IPv4 address in NetFlow record: '{addr}'"
        ) from exc


def encode_netflow_v5(
    header: NetFlowHeader, records: Sequence[NetFlowRecord]
) -> bytes:
    """เข้ารหัส NetFlow v5 หนึ่งแพ็กเก็ต (สูงสุด 30 เรคอร์ด)"""
    count = len(records)
    if not (1 <= count <= MAX_RECORDS_PER_PACKET):
        raise NetFlowCodecError(
            f"NetFlow v5 packet record count must be 1..{MAX_RECORDS_PER_PACKET}, got {count}."
        )
    hdr_bytes = HEADER_STRUCT.pack(
        5,
        count,
        header.sys_uptime & 0xFFFFFFFF,
        header.unix_secs & 0xFFFFFFFF,
        header.unix_nsecs & 0xFFFFFFFF,
        header.flow_sequence & 0xFFFFFFFF,
        header.engine_type & 0xFF,
        header.engine_id & 0xFF,
        header.sampling_interval & 0xFFFF,
    )
    chunks = [hdr_bytes]
    for rec in records:
        chunks.append(
            RECORD_STRUCT.pack(
                _pack_ipv4(rec.src_ip),
                _pack_ipv4(rec.dst_ip),
                _pack_ipv4(rec.next_hop),
                rec.input_if & 0xFFFF,
                rec.output_if & 0xFFFF,
                rec.packets & 0xFFFFFFFF,
                rec.octets & 0xFFFFFFFF,
                rec.first_ms & 0xFFFFFFFF,
                rec.last_ms & 0xFFFFFFFF,
                rec.src_port & 0xFFFF,
                rec.dst_port & 0xFFFF,
                0,
                rec.tcp_flags & 0xFF,
                rec.protocol & 0xFF,
                rec.tos & 0xFF,
                rec.src_as & 0xFFFF,
                rec.dst_as & 0xFFFF,
                rec.src_mask & 0xFF,
                rec.dst_mask & 0xFF,
                0,
            )
        )
    return b"".join(chunks)


def encode_netflow_v5_stream(
    header: NetFlowHeader, records: Sequence[NetFlowRecord]
) -> list[bytes]:
    """แบ่งเรคอร์ดจำนวนมากเป็นหลายแพ็กเก็ต NetFlow v5 อัตโนมัติ"""
    if not records:
        return []
    packets: list[bytes] = []
    seq = header.flow_sequence
    for start in range(0, len(records), MAX_RECORDS_PER_PACKET):
        batch = records[start : start + MAX_RECORDS_PER_PACKET]
        pkt_hdr = NetFlowHeader(
            version=5,
            count=len(batch),
            sys_uptime=header.sys_uptime,
            unix_secs=header.unix_secs,
            unix_nsecs=header.unix_nsecs,
            flow_sequence=seq,
            engine_type=header.engine_type,
            engine_id=header.engine_id,
            sampling_interval=header.sampling_interval,
        )
        packets.append(encode_netflow_v5(pkt_hdr, batch))
        seq += len(batch)
    return packets


def decode_netflow_v5(
    data: bytes,
    exporter_ip: str = "",
    captured_at: str = "",
) -> tuple[NetFlowHeader, list[NetFlowRecord]]:
    """ถอดรหัสไบต์แพ็กเก็ต NetFlow v5"""
    if len(data) < HEADER_SIZE:
        raise NetFlowCodecError(f"Truncated NetFlow v5 header: {len(data)} bytes.")
    (
        version,
        count,
        sys_uptime,
        unix_secs,
        unix_nsecs,
        flow_sequence,
        engine_type,
        engine_id,
        sampling_interval,
    ) = HEADER_STRUCT.unpack_from(data, 0)
    if version != 5:
        raise NetFlowCodecError(f"Unsupported NetFlow version: {version}")
    if not (1 <= count <= MAX_RECORDS_PER_PACKET):
        raise NetFlowCodecError(f"Invalid NetFlow v5 record count: {count}")
    expected_len = HEADER_SIZE + count * RECORD_SIZE
    if len(data) < expected_len:
        raise NetFlowCodecError(
            f"Truncated NetFlow v5 payload: expected {expected_len} bytes, got {len(data)}."
        )

    ts = captured_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = NetFlowHeader(
        version=version,
        count=count,
        sys_uptime=sys_uptime,
        unix_secs=unix_secs,
        unix_nsecs=unix_nsecs,
        flow_sequence=flow_sequence,
        engine_type=engine_type,
        engine_id=engine_id,
        sampling_interval=sampling_interval,
    )
    records: list[NetFlowRecord] = []
    offset = HEADER_SIZE
    for _ in range(count):
        (
            raw_src,
            raw_dst,
            raw_nh,
            input_if,
            output_if,
            packets,
            octets,
            first_ms,
            last_ms,
            src_port,
            dst_port,
            _pad1,
            tcp_flags,
            protocol,
            tos,
            src_as,
            dst_as,
            src_mask,
            dst_mask,
            _pad2,
        ) = RECORD_STRUCT.unpack_from(data, offset)
        offset += RECORD_SIZE
        records.append(
            NetFlowRecord(
                src_ip=str(ipaddress.IPv4Address(raw_src)),
                dst_ip=str(ipaddress.IPv4Address(raw_dst)),
                next_hop=str(ipaddress.IPv4Address(raw_nh)),
                input_if=input_if,
                output_if=output_if,
                packets=packets,
                octets=octets,
                first_ms=first_ms,
                last_ms=last_ms,
                src_port=src_port,
                dst_port=dst_port,
                tcp_flags=tcp_flags,
                protocol=protocol,
                tos=tos,
                src_as=src_as,
                dst_as=dst_as,
                src_mask=src_mask,
                dst_mask=dst_mask,
                exporter_ip=exporter_ip,
                captured_at=ts,
            )
        )
    return header, records


def _parse_protocol_filter(filter_protocol: str | int) -> int | None:
    if filter_protocol is None or filter_protocol == "":
        return None
    if isinstance(filter_protocol, int):
        return filter_protocol
    cleaned = str(filter_protocol).strip().upper()
    if cleaned.isdigit():
        return int(cleaned)
    for num, name in PROTOCOL_NAMES.items():
        if name.upper() == cleaned:
            return num
    return None


class NetFlowAggregator:
    """ตัวรวบรวมและสรุปสถิติ Top Talkers, Conversations, Ports และ Protocols"""

    def __init__(self, max_records: int = 10000) -> None:
        self.max_records = max(1, int(max_records))
        self._lock = threading.RLock()
        self._records: list[NetFlowRecord] = []

    def add_records(self, records: Sequence[NetFlowRecord]) -> int:
        """เพิ่มเรคอร์ด Flow เข้าสู่บัฟเฟอร์"""
        if not records:
            return 0
        with self._lock:
            self._records.extend(records)
            if len(self._records) > self.max_records:
                del self._records[: -self.max_records]
            return len(records)

    def clear(self) -> int:
        """ล้างเรคอร์ดทั้งหมด"""
        with self._lock:
            count = len(self._records)
            self._records.clear()
            return count

    def query(
        self,
        *,
        filter_ip: str = "",
        filter_protocol: str | int = "",
    ) -> list[NetFlowRecord]:
        """ค้นหาเรคอร์ดตาม IP หรือโปรโตคอล"""
        ip_needle = filter_ip.strip()
        proto_num = _parse_protocol_filter(filter_protocol)
        with self._lock:
            items = list(self._records)
        if ip_needle:
            items = [
                r
                for r in items
                if r.src_ip == ip_needle
                or r.dst_ip == ip_needle
                or r.exporter_ip == ip_needle
            ]
        if proto_num is not None:
            items = [r for r in items if r.protocol == proto_num]
        return items

    def summarize(
        self,
        *,
        filter_ip: str = "",
        filter_protocol: str | int = "",
        top_n: int = 10,
        window_sec: float | None = None,
    ) -> dict[str, Any]:
        """สรุปยอด流量 bps/pps และจัดอันดับ Top Talkers/Conversations/Ports"""
        records = self.query(filter_ip=filter_ip, filter_protocol=filter_protocol)
        total_flows = len(records)
        total_packets = sum(r.packets for r in records)
        total_octets = sum(r.octets for r in records)

        if window_sec is not None:
            eff_window = max(0.001, float(window_sec))
        elif records:
            timed = [
                r
                for r in records
                if r.first_ms >= 0
                and r.last_ms >= r.first_ms
                and (r.first_ms > 0 or r.last_ms > 0)
            ]
            starts = [r.first_ms for r in timed]
            ends = [r.last_ms for r in timed]
            if starts and ends and max(ends) > min(starts):
                eff_window = max(0.001, (max(ends) - min(starts)) / 1000.0)
            else:
                eff_window = 1.0
        else:
            eff_window = 1.0

        bps = round((total_octets * 8.0) / eff_window, 2)
        pps = round(total_packets / eff_window, 2)
        denom_octets = max(1, total_octets)

        talkers_map: dict[str, dict[str, Any]] = {}
        convs_map: dict[tuple[str, str, int], dict[str, Any]] = {}
        ports_map: dict[tuple[int, int], dict[str, Any]] = {}
        protos_map: dict[int, dict[str, Any]] = {}

        for r in records:
            t_entry = talkers_map.setdefault(
                r.src_ip,
                {"ip": r.src_ip, "packets": 0, "octets": 0, "flows": 0},
            )
            t_entry["packets"] += r.packets
            t_entry["octets"] += r.octets
            t_entry["flows"] += 1

            c_key = (r.src_ip, r.dst_ip, r.protocol)
            c_entry = convs_map.setdefault(
                c_key,
                {
                    "src_ip": r.src_ip,
                    "dst_ip": r.dst_ip,
                    "protocol": r.protocol,
                    "protocol_name": PROTOCOL_NAMES.get(
                        r.protocol, f"IP/{r.protocol}"
                    ),
                    "packets": 0,
                    "octets": 0,
                    "flows": 0,
                },
            )
            c_entry["packets"] += r.packets
            c_entry["octets"] += r.octets
            c_entry["flows"] += 1

            p_key = (r.dst_port, r.protocol)
            p_entry = ports_map.setdefault(
                p_key,
                {
                    "port": r.dst_port,
                    "service": NETFLOW_PORT_NAMES.get(
                        r.dst_port, f"port-{r.dst_port}"
                    ),
                    "protocol": r.protocol,
                    "protocol_name": PROTOCOL_NAMES.get(
                        r.protocol, f"IP/{r.protocol}"
                    ),
                    "packets": 0,
                    "octets": 0,
                    "flows": 0,
                },
            )
            p_entry["packets"] += r.packets
            p_entry["octets"] += r.octets
            p_entry["flows"] += 1

            pr_entry = protos_map.setdefault(
                r.protocol,
                {
                    "protocol": r.protocol,
                    "protocol_name": PROTOCOL_NAMES.get(
                        r.protocol, f"IP/{r.protocol}"
                    ),
                    "packets": 0,
                    "octets": 0,
                    "flows": 0,
                },
            )
            pr_entry["packets"] += r.packets
            pr_entry["octets"] += r.octets
            pr_entry["flows"] += 1

        n = max(1, int(top_n))
        top_talkers = sorted(
            talkers_map.values(), key=lambda x: x["octets"], reverse=True
        )[:n]
        for item in top_talkers:
            item["bps"] = round((item["octets"] * 8.0) / eff_window, 2)
            item["pct"] = (
                round((item["octets"] / denom_octets) * 100.0, 2)
                if total_octets
                else 0.0
            )

        top_conversations = sorted(
            convs_map.values(), key=lambda x: x["octets"], reverse=True
        )[:n]
        for item in top_conversations:
            item["bps"] = round((item["octets"] * 8.0) / eff_window, 2)

        top_ports = sorted(
            ports_map.values(), key=lambda x: x["octets"], reverse=True
        )[:n]
        for item in top_ports:
            item["pct"] = (
                round((item["octets"] / denom_octets) * 100.0, 2)
                if total_octets
                else 0.0
            )

        top_protocols = sorted(
            protos_map.values(), key=lambda x: x["octets"], reverse=True
        )[:n]
        for item in top_protocols:
            item["pct"] = (
                round((item["octets"] / denom_octets) * 100.0, 2)
                if total_octets
                else 0.0
            )

        return {
            "total_flows": total_flows,
            "total_packets": total_packets,
            "total_octets": total_octets,
            "window_sec": round(eff_window, 3),
            "bps": bps,
            "pps": pps,
            "top_talkers": top_talkers,
            "top_conversations": top_conversations,
            "top_ports": top_ports,
            "top_protocols": top_protocols,
        }


class NetFlowCollector:
    """เซิร์ฟเวอร์รับแพ็กเก็ต NetFlow v5 บน UDP"""

    def __init__(
        self,
        listen_ip: str = "127.0.0.1",
        port: int = DEFAULT_NETFLOW_PORT,
        max_records: int = 10000,
    ) -> None:
        self.listen_ip = listen_ip
        self.port = validate_bind_port(port)
        self.aggregator = NetFlowAggregator(max_records=max_records)
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def ingest_packet(
        self,
        data: bytes,
        exporter_ip: str = "127.0.0.1",
        source_port: int = 0,
    ) -> list[NetFlowRecord]:
        """ถอดรหัสและเพิ่มแพ็กเก็ต NetFlow v5 เข้าสู่ตัวสรุป"""
        del source_port
        _hdr, records = decode_netflow_v5(data, exporter_ip=exporter_ip)
        self.aggregator.add_records(records)
        return records

    def start(self) -> int:
        """เริ่มรับแพ็กเก็ต NetFlow v5 บนพอร์ต UDP"""
        if self._sock is not None:
            assert self.bound_port is not None
            return self.bound_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.listen_ip, self.port))
        except PermissionError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Permission denied binding NetFlow collector on {self.listen_ip}:{self.port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Failed to bind NetFlow collector on {self.listen_ip}:{self.port}: {exc}",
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
                    data, exporter_ip=str(addr[0]), source_port=int(addr[1])
                )
            except NetFlowCodecError:
                pass

    def stop(self) -> None:
        """หยุดการรับแพ็กเก็ตและปิดซ็อกเก็ต"""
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

    def __enter__(self) -> NetFlowCollector:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class NetFlowExporter:
    """ตัวส่งแพ็กเก็ต NetFlow v5 ไปยัง Collector"""

    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = float(timeout)

    def export(
        self,
        host: str,
        header: NetFlowHeader,
        records: Sequence[NetFlowRecord],
        *,
        port: int = DEFAULT_NETFLOW_PORT,
    ) -> int:
        """ส่งเรคอร์ด NetFlow v5 ผ่าน UDP"""
        packets = encode_netflow_v5_stream(header, records)
        total_bytes = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            for pkt in packets:
                try:
                    total_bytes += sock.sendto(pkt, (host, port))
                except PermissionError as exc:
                    raise ToolkitExecutionError(
                        f"Permission denied exporting NetFlow to {host}:{port}: {exc}",
                        reason="permission_denied",
                    ) from exc
                except OSError as exc:
                    raise ToolkitExecutionError(
                        f"Network unreachable for '{host}': {exc}",
                        reason="network_unreachable",
                    ) from exc
        return total_bytes
