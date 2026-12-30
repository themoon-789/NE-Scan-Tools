#!/usr/bin/env python3
"""
NE_Scan Toolkit — Pure-Python TFTP Server & Client (RFC 1350 / 2347 / 2348 / 2349)
===================================================================================
เซิร์ฟเวอร์และไคลเอนต์ TFTP บน UDP พร้อมระบบป้องกัน Path Traversal และรองรับ blksize/tsize/timeout
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import socket
import struct
import threading
import time
from typing import Any

from ne_toolkit.models import ToolkitExecutionError, ToolkitValidationError, validate_bind_port


RRQ = 1
WRQ = 2
DATA = 3
ACK = 4
ERROR = 5
OACK = 6

ERR_NOT_DEFINED = 0
ERR_FILE_NOT_FOUND = 1
ERR_ACCESS_VIOLATION = 2
ERR_DISK_FULL = 3
ERR_ILLEGAL_OP = 4
ERR_UNKNOWN_TID = 5
ERR_FILE_EXISTS = 6
ERR_NO_SUCH_USER = 7
ERR_OPTION_FAILED = 8

DEFAULT_TFTP_PORT = 1069
DEFAULT_BLKSIZE = 512
MIN_BLKSIZE = 8
MAX_BLKSIZE = 65464
DEFAULT_TIMEOUT = 2.0
MAX_RETRIES = 4
VALID_TFTP_MODES = ("octet", "netascii")


class TftpProtocolError(ToolkitExecutionError):
    """ข้อผิดพลาดโปรโตคอล TFTP พร้อมรหัส ERROR ตามมาตรฐาน RFC 1350"""

    def __init__(
        self,
        error_code: int,
        message: str,
        *,
        reason: str = "execution_failed",
    ) -> None:
        self.error_code = int(error_code)
        self.tftp_message = message
        super().__init__(
            f"TFTP error {error_code}: {message}",
            reason=reason,
            details={"tftp_error_code": self.error_code},
        )


@dataclass(frozen=True)
class TftpPacket:
    """แพ็กเก็ต TFTP ที่ถอดรหัสแล้ว"""

    opcode: int
    filename: str = ""
    mode: str = ""
    block: int = 0
    data: bytes = b""
    error_code: int = 0
    error_message: str = ""
    options: dict[str, str] | None = None


@dataclass(frozen=True)
class TftpTransferRecord:
    """บันทึกประวัติการรับ-ส่งไฟล์ของ TFTP Server"""

    direction: str
    filename: str
    mode: str
    client_ip: str
    client_port: int
    bytes_transferred: int
    blksize: int
    status: str
    error: str = ""
    started_at: str = ""
    finished_at: str = ""


@dataclass(frozen=True)
class TftpTransferResult:
    """ผลลัพธ์การดาวน์โหลดหรืออัปโหลดผ่าน TFTP Client"""

    direction: str
    filename: str
    mode: str
    bytes_transferred: int
    blksize: int
    blocks: int
    data: bytes
    options_negotiated: dict[str, str]
    elapsed_ms: float


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_netascii(data: bytes) -> bytes:
    """แปลงข้อมูลเป็นรูปแบบ netascii (CR/LF)"""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 13:
            if i + 1 < n and data[i + 1] == 10:
                out.extend(b"\r\n")
                i += 2
            else:
                out.extend(b"\r\x00")
                i += 1
        elif b == 10:
            out.extend(b"\r\n")
            i += 1
        else:
            out.append(b)
            i += 1
    return bytes(out)


def from_netascii(data: bytes) -> bytes:
    """แปลงข้อมูลจาก netascii กลับเป็นไบต์ปกติ"""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 13 and i + 1 < n:
            nxt = data[i + 1]
            if nxt == 10:
                out.append(10)
                i += 2
                continue
            if nxt == 0:
                out.append(13)
                i += 2
                continue
        out.append(b)
        i += 1
    return bytes(out)


def safe_tftp_path(root_dir: Path, filename: str) -> Path:
    """ตรวจสอบและประกอบพาธที่ปลอดภัยภายใต้ root_dir เพื่อป้องกัน Path Traversal"""
    if not filename or not isinstance(filename, str):
        raise TftpProtocolError(
            ERR_ACCESS_VIOLATION, "Empty filename", reason="permission_denied"
        )
    if "\x00" in filename or "\\" in filename or ":" in filename:
        raise TftpProtocolError(
            ERR_ACCESS_VIOLATION,
            "Invalid characters in filename",
            reason="permission_denied",
        )
    if filename.startswith("/"):
        raise TftpProtocolError(
            ERR_ACCESS_VIOLATION,
            "Absolute path not permitted",
            reason="permission_denied",
        )
    parts = [p for p in filename.split("/") if p]
    if not parts or any(part in (".", "..") for part in parts):
        raise TftpProtocolError(
            ERR_ACCESS_VIOLATION,
            "Path traversal not permitted",
            reason="permission_denied",
        )
    resolved_root = root_dir.resolve()
    candidate = (resolved_root / Path(*parts)).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise TftpProtocolError(
            ERR_ACCESS_VIOLATION,
            "Path escapes TFTP root",
            reason="permission_denied",
        ) from exc
    return candidate


def _encode_request(
    opcode: int,
    filename: str,
    mode: str = "octet",
    options: dict[str, str | int] | None = None,
) -> bytes:
    norm_mode = mode.strip().lower()
    if norm_mode not in VALID_TFTP_MODES:
        raise TftpProtocolError(ERR_ILLEGAL_OP, f"Unsupported TFTP mode '{mode}'")
    buf = bytearray()
    buf.extend(struct.pack("!H", opcode))
    buf.extend(filename.encode("utf-8"))
    buf.append(0)
    buf.extend(norm_mode.encode("ascii"))
    buf.append(0)
    if options:
        for k, v in options.items():
            buf.extend(str(k).lower().encode("ascii"))
            buf.append(0)
            buf.extend(str(v).encode("ascii"))
            buf.append(0)
    return bytes(buf)


def encode_rrq(
    filename: str,
    mode: str = "octet",
    options: dict[str, str | int] | None = None,
) -> bytes:
    """เข้ารหัสคำขออ่านไฟล์ RRQ"""
    return _encode_request(RRQ, filename, mode=mode, options=options)


def encode_wrq(
    filename: str,
    mode: str = "octet",
    options: dict[str, str | int] | None = None,
) -> bytes:
    """เข้ารหัสคำขอเขียนไฟล์ WRQ"""
    return _encode_request(WRQ, filename, mode=mode, options=options)


def encode_data(block: int, payload: bytes) -> bytes:
    """เข้ารหัสแพ็กเก็ต DATA"""
    return struct.pack("!HH", DATA, block & 0xFFFF) + payload


def encode_ack(block: int) -> bytes:
    """เข้ารหัสแพ็กเก็ต ACK"""
    return struct.pack("!HH", ACK, block & 0xFFFF)


def encode_error(code: int, message: str) -> bytes:
    """เข้ารหัสแพ็กเก็ต ERROR"""
    return (
        struct.pack("!HH", ERROR, int(code) & 0xFFFF)
        + message.encode("utf-8", errors="replace")
        + b"\x00"
    )


def encode_oack(options: dict[str, str | int]) -> bytes:
    """เข้ารหัสแพ็กเก็ต OACK (Option Acknowledgment)"""
    buf = bytearray(struct.pack("!H", OACK))
    for k, v in options.items():
        buf.extend(str(k).lower().encode("ascii"))
        buf.append(0)
        buf.extend(str(v).encode("ascii"))
        buf.append(0)
    return bytes(buf)


def _split_cstrings(raw: bytes) -> list[str]:
    fields = raw.split(b"\x00")
    if fields and fields[-1] == b"":
        fields = fields[:-1]
    return [f.decode("utf-8", errors="replace") for f in fields]


def decode_tftp_packet(data: bytes) -> TftpPacket:
    """ถอดรหัสไบต์แพ็กเก็ต TFTP"""
    if len(data) < 2:
        raise TftpProtocolError(ERR_ILLEGAL_OP, "Truncated TFTP packet")
    (opcode,) = struct.unpack("!H", data[:2])
    body = data[2:]

    if opcode in (RRQ, WRQ):
        fields = _split_cstrings(body)
        if len(fields) < 2:
            raise TftpProtocolError(ERR_ILLEGAL_OP, "Malformed RRQ/WRQ packet")
        filename = fields[0]
        mode = fields[1].lower()
        opts: dict[str, str] = {}
        extra = fields[2:]
        for idx in range(0, len(extra) - 1, 2):
            opts[extra[idx].lower()] = extra[idx + 1]
        return TftpPacket(
            opcode=opcode, filename=filename, mode=mode, options=opts or None
        )

    if opcode == DATA:
        if len(body) < 2:
            raise TftpProtocolError(ERR_ILLEGAL_OP, "Malformed DATA packet")
        (block,) = struct.unpack("!H", body[:2])
        return TftpPacket(opcode=DATA, block=block, data=body[2:])

    if opcode == ACK:
        if len(body) < 2:
            raise TftpProtocolError(ERR_ILLEGAL_OP, "Malformed ACK packet")
        (block,) = struct.unpack("!H", body[:2])
        return TftpPacket(opcode=ACK, block=block)

    if opcode == ERROR:
        if len(body) < 2:
            raise TftpProtocolError(ERR_ILLEGAL_OP, "Malformed ERROR packet")
        (code,) = struct.unpack("!H", body[:2])
        msg_raw = body[2:].split(b"\x00", 1)[0]
        return TftpPacket(
            opcode=ERROR,
            error_code=code,
            error_message=msg_raw.decode("utf-8", errors="replace"),
        )

    if opcode == OACK:
        fields = _split_cstrings(body)
        opts = {}
        for idx in range(0, len(fields) - 1, 2):
            opts[fields[idx].lower()] = fields[idx + 1]
        return TftpPacket(opcode=OACK, options=opts)

    raise TftpProtocolError(ERR_ILLEGAL_OP, f"Unknown TFTP opcode: {opcode}")


class TftpServer:
    """เซิร์ฟเวอร์ TFTP แบบ UDP หลายเธรดพร้อมระบบบันทึกประวัติการรับส่ง"""

    def __init__(
        self,
        root_dir: str | Path | None = None,
        listen_ip: str = "127.0.0.1",
        port: int = DEFAULT_TFTP_PORT,
        *,
        max_concurrent: int = 16,
        allow_overwrite: bool = True,
        virtual_files: dict[str, bytes] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = MAX_RETRIES,
    ) -> None:
        self.root_dir: Path | None = Path(root_dir) if root_dir is not None else None
        if self.root_dir is not None:
            self.root_dir.mkdir(parents=True, exist_ok=True)
        self.listen_ip = listen_ip
        self.port = validate_bind_port(port)
        self.max_concurrent = max(1, int(max_concurrent))
        self.allow_overwrite = bool(allow_overwrite)
        self.virtual_files: dict[str, bytes] = dict(virtual_files or {})
        self.timeout = float(timeout)
        self.max_retries = max(1, int(max_retries))
        self._lock = threading.RLock()
        self._transfers: list[TftpTransferRecord] = []
        self._semaphore = threading.Semaphore(self.max_concurrent)
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._worker_threads: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def _validate_filename_and_mode(self, filename: str, mode: str) -> None:
        if mode.lower() not in VALID_TFTP_MODES:
            raise TftpProtocolError(ERR_ILLEGAL_OP, f"Unsupported mode '{mode}'")
        if self.root_dir is not None:
            safe_tftp_path(self.root_dir, filename)
        elif (
            not filename
            or "\x00" in filename
            or "\\" in filename
            or ":" in filename
            or filename.startswith("/")
            or any(p in (".", "..") for p in filename.split("/") if p)
        ):
            raise TftpProtocolError(
                ERR_ACCESS_VIOLATION, "Access violation", reason="permission_denied"
            )

    def _read_content(self, filename: str) -> bytes:
        if self.root_dir is not None:
            target = safe_tftp_path(self.root_dir, filename)
            if target.is_file():
                return target.read_bytes()
        with self._lock:
            if filename in self.virtual_files:
                return self.virtual_files[filename]
        raise TftpProtocolError(
            ERR_FILE_NOT_FOUND, f"File not found: {filename}", reason="not_found"
        )

    def _ensure_writable(self, filename: str) -> None:
        if self.allow_overwrite:
            return
        if self.root_dir is not None:
            target = safe_tftp_path(self.root_dir, filename)
            if target.exists():
                raise TftpProtocolError(
                    ERR_FILE_EXISTS, f"File already exists: {filename}"
                )
        with self._lock:
            if filename in self.virtual_files:
                raise TftpProtocolError(
                    ERR_FILE_EXISTS, f"File already exists: {filename}"
                )

    def _write_content(self, filename: str, data: bytes) -> None:
        if self.root_dir is not None:
            target = safe_tftp_path(self.root_dir, filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        else:
            with self._lock:
                self.virtual_files[filename] = bytes(data)

    def _negotiate_options(
        self,
        req_opts: dict[str, str] | None,
        total_size: int | None,
    ) -> dict[str, str]:
        if not req_opts:
            return {}
        oack: dict[str, str] = {}
        if "blksize" in req_opts:
            try:
                requested = int(req_opts["blksize"])
            except ValueError as exc:
                raise TftpProtocolError(
                    ERR_OPTION_FAILED, "Invalid blksize option"
                ) from exc
            if not (MIN_BLKSIZE <= requested <= MAX_BLKSIZE):
                raise TftpProtocolError(ERR_OPTION_FAILED, "blksize out of range")
            oack["blksize"] = str(requested)
        if "timeout" in req_opts:
            try:
                t_val = int(req_opts["timeout"])
            except ValueError as exc:
                raise TftpProtocolError(
                    ERR_OPTION_FAILED, "Invalid timeout option"
                ) from exc
            if not (1 <= t_val <= 255):
                raise TftpProtocolError(ERR_OPTION_FAILED, "timeout out of range")
            oack["timeout"] = str(t_val)
        if "tsize" in req_opts:
            oack["tsize"] = (
                str(total_size) if total_size is not None else req_opts["tsize"]
            )
        return oack

    def _record_transfer(
        self,
        direction: str,
        filename: str,
        mode: str,
        client_ip: str,
        client_port: int,
        bytes_transferred: int,
        blksize: int,
        status: str,
        error: str,
        started_at: str,
    ) -> None:
        rec = TftpTransferRecord(
            direction=direction,
            filename=filename,
            mode=mode,
            client_ip=client_ip,
            client_port=client_port,
            bytes_transferred=bytes_transferred,
            blksize=blksize,
            status=status,
            error=error,
            started_at=started_at,
            finished_at=_utc_iso(),
        )
        with self._lock:
            self._transfers.append(rec)
            if len(self._transfers) > 1000:
                del self._transfers[:-1000]

    def get_transfers(self, limit: int = 100) -> list[TftpTransferRecord]:
        """ดึงประวัติการรับ-ส่งไฟล์ล่าสุด"""
        with self._lock:
            items = list(self._transfers)
        items.reverse()
        return items[: max(0, int(limit))]

    def clear_transfers(self) -> int:
        """ล้างประวัติการรับ-ส่งไฟล์"""
        with self._lock:
            count = len(self._transfers)
            self._transfers.clear()
            return count

    def start(self) -> int:
        """เริ่มรัน TFTP Server บนพอร์ต UDP ที่กำหนด"""
        if self._sock is not None:
            assert self.bound_port is not None
            return self.bound_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.listen_ip, self.port))
        except PermissionError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Permission denied binding TFTP server on {self.listen_ip}:{self.port}: {exc}",
                reason="permission_denied",
            ) from exc
        except OSError as exc:
            sock.close()
            raise ToolkitExecutionError(
                f"Failed to bind TFTP server on {self.listen_ip}:{self.port}: {exc}",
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
            if not self._semaphore.acquire(blocking=False):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as err_sock:
                    try:
                        err_sock.sendto(encode_error(ERR_NOT_DEFINED, "Server busy"), addr)
                    except OSError:
                        pass
                continue
            t = threading.Thread(
                target=self._handle_client_wrapper, args=(data, addr), daemon=True
            )
            with self._lock:
                self._worker_threads = [
                    w for w in self._worker_threads if w.is_alive()
                ]
                self._worker_threads.append(t)
            t.start()

    def _handle_client_wrapper(
        self, data: bytes, client_addr: tuple[str, int]
    ) -> None:
        try:
            self._handle_client(data, client_addr)
        finally:
            self._semaphore.release()

    def _handle_client(self, data: bytes, client_addr: tuple[str, int]) -> None:
        started_at = _utc_iso()
        worker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        direction = "RRQ"
        filename = ""
        mode = "octet"
        blksize = DEFAULT_BLKSIZE
        bytes_transferred = 0
        try:
            worker_sock.bind((self.listen_ip, 0))
            pkt = decode_tftp_packet(data)
            if pkt.opcode not in (RRQ, WRQ):
                worker_sock.sendto(
                    encode_error(ERR_ILLEGAL_OP, "Illegal TFTP operation"),
                    client_addr,
                )
                return
            direction = "RRQ" if pkt.opcode == RRQ else "WRQ"
            filename = pkt.filename
            mode = pkt.mode.lower()
            self._validate_filename_and_mode(filename, mode)

            if direction == "RRQ":
                raw = self._read_content(filename)
                payload = to_netascii(raw) if mode == "netascii" else raw
                oack = self._negotiate_options(pkt.options, len(payload))
                blksize = int(oack.get("blksize", DEFAULT_BLKSIZE))
                eff_timeout = float(oack.get("timeout", self.timeout))
                worker_sock.settimeout(eff_timeout)

                if oack:
                    if not self._send_and_wait_ack(
                        worker_sock, client_addr, encode_oack(oack), 0
                    ):
                        self._record_transfer(
                            direction,
                            filename,
                            mode,
                            client_addr[0],
                            client_addr[1],
                            0,
                            blksize,
                            "error",
                            "OACK timeout",
                            started_at,
                        )
                        return

                offset = 0
                block = 1
                total = len(payload)
                while True:
                    chunk = payload[offset : offset + blksize]
                    data_pkt = encode_data(block, chunk)
                    if not self._send_and_wait_ack(
                        worker_sock, client_addr, data_pkt, block
                    ):
                        self._record_transfer(
                            direction,
                            filename,
                            mode,
                            client_addr[0],
                            client_addr[1],
                            offset,
                            blksize,
                            "error",
                            f"ACK {block} timeout",
                            started_at,
                        )
                        return
                    offset += len(chunk)
                    bytes_transferred = offset
                    if len(chunk) < blksize:
                        break
                    block = (block + 1) & 0xFFFF
                    if offset == total and len(chunk) == blksize:
                        zero_pkt = encode_data(block, b"")
                        if not self._send_and_wait_ack(
                            worker_sock, client_addr, zero_pkt, block
                        ):
                            self._record_transfer(
                                direction,
                                filename,
                                mode,
                                client_addr[0],
                                client_addr[1],
                                offset,
                                blksize,
                                "error",
                                f"Final ACK {block} timeout",
                                started_at,
                            )
                            return
                        break
                self._record_transfer(
                    direction,
                    filename,
                    mode,
                    client_addr[0],
                    client_addr[1],
                    bytes_transferred,
                    blksize,
                    "ok",
                    "",
                    started_at,
                )
                return

            self._ensure_writable(filename)
            oack = self._negotiate_options(pkt.options, None)
            blksize = int(oack.get("blksize", DEFAULT_BLKSIZE))
            eff_timeout = float(oack.get("timeout", self.timeout))
            worker_sock.settimeout(eff_timeout)

            initial_pkt = encode_oack(oack) if oack else encode_ack(0)
            chunks: list[bytes] = []
            expected_block = 1
            last_received_block = 0
            last_sent = initial_pkt

            worker_sock.sendto(last_sent, client_addr)
            retries = 0
            while not self._stop_event.is_set():
                try:
                    raw_rx, rx_addr = worker_sock.recvfrom(blksize + 16)
                except (TimeoutError, socket.timeout):
                    retries += 1
                    if retries >= self.max_retries:
                        self._record_transfer(
                            direction,
                            filename,
                            mode,
                            client_addr[0],
                            client_addr[1],
                            bytes_transferred,
                            blksize,
                            "error",
                            "Receive timeout",
                            started_at,
                        )
                        return
                    worker_sock.sendto(last_sent, client_addr)
                    continue
                if rx_addr != client_addr:
                    worker_sock.sendto(
                        encode_error(ERR_UNKNOWN_TID, "Unknown transfer ID"), rx_addr
                    )
                    continue
                rx_pkt = decode_tftp_packet(raw_rx)
                if rx_pkt.opcode == ERROR:
                    self._record_transfer(
                        direction,
                        filename,
                        mode,
                        client_addr[0],
                        client_addr[1],
                        bytes_transferred,
                        blksize,
                        "error",
                        rx_pkt.error_message,
                        started_at,
                    )
                    return
                if rx_pkt.opcode != DATA:
                    continue
                retries = 0
                if rx_pkt.block == last_received_block:
                    worker_sock.sendto(encode_ack(last_received_block), client_addr)
                    continue
                if rx_pkt.block != expected_block:
                    continue
                chunks.append(rx_pkt.data)
                bytes_transferred += len(rx_pkt.data)
                last_received_block = rx_pkt.block
                expected_block = (expected_block + 1) & 0xFFFF
                last_sent = encode_ack(rx_pkt.block)
                if len(rx_pkt.data) < blksize:
                    raw_total = b"".join(chunks)
                    final_data = (
                        from_netascii(raw_total) if mode == "netascii" else raw_total
                    )
                    self._write_content(filename, final_data)
                    self._record_transfer(
                        direction,
                        filename,
                        mode,
                        client_addr[0],
                        client_addr[1],
                        bytes_transferred,
                        blksize,
                        "ok",
                        "",
                        started_at,
                    )
                    worker_sock.sendto(last_sent, client_addr)
                    break
                worker_sock.sendto(last_sent, client_addr)
            else:
                self._record_transfer(
                    direction,
                    filename,
                    mode,
                    client_addr[0],
                    client_addr[1],
                    bytes_transferred,
                    blksize,
                    "error",
                    "Server stopped",
                    started_at,
                )

        except TftpProtocolError as exc:
            try:
                worker_sock.sendto(
                    encode_error(exc.error_code, exc.tftp_message), client_addr
                )
            except OSError:
                pass
            self._record_transfer(
                direction,
                filename,
                mode,
                client_addr[0],
                client_addr[1],
                bytes_transferred,
                blksize,
                "error",
                exc.tftp_message,
                started_at,
            )
        except OSError as exc:
            self._record_transfer(
                direction,
                filename,
                mode,
                client_addr[0],
                client_addr[1],
                bytes_transferred,
                blksize,
                "error",
                str(exc),
                started_at,
            )
        finally:
            worker_sock.close()

    def _send_and_wait_ack(
        self,
        worker_sock: socket.socket,
        client_addr: tuple[str, int],
        packet_bytes: bytes,
        expected_ack: int,
    ) -> bool:
        for _ in range(self.max_retries):
            worker_sock.sendto(packet_bytes, client_addr)
            deadline = time.monotonic() + (worker_sock.gettimeout() or self.timeout)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                worker_sock.settimeout(remaining)
                try:
                    raw_rx, rx_addr = worker_sock.recvfrom(512)
                except (TimeoutError, socket.timeout):
                    break
                if rx_addr != client_addr:
                    worker_sock.sendto(
                        encode_error(ERR_UNKNOWN_TID, "Unknown transfer ID"), rx_addr
                    )
                    continue
                rx_pkt = decode_tftp_packet(raw_rx)
                if rx_pkt.opcode == ERROR:
                    return False
                if rx_pkt.opcode == ACK and rx_pkt.block == expected_ack:
                    return True
        return False

    def stop(self) -> None:
        """หยุด TFTP Server และปิดซ็อกเก็ตทั้งหมด"""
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
            workers = list(self._worker_threads)
        for w in workers:
            w.join(timeout=1.0)

    def __enter__(self) -> TftpServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class TftpClient:
    """ไคลเอนต์ TFTP สำหรับรับและส่งไฟล์ผ่าน UDP"""

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = 3,
    ) -> None:
        self.timeout = float(timeout)
        self.retries = max(1, int(retries))

    def _validate_args(self, transfer_mode: str, blksize: int) -> tuple[str, int]:
        norm_mode = transfer_mode.strip().lower()
        if norm_mode not in VALID_TFTP_MODES:
            raise ToolkitValidationError(
                f"Unsupported TFTP mode '{transfer_mode}'.",
                param_name="transfer_mode",
            )
        if not (MIN_BLKSIZE <= int(blksize) <= MAX_BLKSIZE):
            raise ToolkitValidationError(
                f"Invalid TFTP blksize '{blksize}' (must be {MIN_BLKSIZE}-{MAX_BLKSIZE}).",
                param_name="blksize",
            )
        return norm_mode, int(blksize)

    def _build_options(
        self, blksize: int, negotiate_options: bool, tsize: int
    ) -> dict[str, str | int] | None:
        if not negotiate_options:
            return None
        opts: dict[str, str | int] = {"tsize": tsize}
        if blksize != DEFAULT_BLKSIZE:
            opts["blksize"] = blksize
        return opts

    def get(
        self,
        host: str,
        filename: str,
        *,
        port: int = DEFAULT_TFTP_PORT,
        transfer_mode: str = "octet",
        blksize: int = DEFAULT_BLKSIZE,
        negotiate_options: bool = True,
    ) -> TftpTransferResult:
        """ดาวน์โหลดไฟล์จาก TFTP Server (RRQ)"""
        norm_mode, req_blksize = self._validate_args(transfer_mode, blksize)
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            opts = self._build_options(req_blksize, negotiate_options, 0)
            rrq = encode_rrq(filename, mode=norm_mode, options=opts)
            pkt, server_tid = self._send_wait_first(
                sock, (host, port), rrq, max(req_blksize, DEFAULT_BLKSIZE) + 16
            )
            eff_blksize = DEFAULT_BLKSIZE
            negotiated: dict[str, str] = {}

            if pkt.opcode == ERROR:
                raise TftpProtocolError(
                    pkt.error_code,
                    pkt.error_message,
                    reason="not_found"
                    if pkt.error_code == ERR_FILE_NOT_FOUND
                    else "execution_failed",
                )

            if pkt.opcode == OACK:
                negotiated = dict(pkt.options or {})
                if "blksize" in negotiated:
                    eff_blksize = int(negotiated["blksize"])
                pkt = self._send_wait_tid(
                    sock,
                    server_tid,
                    encode_ack(0),
                    eff_blksize + 16,
                    expected_op=DATA,
                    expected_block=1,
                )

            chunks: list[bytes] = []
            blocks = 0
            expected_block = 1
            last_ack_pkt = b""
            while True:
                if pkt.opcode == ERROR:
                    raise TftpProtocolError(pkt.error_code, pkt.error_message)
                if pkt.opcode != DATA:
                    raise TftpProtocolError(
                        ERR_ILLEGAL_OP, f"Unexpected opcode {pkt.opcode}"
                    )
                if pkt.block == expected_block:
                    chunks.append(pkt.data)
                    blocks += 1
                    expected_block = (expected_block + 1) & 0xFFFF
                    last_ack_pkt = encode_ack(pkt.block)
                    sock.sendto(last_ack_pkt, server_tid)
                    if len(pkt.data) < eff_blksize:
                        break
                    pkt = self._recv_next_tid(
                        sock,
                        server_tid,
                        last_ack_pkt,
                        eff_blksize + 16,
                        expected_block,
                    )
                else:
                    sock.sendto(encode_ack(pkt.block), server_tid)
                    pkt = self._recv_next_tid(
                        sock,
                        server_tid,
                        last_ack_pkt,
                        eff_blksize + 16,
                        expected_block,
                    )

            wire_bytes = b"".join(chunks)
            result_data = (
                from_netascii(wire_bytes) if norm_mode == "netascii" else wire_bytes
            )
            return TftpTransferResult(
                direction="RRQ",
                filename=filename,
                mode=norm_mode,
                bytes_transferred=len(wire_bytes),
                blksize=eff_blksize,
                blocks=blocks,
                data=result_data,
                options_negotiated=negotiated,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    def put(
        self,
        host: str,
        filename: str,
        data: bytes,
        *,
        port: int = DEFAULT_TFTP_PORT,
        transfer_mode: str = "octet",
        blksize: int = DEFAULT_BLKSIZE,
        negotiate_options: bool = True,
    ) -> TftpTransferResult:
        """อัปโหลดไฟล์ไปยัง TFTP Server (WRQ)"""
        norm_mode, req_blksize = self._validate_args(transfer_mode, blksize)
        t0 = time.perf_counter()
        wire_payload = to_netascii(data) if norm_mode == "netascii" else bytes(data)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            opts = self._build_options(
                req_blksize, negotiate_options, len(wire_payload)
            )
            wrq = encode_wrq(filename, mode=norm_mode, options=opts)
            pkt, server_tid = self._send_wait_first(sock, (host, port), wrq, 1024)
            eff_blksize = DEFAULT_BLKSIZE
            negotiated: dict[str, str] = {}

            if pkt.opcode == ERROR:
                raise TftpProtocolError(pkt.error_code, pkt.error_message)
            if pkt.opcode == OACK:
                negotiated = dict(pkt.options or {})
                if "blksize" in negotiated:
                    eff_blksize = int(negotiated["blksize"])
            elif pkt.opcode != ACK or pkt.block != 0:
                raise TftpProtocolError(
                    ERR_ILLEGAL_OP, f"Expected ACK(0) or OACK, got {pkt.opcode}"
                )

            offset = 0
            block = 1
            blocks = 0
            total = len(wire_payload)
            while True:
                chunk = wire_payload[offset : offset + eff_blksize]
                data_pkt = encode_data(block, chunk)
                self._send_wait_tid(
                    sock,
                    server_tid,
                    data_pkt,
                    512,
                    expected_op=ACK,
                    expected_block=block,
                )
                blocks += 1
                offset += len(chunk)
                if len(chunk) < eff_blksize:
                    break
                block = (block + 1) & 0xFFFF
                if offset == total and len(chunk) == eff_blksize:
                    zero_pkt = encode_data(block, b"")
                    self._send_wait_tid(
                        sock,
                        server_tid,
                        zero_pkt,
                        512,
                        expected_op=ACK,
                        expected_block=block,
                    )
                    blocks += 1
                    break

            return TftpTransferResult(
                direction="WRQ",
                filename=filename,
                mode=norm_mode,
                bytes_transferred=len(wire_payload),
                blksize=eff_blksize,
                blocks=blocks,
                data=bytes(data),
                options_negotiated=negotiated,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

    def _send_wait_first(
        self,
        sock: socket.socket,
        target_addr: tuple[str, int],
        packet: bytes,
        bufsize: int,
    ) -> tuple[TftpPacket, tuple[str, int]]:
        for _ in range(self.retries):
            try:
                sock.sendto(packet, target_addr)
                raw, addr = sock.recvfrom(bufsize)
                return decode_tftp_packet(raw), (str(addr[0]), int(addr[1]))
            except (TimeoutError, socket.timeout):
                continue
            except PermissionError as exc:
                raise ToolkitExecutionError(
                    f"Permission denied for TFTP {target_addr[0]}:{target_addr[1]}: {exc}",
                    reason="permission_denied",
                ) from exc
            except OSError as exc:
                raise ToolkitExecutionError(
                    f"TFTP network error: {exc}", reason="network_unreachable"
                ) from exc
        raise ToolkitExecutionError(
            f"TFTP request timed out after {self.timeout}s", reason="timeout"
        )

    def _send_wait_tid(
        self,
        sock: socket.socket,
        server_tid: tuple[str, int],
        packet: bytes,
        bufsize: int,
        *,
        expected_op: int,
        expected_block: int,
    ) -> TftpPacket:
        for _ in range(self.retries):
            sock.sendto(packet, server_tid)
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    raw, addr = sock.recvfrom(bufsize)
                except (TimeoutError, socket.timeout):
                    break
                if (str(addr[0]), int(addr[1])) != server_tid:
                    sock.sendto(
                        encode_error(ERR_UNKNOWN_TID, "Unknown transfer ID"), addr
                    )
                    continue
                pkt = decode_tftp_packet(raw)
                if pkt.opcode == ERROR:
                    raise TftpProtocolError(pkt.error_code, pkt.error_message)
                if pkt.opcode == expected_op and pkt.block == expected_block:
                    return pkt
        raise ToolkitExecutionError(
            f"TFTP transfer timed out waiting for block {expected_block}",
            reason="timeout",
        )

    def _recv_next_tid(
        self,
        sock: socket.socket,
        server_tid: tuple[str, int],
        retransmit_pkt: bytes,
        bufsize: int,
        expected_block: int,
    ) -> TftpPacket:
        for _ in range(self.retries):
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    raw, addr = sock.recvfrom(bufsize)
                except (TimeoutError, socket.timeout):
                    break
                if (str(addr[0]), int(addr[1])) != server_tid:
                    sock.sendto(
                        encode_error(ERR_UNKNOWN_TID, "Unknown transfer ID"), addr
                    )
                    continue
                pkt = decode_tftp_packet(raw)
                if pkt.opcode == ERROR:
                    raise TftpProtocolError(pkt.error_code, pkt.error_message)
                if pkt.opcode == DATA:
                    return pkt
            sock.sendto(retransmit_pkt, server_tid)
        raise ToolkitExecutionError(
            f"TFTP transfer timed out waiting for DATA block {expected_block}",
            reason="timeout",
        )
