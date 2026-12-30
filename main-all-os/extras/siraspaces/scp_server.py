#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cisco-compatible SSH Server with SCP (exec) + SFTP
- รองรับ Cisco NX-OS/IOS-XE/IOS-XR copy scp://... และ sftp://...
- แก้ปัญหา "exec request failed on channel 0" โดยจัดการ exec channel อย่างถูกต้อง
- ส่ง/รับไฟล์ตาม SCP protocol (ACK, headers, data) แบบ non-interactive

Author: สำหรับ siraspaces (ปรับปรุงเฉพาะงาน Cisco)
"""

from __future__ import annotations

import argparse
import hmac
import os
import secrets
import sys
import socket
import threading
import logging
from pathlib import Path
import stat
import time
import shlex

try:
    import paramiko
except ImportError:
    paramiko = None

# =========== Configuration ===========
BASE_DIR = Path(__file__).resolve().parent


def _resolve_runtime_dir() -> Path:
    """Resolve writable runtime directory for SCP root, host key, and log files."""
    custom_home = os.environ.get("NE_SCAN_HOME", "").strip()
    if custom_home:
        return Path(custom_home).resolve() / "data" / "scp_server"
    if not getattr(sys, "frozen", False) and os.access(BASE_DIR, os.W_OK):
        return BASE_DIR
    try:
        import ne_paths

        return Path(ne_paths.DATA_DIR) / "scp_server"
    except Exception:
        return Path.home() / "Documents" / "NE_Scan" / "data" / "scp_server"


_RUNTIME_DIR = _resolve_runtime_dir()
_DEFAULT_FILES_DIR = _RUNTIME_DIR / "files" if _RUNTIME_DIR != BASE_DIR else (BASE_DIR / "files")
SERVER_HOST = '0.0.0.0'
SERVER_PORT = int(os.environ.get("SIRASPACES_PORT", "22"))
SERVER_PATH = os.environ.get("SIRASPACES_ROOT", str(_DEFAULT_FILES_DIR))
MAX_FILE_SIZE = int(os.environ.get("SIRASPACES_MAX_FILE_SIZE", str(2 * 1024 * 1024 * 1024)))

USERNAME = os.environ.get("SIRASPACES_USER", "cisco")
_ENV_PASSWORD = os.environ.get("SIRASPACES_PASSWORD")
_PASSWORD_AUTO_GENERATED = not bool(_ENV_PASSWORD)
PASSWORD = _ENV_PASSWORD if _ENV_PASSWORD else secrets.token_urlsafe(16)
_AUTO_PASSWORD_VALUE = PASSWORD if _PASSWORD_AUTO_GENERATED else None
_AUTO_PASSWORD_PRINTED = False
HOST_KEY_PATH = str(_RUNTIME_DIR / "server_host_key.pem")

LOG_FILE = str(_RUNTIME_DIR / "cisco_scp_sftp_server.log")
LOG_LEVEL = logging.INFO
# ====================================

# =========== Logging ===========
logger = logging.getLogger("CiscoSCPServer")


def configure_logging(log_file=None, level=None):
    """Configure file and stdout logging without import-time side effects."""
    target_log = LOG_FILE if log_file is None else log_file
    target_level = LOG_LEVEL if level is None else level
    log_path = Path(target_log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=target_level,
        format='%(asctime)s - %(levelname)s - %(threadName)s - %(message)s',
        handlers=[
            logging.FileHandler(str(log_path), encoding='utf-8'),
            logging.StreamHandler(sys.stdout),
        ],
        force=True,
    )
    logger.setLevel(target_level)


def require_paramiko():
    """Ensure paramiko is available, importing lazily if needed."""
    global paramiko
    if paramiko is None:
        try:
            import paramiko as _paramiko
        except ImportError as exc:
            raise RuntimeError(
                "Missing required dependency 'paramiko'. "
                "Install optional siraspaces dependencies with: "
                "pip install -r extras/siraspaces/requirements.txt"
            ) from exc
        paramiko = _paramiko
    return paramiko


_SFTPServerBase = getattr(paramiko, "SFTPServerInterface", object)
_SSHServerBase = getattr(paramiko, "ServerInterface", object)


def _ensure_paramiko_bases():
    """Bind paramiko interface bases onto SimpleSFTPServer and CiscoSSHServer."""
    global SimpleSFTPServer, CiscoSSHServer
    pkg = require_paramiko()
    sftp_base = getattr(pkg, "SFTPServerInterface", object)
    ssh_base = getattr(pkg, "ServerInterface", object)

    if isinstance(sftp_base, type) and sftp_base is not object and sftp_base not in SimpleSFTPServer.__mro__:
        try:
            SimpleSFTPServer.__bases__ = (sftp_base,)
        except TypeError:
            ns = {k: v for k, v in SimpleSFTPServer.__dict__.items() if k not in ("__dict__", "__weakref__")}
            SimpleSFTPServer = type("SimpleSFTPServer", (sftp_base,), ns)

    if isinstance(ssh_base, type) and ssh_base is not object and ssh_base not in CiscoSSHServer.__mro__:
        try:
            CiscoSSHServer.__bases__ = (ssh_base,)
        except TypeError:
            ns = {k: v for k, v in CiscoSSHServer.__dict__.items() if k not in ("__dict__", "__weakref__")}
            CiscoSSHServer = type("CiscoSSHServer", (ssh_base,), ns)

    return SimpleSFTPServer, CiscoSSHServer
# ==============================


# =========== Utilities ===========
def ensure_root_dir(path: str) -> Path:
    root = Path(path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def safe_join(root: Path, req_path: str) -> Path:
    """
    Map remote request path (e.g. '/nxos.bin' or 'nxos.bin') into SERVER_PATH safely.
    Prevents path traversal.
    """
    # strip leading slash
    if req_path.startswith('/'):
        req_path = req_path[1:]
    # Normalize
    candidate = (root / req_path).resolve()
    candidate.relative_to(root)  # raises ValueError if escapes root
    return candidate


def human_size(num):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if num < 1024.0:
            return f"{num:3.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} TB"
# ================================


# =========== SCP Protocol ===========
class SCPProtocolError(Exception):
    pass


class SCPHandler:
    """
    Minimal SCP protocol handler (both -f and -t) compatible with Cisco copy scp://
    Reference: scp(1) protocol (simple "rcp" style)
    """

    def __init__(self, root_path: str, max_file_size: int | None = None):
        self.root = ensure_root_dir(root_path)
        self.max_file_size = MAX_FILE_SIZE if max_file_size is None else max_file_size

    # ----- ACK helpers -----
    def _send_ack(self, channel: paramiko.Channel):
        channel.send(b'\0')

    def _read_byte(self, channel: paramiko.Channel, timeout=30):
        channel.settimeout(timeout)
        b = channel.recv(1)
        if not b:
            raise SCPProtocolError("Unexpected EOF while reading byte")
        return b

    def _read_ack(self, channel: paramiko.Channel):
        b = self._read_byte(channel)
        if b == b'\0':  # OK
            return
        # 1 or 2 indicate error and fatal error
        if b in (b'\x01', b'\x02'):
            # read error message until newline
            msg = b''
            while True:
                c = channel.recv(1)
                if not c or c == b'\n':
                    break
                msg += c
            raise SCPProtocolError(f"Remote error: {msg.decode(errors='ignore')}")
        # else unexpected
        raise SCPProtocolError(f"Invalid ACK byte: {b!r}")

    def _read_line(self, channel: paramiko.Channel):
        line = b''
        while True:
            c = channel.recv(1)
            if not c:
                raise SCPProtocolError("Unexpected EOF while reading line")
            if c == b'\n':
                break
            line += c
        return line.decode('utf-8', errors='ignore')

    # ----- send (server is source; client requested -f) -----
    def _send_file(self, channel: paramiko.Channel, request_path: str):
        """
        Serve a single file to client per scp -f <path>
        Sequence:
          (client)  \0
          (server)  C<mode> <size> <name>\n
          (client)  \0
          (server)  <data>
          (server)  \0
          (client)  \0
        """
        try:
            target = safe_join(self.root, request_path)
        except Exception:
            raise SCPProtocolError("Access denied")

        if not target.exists() or not target.is_file():
            raise SCPProtocolError("File not found")

        st = target.stat()
        mode = stat.S_IMODE(st.st_mode)
        size = st.st_size
        name = target.name

        logger.info(f"[SCP SEND] {target} ({human_size(size)})")

        # Wait initial client ack
        self._read_ack(channel)

        # Send header "C<mode> <size> <name>\n"
        header = f"C{mode:04o} {size} {name}\n"
        channel.send(header.encode('utf-8'))

        # Wait client ack
        self._read_ack(channel)

        # Send file data
        with open(target, 'rb') as f:
            while True:
                chunk = f.read(32768)
                if not chunk:
                    break
                channel.sendall(chunk)

        # Send end marker and wait final ack
        self._send_ack(channel)
        self._read_ack(channel)

        logger.info("[SCP SEND] completed")

    # ----- receive (server is sink; client requested -t) -----
    def _receive_file(self, channel: paramiko.Channel, dest_dir: str):
        """
        Receive a single file from client per scp -t [dest]
        Sequence:
          (server)  \0
          (client)  [T<mtime> <atime>\n] (optional)
          (client)  C<mode> <size> <name>\n
          (server)  \0
          (client)  <data>
          (client)  \0
          (server)  \0
        """
        # Ready
        self._send_ack(channel)

        # The client may send a T line first; handle it
        line = self._read_line(channel)
        if line and line.startswith('T'):
            # ignore timestamps, ack
            self._send_ack(channel)
            line = self._read_line(channel)

        if not line.startswith('C'):
            raise SCPProtocolError(f"Invalid header: {line}")

        # Parse C line
        # C<mode> <size> <name>
        try:
            _, rest = line[0], line[1:]
            parts = rest.strip().split(' ', 2)
            mode_str, size_str, name = parts
            size = int(size_str)
            mode = int(mode_str, 8)
        except Exception:
            raise SCPProtocolError(f"Malformed header: {line}")

        if size < 0 or size > self.max_file_size:
            raise SCPProtocolError(f"Invalid file size: {size}")

        if not name or name in ('.', '..') or '/' in name or '\\' in name or '\x00' in name:
            raise SCPProtocolError(f"Invalid filename: {name}")

        try:
            # Map destination
            dest_path = safe_join(self.root, (dest_dir.strip('/') + '/' + name) if dest_dir else name)
        except Exception:
            raise SCPProtocolError("Access denied")

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        logger.info(f"[SCP RECV] -> {dest_path} ({human_size(size)})")

        # Tell client to start sending
        self._send_ack(channel)

        # Receive data
        received = 0
        with open(dest_path, 'wb') as f:
            while received < size:
                chunk = channel.recv(min(32768, size - received))
                if not chunk:
                    raise SCPProtocolError("Unexpected EOF during data")
                f.write(chunk)
                received += len(chunk)

        # Expect end 0 byte from client, then respond ack
        end = self._read_byte(channel)
        if end != b'\0':
            raise SCPProtocolError(f"Expected end marker, got: {end!r}")

        # Set safe mode (no setuid/exec; best-effort on Windows)
        try:
            os.chmod(dest_path, mode & 0o644)
        except Exception:
            pass

        self._send_ack(channel)
        logger.info("[SCP RECV] completed")

    # ----- public entrypoint -----
    def handle_exec(self, channel: paramiko.Channel, command: str):
        """
        Handle an incoming 'scp ...' exec request on the given channel.
        """
        logger.info(f"[EXEC] {command}")
        try:
            argv = shlex.split(command)
        except Exception:
            argv = command.split()

        if not argv or argv[0] != 'scp':
            channel.send_stderr(b'Invalid command\n')
            channel.send_exit_status(1)
            channel.close()
            return

        # Recognize flags and path
        # -f : send file to client (client pulls)
        # -t : receive file from client (client pushes)
        # We ignore -p/-r/-d for simplicity, support flat files only
        send_mode = '-f' in argv
        recv_mode = '-t' in argv

        # last token is expected to be path
        path_arg = ''
        for tok in reversed(argv):
            if not tok.startswith('-') and tok != 'scp':
                path_arg = tok
                break

        try:
            if send_mode:
                self._send_file(channel, path_arg)
                channel.send_exit_status(0)
            elif recv_mode:
                # For -t, path can be a directory (remote sink); we accept and store file in that dir
                # NX‑OS typically sends "" or relative; safe_join handles
                dest_dir = path_arg
                self._receive_file(channel, dest_dir)
                channel.send_exit_status(0)
            else:
                channel.send_stderr(b'Unsupported SCP operation\n')
                channel.send_exit_status(1)
        except SCPProtocolError as e:
            msg = f"SCP protocol error: {e}\n"
            logger.error(msg.strip())
            try:
                # Send error to peer per scp protocol then exit 1
                channel.send(b'\x01' + msg.encode('utf-8'))
            except Exception:
                pass
            channel.send_exit_status(1)
        except Exception as e:
            msg = f"SCP internal error: {e}\n"
            logger.exception("Unhandled SCP error")
            try:
                channel.send(b'\x02' + msg.encode('utf-8'))
            except Exception:
                pass
            channel.send_exit_status(1)
        finally:
            try:
                channel.close()
            except Exception:
                pass
# =====================================


# =========== SFTP Server ===========
class SimpleSFTPServer(_SFTPServerBase):
    """
    Minimal SFTP server: list, stat, open read/write.
    """

    def __init__(self, server, *args, **kwargs):
        if paramiko is not None:
            _ensure_paramiko_bases()
        if object in SimpleSFTPServer.__bases__:
            super(self.__class__, self).__init__()
        else:
            super(self.__class__, self).__init__(server, *args, **kwargs)
        self.root = ensure_root_dir(SERVER_PATH)

    def _realpath(self, path: str):
        if path is None or not isinstance(path, str) or "\x00" in path:
            return None
        if path.startswith('/'):
            path = path[1:]
        try:
            real = (self.root / path).resolve()
            real.relative_to(self.root)
        except Exception:
            return None
        return real

    def list_folder(self, path):
        real = self._realpath(path)
        if real is None or not real.exists():
            return paramiko.SFTP_NO_SUCH_FILE
        if not real.is_dir():
            return paramiko.SFTP_NOT_A_DIRECTORY

        try:
            out = []
            for p in real.iterdir():
                attr = paramiko.SFTPAttributes.from_stat(p.stat())
                attr.filename = p.name
                # build longname (cosmetic)
                isdir = p.is_dir()
                perm = 'drwxr-xr-x' if isdir else '-rw-r--r--'
                mtime_str = time.strftime('%b %d %H:%M', time.localtime(p.stat().st_mtime))
                attr.longname = f"{perm} 1 user user {p.stat().st_size:>8} {mtime_str} {p.name}"
                out.append(attr)
            return out
        except Exception as e:
            logger.error(f"SFTP list error for {path}: {e}")
            return paramiko.SFTP_FAILURE

    def stat(self, path):
        real = self._realpath(path)
        if real is None or not real.exists():
            return paramiko.SFTP_NO_SUCH_FILE
        try:
            return paramiko.SFTPAttributes.from_stat(real.stat())
        except Exception:
            return paramiko.SFTP_FAILURE

    lstat = stat

    def open(self, path, flags, attr):
        real = self._realpath(path)
        if real is None:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            real.parent.mkdir(parents=True, exist_ok=True)
            # map flags to mode (check O_APPEND before O_WRONLY/O_RDWR to avoid truncation)
            if flags & os.O_APPEND:
                mode = 'a+b' if (flags & os.O_RDWR) else 'ab'
            elif flags & os.O_WRONLY:
                mode = 'r+b' if real.exists() and not (flags & os.O_TRUNC) else 'wb'
            elif flags & os.O_RDWR:
                mode = 'r+b' if real.exists() and not (flags & os.O_TRUNC) else 'w+b'
            else:
                mode = 'rb'
            fobj = open(real, mode)
            h = paramiko.SFTPHandle()
            h.filename = str(real)
            h.flags = flags
            h._set_file_obj(fobj)
            logger.info(f"SFTP open: {real} ({mode})")
            return h
        except Exception as e:
            logger.error(f"SFTP open error for {path}: {e}")
            return paramiko.SFTP_FAILURE
# ==================================


# =========== SSH Server ===========
class CiscoSSHServer(_SSHServerBase):
    """
    SSH ServerInterface that supports:
      - password auth (USERNAME/PASSWORD)
      - session channel
      - exec request for 'scp ...'
      - sftp subsystem
    """

    def __init__(self):
        super(self.__class__, self).__init__()
        self.scp = SCPHandler(SERVER_PATH)

    def check_channel_request(self, kind, chanid):
        # Cisco uses 'session' for exec/scp and sftp
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        if not username or not password or not USERNAME or not PASSWORD:
            logger.warning(f"Auth FAIL for {username or '<empty>'}")
            return paramiko.AUTH_FAILED
        user_ok = hmac.compare_digest(str(username).encode('utf-8'), str(USERNAME).encode('utf-8'))
        pass_ok = hmac.compare_digest(str(password).encode('utf-8'), str(PASSWORD).encode('utf-8'))
        if user_ok and pass_ok:
            logger.info(f"Auth OK: {username}")
            return paramiko.AUTH_SUCCESSFUL
        logger.warning(f"Auth FAIL for {username}")
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_subsystem_request(self, channel, name):
        if name == 'sftp':
            logger.info("SFTP subsystem requested")
            # Attach SFTP handler on this transport
            try:
                transport = channel.transport
                transport.set_subsystem_handler('sftp', paramiko.SFTPServer, SimpleSFTPServer)
                return True
            except Exception as e:
                logger.error(f"SFTP handler error: {e}")
                return False
        return False

    def check_channel_exec_request(self, channel, command):
        """
        Accept 'scp ...' exec and process in a background thread.
        DO NOT close channel here; let handler finish and close.
        """
        # Command is bytes
        cmd = command.decode('utf-8', errors='ignore')
        if not cmd.startswith('scp '):
            logger.warning(f"Unsupported exec: {cmd}")
            # Return True (accepted) then immediately send error/exit on the channel
            def reject():
                try:
                    channel.send_stderr(b'Command not supported\n')
                    channel.send_exit_status(1)
                finally:
                    try:
                        channel.close()
                    except Exception:
                        pass
            threading.Thread(target=reject, daemon=True, name="ExecReject").start()
            return True

        # Handle SCP in separate thread
        def run_scp():
            try:
                self.scp.handle_exec(channel, cmd)
            except Exception as e:
                logger.exception(f"SCP fatal: {e}")
                try:
                    channel.send_stderr(b'SCP fatal error\n')
                    channel.send_exit_status(1)
                except Exception:
                    pass
            finally:
                try:
                    channel.close()
                except Exception:
                    pass

        threading.Thread(target=run_scp, daemon=True, name="SCPExec").start()
        return True
# ==================================


# =========== Host Key / Listener ===========
def load_or_create_host_key(path: str) -> paramiko.PKey:
    pkg = require_paramiko()
    if os.path.exists(path):
        try:
            return pkg.RSAKey(filename=path)
        except Exception:
            logger.warning("Existing host key invalid, regenerating...")
    key = pkg.RSAKey.generate(2048)
    key.write_private_key_file(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    logger.info(f"Host key generated: {path}")
    return key


def handle_client(sock: socket.socket, host_key: paramiko.PKey):
    pkg = require_paramiko()
    _ensure_paramiko_bases()
    transport = None
    addr = None
    try:
        addr = sock.getpeername()
        logger.info(f"Connection from {addr}")
        transport = pkg.Transport(sock)
        transport.add_server_key(host_key)
        server = CiscoSSHServer()
        transport.start_server(server=server)

        # Keep accepting channels until transport closes
        while transport.is_active():
            chan = transport.accept(timeout=1.0)
            if chan is not None:
                logger.info("Session channel accepted")
            time.sleep(0.05)
    except Exception as e:
        logger.error(f"Client error {addr}: {e}")
    finally:
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass
# ===========================================


def parse_args(argv=None):
    """Parse CLI flags for SCP/SFTP server configuration."""
    parser = argparse.ArgumentParser(
        description="Cisco-compatible SCP/SFTP Server (siraspaces)"
    )
    parser.add_argument("--host", default=SERVER_HOST, help=f"Listen address (default: {SERVER_HOST})")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help=f"Listen port (default: {SERVER_PORT})")
    parser.add_argument("--root", default=SERVER_PATH, help=f"Server root directory (default: {SERVER_PATH})")
    parser.add_argument("--user", default=USERNAME, help=f"SSH username (default: {USERNAME})")
    parser.add_argument(
        "--password",
        default=None,
        help="SSH password (default: SIRASPACES_PASSWORD env var or auto-generated)",
    )
    parser.add_argument("--key", default=HOST_KEY_PATH, help=f"Host key file path (default: {HOST_KEY_PATH})")
    parser.add_argument("--log", default=LOG_FILE, help=f"Log file path (default: {LOG_FILE})")
    return parser.parse_args(argv)


def main(argv=None):
    global SERVER_HOST, SERVER_PORT, SERVER_PATH, USERNAME, PASSWORD, HOST_KEY_PATH, LOG_FILE
    global _AUTO_PASSWORD_PRINTED

    args = parse_args(argv)
    SERVER_HOST = args.host
    SERVER_PORT = args.port
    SERVER_PATH = args.root
    USERNAME = args.user
    HOST_KEY_PATH = args.key
    LOG_FILE = args.log

    if args.password is not None:
        if not args.password:
            print("❌ SSH password cannot be empty.", file=sys.stderr)
            sys.exit(1)
        PASSWORD = args.password
        password_auto_generated = False
    else:
        env_pw = os.environ.get("SIRASPACES_PASSWORD")
        if env_pw:
            PASSWORD = env_pw
            password_auto_generated = False
        elif not PASSWORD:
            PASSWORD = secrets.token_urlsafe(16)
            password_auto_generated = True
        else:
            password_auto_generated = _PASSWORD_AUTO_GENERATED and (PASSWORD == _AUTO_PASSWORD_VALUE)

    if not USERNAME:
        print("❌ SSH username cannot be empty.", file=sys.stderr)
        sys.exit(1)

    configure_logging(log_file=LOG_FILE, level=LOG_LEVEL)

    try:
        require_paramiko()
        _ensure_paramiko_bases()
    except RuntimeError as exc:
        print(f"❌ {exc}", file=sys.stderr)
        sys.exit(1)

    root = ensure_root_dir(SERVER_PATH)

    print("=" * 70)
    print(" Cisco-compatible SCP/SFTP Server ".center(70, '='))
    print("=" * 70)
    print(f"📁 Server Path : {root}")
    print(f"🛡️  Listen     : {SERVER_HOST}:{SERVER_PORT}")
    if password_auto_generated and not _AUTO_PASSWORD_PRINTED:
        print(f"👤 Credentials : {USERNAME}/{PASSWORD} (auto-generated)")
        _AUTO_PASSWORD_PRINTED = True
    elif password_auto_generated:
        print(f"👤 Credentials : {USERNAME}/******** (auto-generated)")
    else:
        print(f"👤 Credentials : {USERNAME}/******** (configured)")
    print(f"🔑 Host Key    : {HOST_KEY_PATH}")
    print("=" * 70)

    # List files for convenience
    try:
        files = [p for p in root.iterdir() if p.is_file()]
        if files:
            print("Available files:")
            for p in files:
                print(f"  - {p.name:40s} ({human_size(p.stat().st_size)})")
        else:
            print("No files yet in server directory.")
    except Exception:
        pass

    # Prepare key
    host_key = load_or_create_host_key(HOST_KEY_PATH)

    # Listener
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((SERVER_HOST, SERVER_PORT))
        srv.listen(50)
    except PermissionError:
        print(f"\n❌ Permission denied on port {SERVER_PORT}")
        if SERVER_PORT < 1024:
            print("   • Privileged ports (< 1024) require root/Administrator privileges")
            print("   • Or run with --port 2222 / SIRASPACES_PORT=2222 (and update Cisco command with 'port 2222')")
        else:
            print("   • Check OS/firewall permissions or use another port with --port")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Cannot start server: {e}")
        sys.exit(1)

    logger.info(f"Server listening on {SERVER_HOST}:{SERVER_PORT}")
    print("\n✅ Server running! Press Ctrl+C to stop.\n")

    try:
        while True:
            client, addr = srv.accept()
            t = threading.Thread(
                target=handle_client,
                args=(client, host_key),
                daemon=True,
                name=f"Client-{addr[0]}:{addr[1]}"
            )
            t.start()
    except KeyboardInterrupt:
        print("\n👋 Server shutdown by user")
    finally:
        try:
            srv.close()
        except Exception:
            pass


if __name__ == '__main__':
    main()