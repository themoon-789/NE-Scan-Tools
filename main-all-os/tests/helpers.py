"""Shared mocking and isolation helpers for NE_Scan unit tests."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import types
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


def ensure_repo_on_path():
    root_str = str(REPO_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)


ensure_repo_on_path()


@contextlib.contextmanager
def suppress_output():
    """Silence stdout and stderr during tests."""
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


@contextlib.contextmanager
def temp_cwd():
    """Run inside an isolated TemporaryDirectory as current working directory."""
    old_cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as tmpdir:
        os.chdir(tmpdir)
        ensure_repo_on_path()
        import ne_paths
        saved = (ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR)
        # Redirect output/ and data/ into the temp dir so tests never touch the repo
        ne_paths.OUTPUT_DIR = ne_paths.DATA_DIR = os.path.realpath(tmpdir)
        try:
            yield Path(tmpdir)
        finally:
            ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR = saved
            os.chdir(old_cwd)


def load_module_from_path(module_name: str, rel_path: str):
    """Load a Python module by relative path without colliding on module names."""
    abs_path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(module_name, str(abs_path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeCompletedProcess:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeSocket:
    """Configurable socket mock supporting context manager and direct close."""

    def __init__(
        self,
        connect_ex_result=0,
        recv_chunks=None,
        recvfrom_result=(b"SNMP_OK", ("127.0.0.1", 161)),
        sockname=("192.168.1.50", 12345),
        peername=("192.168.1.1", 22),
        connect_error=None,
        recv_error=None,
    ):
        self.connect_ex_result = connect_ex_result
        self.recv_chunks = list(recv_chunks) if recv_chunks is not None else [b""]
        self.recvfrom_result = recvfrom_result
        self.sockname = sockname
        self.peername = peername
        self.connect_error = connect_error
        self.recv_error = recv_error
        self.timeout = None
        self.sent = []
        self.closed = False
        self.bound = None
        self.listening = None
        self.accept_queue = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def settimeout(self, timeout):
        self.timeout = timeout

    def setsockopt(self, *args, **kwargs):
        pass

    def bind(self, addr):
        self.bound = addr

    def listen(self, backlog=5):
        self.listening = backlog

    def accept(self):
        if self.accept_queue:
            item = self.accept_queue.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        raise KeyboardInterrupt()

    def connect(self, addr):
        if self.connect_error:
            raise self.connect_error

    def connect_ex(self, addr):
        if self.connect_error:
            raise self.connect_error
        if callable(self.connect_ex_result):
            return self.connect_ex_result(addr)
        return self.connect_ex_result

    def sendall(self, data):
        self.sent.append(data)

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def sendto(self, data, addr):
        self.sent.append((data, addr))
        return len(data)

    def recv(self, bufsize=1024):
        if self.recv_error:
            raise self.recv_error
        if self.recv_chunks:
            return self.recv_chunks.pop(0)
        return b""

    def recvfrom(self, bufsize=1024):
        if self.recv_error:
            raise self.recv_error
        if isinstance(self.recvfrom_result, BaseException):
            raise self.recvfrom_result
        return self.recvfrom_result

    def getsockname(self):
        return self.sockname

    def getpeername(self):
        return self.peername

    def close(self):
        self.closed = True


class FakePopen:
    """Mock subprocess.Popen yielding stdout lines."""

    def __init__(self, lines=None, wait_error=None):
        self._lines = list(lines or [])
        self._wait_error = wait_error
        self.terminated = False
        self.killed = False
        self.stdout = self

    def readline(self):
        if self._lines:
            return self._lines.pop(0)
        return ""

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        if self._wait_error:
            raise self._wait_error
        return 0

    def kill(self):
        self.killed = True


class FakeHTTPResponse:
    """Mock urllib.request.urlopen response."""

    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self._body = body if isinstance(body, bytes) else body.encode("utf-8")

    def read(self, n=-1):
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def make_fake_paramiko():
    """Build a pure-Python fake paramiko module for scp_server tests."""
    pkg = types.ModuleType("paramiko")
    pkg.OPEN_SUCCEEDED = 0
    pkg.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED = 1
    pkg.AUTH_SUCCESSFUL = 0
    pkg.AUTH_FAILED = 1
    pkg.SFTP_NO_SUCH_FILE = 2
    pkg.SFTP_NOT_A_DIRECTORY = 20
    pkg.SFTP_PERMISSION_DENIED = 3
    pkg.SFTP_FAILURE = 4

    class SFTPServerInterface:
        def __init__(self, server=None, *args, **kwargs):
            self.server = server

    class ServerInterface:
        def __init__(self):
            pass

    class SFTPAttributes:
        def __init__(self):
            self.filename = ""
            self.longname = ""
            self.st_size = 0

        @classmethod
        def from_stat(cls, st):
            obj = cls()
            obj.st_size = st.st_size
            return obj

    class SFTPHandle:
        def __init__(self, flags=0):
            self.flags = flags
            self.filename = ""
            self.readfile = None
            self.writefile = None

        def _set_file_obj(self, fobj):
            self.readfile = fobj
            self.writefile = fobj

    class SFTPServer:
        pass

    class RSAKey:
        def __init__(self, filename=None):
            if filename and Path(filename).read_text(encoding="utf-8", errors="ignore").startswith("INVALID"):
                raise ValueError("Invalid key")
            self.filename = filename

        @classmethod
        def generate(cls, bits):
            return cls()

        def write_private_key_file(self, path):
            Path(path).write_text("FAKE-RSA-PRIVATE-KEY", encoding="utf-8")

    class Transport:
        instances = []

        def __init__(self, sock):
            self.sock = sock
            self.keys = []
            self.server = None
            self._active_checks = 2
            self.closed = False
            self.subsystem_handlers = {}
            Transport.instances.append(self)

        def add_server_key(self, key):
            self.keys.append(key)

        def start_server(self, server=None):
            self.server = server

        def is_active(self):
            if self._active_checks > 0:
                self._active_checks -= 1
                return True
            return False

        def accept(self, timeout=1.0):
            if self._active_checks == 1:
                return object()
            return None

        def set_subsystem_handler(self, name, handler, *args):
            self.subsystem_handlers[name] = (handler, args)

        def close(self):
            self.closed = True

    pkg.SFTPServerInterface = SFTPServerInterface
    pkg.ServerInterface = ServerInterface
    pkg.SFTPAttributes = SFTPAttributes
    pkg.SFTPHandle = SFTPHandle
    pkg.SFTPServer = SFTPServer
    pkg.RSAKey = RSAKey
    pkg.Transport = Transport
    pkg.Channel = object
    pkg.PKey = object
    return pkg
