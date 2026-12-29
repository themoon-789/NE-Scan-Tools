"""Mocked unit tests for extras/siraspaces/scp_server.py (100% function coverage)."""

import logging
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import FakeSocket, load_module_from_path, make_fake_paramiko, suppress_output, temp_cwd


class FakeSCPChannel:
    """In-memory mock of paramiko.Channel for SCP -f and -t tests."""

    def __init__(self, incoming_chunks=None):
        self.incoming = bytearray()
        for c in (incoming_chunks or []):
            self.incoming.extend(c)
        self.sent = bytearray()
        self.stderr = bytearray()
        self.exit_status = None
        self.closed = False
        self.timeout = None
        self.transport = None
        self.close_event = threading.Event()

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        if not self.incoming:
            return b""
        chunk = bytes(self.incoming[:n])
        del self.incoming[:n]
        return chunk

    def send(self, data):
        self.sent.extend(data)
        return len(data)

    def sendall(self, data):
        self.sent.extend(data)

    def send_stderr(self, data):
        self.stderr.extend(data)

    def send_exit_status(self, code):
        self.exit_status = code

    def close(self):
        self.closed = True
        self.close_event.set()


class TestSiraspacesSCPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scp_mod = load_module_from_path("siraspaces_scp_server", "extras/siraspaces/scp_server.py")

    def setUp(self):
        self._saved_state = (
            self.scp_mod.paramiko,
            self.scp_mod.SERVER_HOST,
            self.scp_mod.SERVER_PORT,
            self.scp_mod.SERVER_PATH,
            self.scp_mod.USERNAME,
            self.scp_mod.PASSWORD,
            self.scp_mod.HOST_KEY_PATH,
            self.scp_mod.LOG_FILE,
        )

        self._saved_handlers = list(logging.getLogger().handlers)
        self._saved_level = logging.getLogger().level

    def tearDown(self):
        root_logger = logging.getLogger()
        for h in list(root_logger.handlers):
            if h not in self._saved_handlers:
                root_logger.removeHandler(h)
                try:
                    h.close()
                except Exception:
                    pass
        root_logger.handlers = self._saved_handlers
        root_logger.setLevel(self._saved_level)
        (
            self.scp_mod.paramiko,
            self.scp_mod.SERVER_HOST,
            self.scp_mod.SERVER_PORT,
            self.scp_mod.SERVER_PATH,
            self.scp_mod.USERNAME,
            self.scp_mod.PASSWORD,
            self.scp_mod.HOST_KEY_PATH,
            self.scp_mod.LOG_FILE,
        ) = self._saved_state

    def test_require_paramiko_missing_and_present_and_bases(self):
        # Missing paramiko -> raises actionable RuntimeError
        self.scp_mod.paramiko = None
        with mock.patch.dict(sys.modules, {"paramiko": None}):
            with self.assertRaises(RuntimeError) as cm:
                self.scp_mod.require_paramiko()
            self.assertIn("pip install -r extras/siraspaces/requirements.txt", str(cm.exception))

        # Present fake paramiko -> _ensure_paramiko_bases binds bases cleanly
        fake_pkg = make_fake_paramiko()
        self.scp_mod.paramiko = None
        with mock.patch.dict(sys.modules, {"paramiko": fake_pkg}):
            got = self.scp_mod.require_paramiko()
            self.assertIs(got, fake_pkg)
            sftp_cls, ssh_cls = self.scp_mod._ensure_paramiko_bases()
            self.assertIn(fake_pkg.SFTPServerInterface, sftp_cls.__mro__)
            self.assertIn(fake_pkg.ServerInterface, ssh_cls.__mro__)

    def _close_added_handlers(self):
        root_logger = logging.getLogger()
        for h in list(root_logger.handlers):
            if h not in self._saved_handlers:
                root_logger.removeHandler(h)
                try:
                    h.close()
                except Exception:
                    pass
        root_logger.handlers = self._saved_handlers
        root_logger.setLevel(self._saved_level)

    def test_logging_paths_safe_join_and_human_size(self):
        with temp_cwd() as tmp:
            try:
                log_file = tmp / "logs" / "scp.log"
                self.scp_mod.configure_logging(log_file=str(log_file))
                self.assertTrue(log_file.parent.exists())

                root = self.scp_mod.ensure_root_dir(str(tmp / "root"))
                self.assertTrue(root.is_dir())
                joined = self.scp_mod.safe_join(root, "/sub/image.bin")
                self.assertEqual(joined, (root / "sub" / "image.bin").resolve())
                with self.assertRaises(ValueError):
                    self.scp_mod.safe_join(root, "../../etc/passwd")
            finally:
                self._close_added_handlers()

        self.assertIn("B", self.scp_mod.human_size(500))
        self.assertIn("KB", self.scp_mod.human_size(2048))
        self.assertIn("TB", self.scp_mod.human_size(1024 ** 4 * 2))

    def test_scp_handler_send_receive_and_errors(self):
        with temp_cwd() as tmp:
            root = tmp / "scp_root"
            root.mkdir()
            (root / "ios.bin").write_bytes(b"IOS-IMAGE-DATA")
            handler = self.scp_mod.SCPHandler(str(root))

            # _send_file via handle_exec("scp -f /ios.bin")
            ch_send = FakeSCPChannel(incoming_chunks=[b"\0", b"\0", b"\0"])
            handler.handle_exec(ch_send, "scp -f /ios.bin")
            self.assertEqual(ch_send.exit_status, 0)
            self.assertIn(b"C0", bytes(ch_send.sent))
            self.assertIn(b"IOS-IMAGE-DATA", bytes(ch_send.sent))

            # _receive_file via handle_exec("scp -t /") with T line + C line
            ch_recv = FakeSCPChannel(incoming_chunks=[b"T1700000000 0 1700000000 0\nC0644 5 hello.txt\nworld\0"])
            handler.handle_exec(ch_recv, "scp -t /")
            self.assertEqual(ch_recv.exit_status, 0)
            self.assertEqual((root / "hello.txt").read_bytes(), b"world")

            # Error paths: invalid command, unsupported op, missing file, bad ack, EOF
            ch_bad_cmd = FakeSCPChannel()
            handler.handle_exec(ch_bad_cmd, "ls -la")
            self.assertEqual(ch_bad_cmd.exit_status, 1)

            ch_unsup = FakeSCPChannel()
            handler.handle_exec(ch_unsup, "scp /ios.bin")
            self.assertEqual(ch_unsup.exit_status, 1)

            ch_missing = FakeSCPChannel()
            handler.handle_exec(ch_missing, "scp -f /nope.bin")
            self.assertEqual(ch_missing.exit_status, 1)

            ch_err_ack = FakeSCPChannel(incoming_chunks=[b"\x01remote err\n"])
            with self.assertRaises(self.scp_mod.SCPProtocolError):
                handler._read_ack(ch_err_ack)

            ch_bad_ack = FakeSCPChannel(incoming_chunks=[b"\x09"])
            with self.assertRaises(self.scp_mod.SCPProtocolError):
                handler._read_ack(ch_bad_ack)

            ch_eof = FakeSCPChannel(incoming_chunks=[])
            with self.assertRaises(self.scp_mod.SCPProtocolError):
                handler._read_line(ch_eof)

    def test_sftp_server_and_ssh_server_with_fake_paramiko(self):
        fake_pkg = make_fake_paramiko()
        self.scp_mod.paramiko = fake_pkg
        self.scp_mod._ensure_paramiko_bases()

        with temp_cwd() as tmp:
            root = tmp / "sftp_root"
            root.mkdir()
            (root / "cfg.txt").write_text("hostname R1\n", encoding="utf-8")
            self.scp_mod.SERVER_PATH = str(root)

            sftp = self.scp_mod.SimpleSFTPServer(None)
            items = sftp.list_folder("/")
            self.assertEqual(len(items), 1)
            self.assertEqual(sftp.list_folder("/missing"), fake_pkg.SFTP_NO_SUCH_FILE)
            self.assertEqual(sftp.list_folder("/cfg.txt"), fake_pkg.SFTP_NOT_A_DIRECTORY)
            self.assertIsNotNone(sftp.stat("/cfg.txt"))
            self.assertEqual(sftp.stat("/missing"), fake_pkg.SFTP_NO_SUCH_FILE)

            h_read = sftp.open("/cfg.txt", os.O_RDONLY, None)
            h_read.readfile.close()
            h_write = sftp.open("/new.txt", os.O_WRONLY, None)
            h_write.writefile.close()
            self.assertEqual(sftp.open("/../../escape", os.O_RDONLY, None), fake_pkg.SFTP_PERMISSION_DENIED)

            ssh = self.scp_mod.CiscoSSHServer()
            self.assertEqual(ssh.check_channel_request("session", 0), fake_pkg.OPEN_SUCCEEDED)
            self.assertEqual(ssh.check_channel_request("direct-tcpip", 0), fake_pkg.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
            self.assertEqual(ssh.check_auth_password(self.scp_mod.USERNAME, self.scp_mod.PASSWORD), fake_pkg.AUTH_SUCCESSFUL)
            self.assertEqual(ssh.check_auth_password("bad", "wrong"), fake_pkg.AUTH_FAILED)
            self.assertEqual(ssh.get_allowed_auths("cisco"), "password")

            ch_sub = FakeSCPChannel()
            ch_sub.transport = fake_pkg.Transport(FakeSocket())
            self.assertTrue(ssh.check_channel_subsystem_request(ch_sub, "sftp"))
            self.assertFalse(ssh.check_channel_subsystem_request(ch_sub, "bad"))

            # Nested reject() via non-scp exec
            ch_rej = FakeSCPChannel()
            self.assertTrue(ssh.check_channel_exec_request(ch_rej, b"show version"))
            self.assertTrue(ch_rej.close_event.wait(timeout=2.0))
            self.assertIn(b"Command not supported", bytes(ch_rej.stderr))

            # Nested run_scp() via scp exec
            ch_scp = FakeSCPChannel(incoming_chunks=[b"\0", b"\0", b"\0"])
            self.assertTrue(ssh.check_channel_exec_request(ch_scp, b"scp -f /cfg.txt"))
            self.assertTrue(ch_scp.close_event.wait(timeout=2.0))
            self.assertEqual(ch_scp.exit_status, 0)

    def test_host_key_handle_client_parse_args_and_main(self):
        fake_pkg = make_fake_paramiko()
        self.scp_mod.paramiko = fake_pkg

        with temp_cwd() as tmp:
            try:
                key_path = tmp / "host.pem"
                key = self.scp_mod.load_or_create_host_key(str(key_path))
                self.assertTrue(key_path.exists())
                # Reload valid key
                self.scp_mod.load_or_create_host_key(str(key_path))
                # Regenerate invalid key
                key_path.write_text("INVALID", encoding="utf-8")
                self.scp_mod.load_or_create_host_key(str(key_path))

                # handle_client
                client_sock = FakeSocket()
                with mock.patch("extras.siraspaces.scp_server.time.sleep" if "extras.siraspaces.scp_server" in sys.modules else "time.sleep"):
                    with mock.patch.object(self.scp_mod.time, "sleep"):
                        self.scp_mod.handle_client(client_sock, key)
                self.assertTrue(client_sock.closed)

                # parse_args
                args = self.scp_mod.parse_args(["--host", "127.0.0.1", "--port", "2222", "--root", str(tmp), "--user", "u", "--password", "p", "--key", str(key_path), "--log", str(tmp / "l.log")])
                self.assertEqual(args.port, 2222)
                self.assertEqual(args.user, "u")

                # main: missing paramiko -> sys.exit(1)
                self.scp_mod.paramiko = None
                with mock.patch.dict(sys.modules, {"paramiko": None}), suppress_output():
                    with self.assertRaises(SystemExit) as cm:
                        self.scp_mod.main(["--port", "2222", "--root", str(tmp), "--key", str(key_path), "--log", str(tmp / "l.log")])
                    self.assertEqual(cm.exception.code, 1)

                # main: PermissionError on port < 1024 -> sys.exit(1)
                self.scp_mod.paramiko = fake_pkg
                bad_srv = FakeSocket()
                bad_srv.bind = mock.MagicMock(side_effect=PermissionError("denied"))
                with mock.patch.object(self.scp_mod.socket, "socket", return_value=bad_srv), suppress_output() as (out, _):
                    with self.assertRaises(SystemExit) as cm:
                        self.scp_mod.main(["--port", "22", "--root", str(tmp), "--key", str(key_path), "--log", str(tmp / "l.log")])
                    self.assertEqual(cm.exception.code, 1)
                    self.assertIn("--port 2222", out.getvalue())

                # main: happy path accepting one client then KeyboardInterrupt
                (tmp / "sample.bin").write_bytes(b"123")
                srv_sock = FakeSocket()
                cli_sock = FakeSocket()
                done_evt = threading.Event()
                orig_handle_client = self.scp_mod.handle_client
                def wrapped_handle(sock, hk):
                    try:
                        orig_handle_client(sock, hk)
                    finally:
                        done_evt.set()
                srv_sock.accept_queue = [(cli_sock, ("127.0.0.1", 55555))]
                with mock.patch.object(self.scp_mod.socket, "socket", return_value=srv_sock), \
                     mock.patch.object(self.scp_mod.time, "sleep"), \
                     mock.patch.object(self.scp_mod, "handle_client", side_effect=wrapped_handle), \
                     suppress_output():
                    self.scp_mod.main(["--port", "2222", "--root", str(tmp), "--key", str(key_path), "--log", str(tmp / "l.log")])
                    self.assertTrue(done_evt.wait(timeout=2.0))
            finally:
                self._close_added_handlers()


if __name__ == "__main__":
    unittest.main()
