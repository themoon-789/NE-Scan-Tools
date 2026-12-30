# tests/test_cisco_tools.py
# -*- coding: utf-8 -*-
"""Mocked tests covering 100% of functions/methods in utilities/tools.py."""

import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from tests.cisco_test_helpers import (
    FakeConsole,
    FakeSSHChannel,
    FakeSSHClient,
    ensure_cisco_path,
    isolated_cisco_env,
    make_device_entry,
)

ensure_cisco_path()
import utilities.deps as deps  # noqa: E402
import utilities.tools as tools  # noqa: E402


class TestCiscoToolsCore(unittest.TestCase):
    """Cover Common, IOS, IOSXE, LazyConsole/MissingDependencyError in tools.py."""

    def test_check_os_and_header_and_rprint_and_missing_dep(self):
        with isolated_cisco_env() as (_, common, _):
            with patch.object(tools.os, "name", "posix"):
                common.check_os()
                self.assertEqual(common.clear_screen, "clear")
                self.assertEqual(common.os_slash, "/")
            with patch.object(tools.os, "name", "nt"):
                common.check_os()
                self.assertEqual(common.clear_screen, "cls")
                self.assertEqual(common.os_slash, "\\")
            with patch.object(tools.os, "name", "java"):
                with self.assertRaises(SystemExit):
                    common.check_os()

            common.os_slash = "/"
            common.get_header("title")
            common.rprint([("Hello", "green"), (" world", "")], newline=True)

            # Missing rich dependency triggers MissingDependencyError
            with patch.object(tools, "Text", None), patch(
                "utilities.deps.require_dependency", side_effect=deps.MissingDependencyError("no rich")
            ):
                with self.assertRaises(deps.MissingDependencyError):
                    common.rprint([("x", "")])

    def test_get_device_ip_and_ip_interface_helpers(self):
        with isolated_cisco_env() as (tmpdir, common, _):
            # Populate >5 IPs to exercise multi-column table padding
            ip_file = os.path.join(tmpdir, "resources", "devices_ip.txt")
            with open(ip_file, "w", encoding="utf-8") as fh:
                for i in range(1, 8):
                    fh.write(f"10.0.0.{i}\n")
            common.get_device_ip(printout=True, flush=True)
            self.assertEqual(len(common.device_ip), 7)

            # Missing file -> SystemExit
            os.remove(ip_file)
            common.device_ip = {}
            with self.assertRaises(SystemExit):
                common.get_device_ip(printout=False, flush=True)

            # Empty IP file -> SystemExit on max(len(col))
            with open(ip_file, "w", encoding="utf-8") as fh:
                fh.write("# only comments\n")
            common.device_ip = {}
            with self.assertRaises(SystemExit):
                common.get_device_ip(printout=True, flush=True)

        # IP & interface formatters
        c = tools.Common()
        self.assertTrue(c.is_valid_ip_format("192.168.1.1"))
        self.assertTrue(c.is_valid_ip_format("192.168.1.1-5; 192.168.1.10-192.168.1.12"))
        self.assertFalse(c.is_valid_ip_format("192.168.1.300"))
        self.assertFalse(c.is_valid_ip_format("192.168.1.1-300"))
        self.assertFalse(c.is_valid_ip_format("192.168.1.1-bad"))
        self.assertFalse(c.is_valid_ip_format("not-an-ip"))
        self.assertFalse(c.is_valid_ip_format("192.168.1.1-192.168.1.300"))

        self.assertEqual(
            c.expand_ip_list("192.168.1.1;192.168.1.2-3;192.168.1.5-192.168.1.6"),
            ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.5", "192.168.1.6"],
        )
        self.assertEqual(
            c.expand_interface_list("Gi0/0/1-2;Te1/0/5;InvalidIface"),
            ["Gi0/0/1", "Gi0/0/2", "Te1/0/5", "InvalidIface"],
        )

    def test_action_confirm_and_remove_pycache_dirs(self):
        with isolated_cisco_env() as (_, common, _):
            with patch.object(tools, "timedInput", side_effect=[("maybe", False), ("YES", False)]):
                self.assertTrue(common.actionConfirm("Confirm"))
            with patch.object(tools, "timedInput", return_value=("no", False)):
                self.assertFalse(common.actionConfirm("Confirm"))
            with patch.object(tools, "timedInput", return_value=("", True)):
                with self.assertRaises(SystemExit):
                    common.actionConfirm("Confirm")

        # Test real remove_pycache_dirs strictly inside a fresh TemporaryDirectory
        raw_common = tools.Common()
        with tempfile.TemporaryDirectory() as tmpdir:
            nested = os.path.join(tmpdir, "sub", "__pycache__")
            os.makedirs(nested, exist_ok=True)
            with open(os.path.join(nested, "x.pyc"), "wb") as fh:
                fh.write(b"0")
            raw_common.remove_pycache_dirs(tmpdir)
            self.assertFalse(os.path.exists(nested))

    def test_loaders_and_initialize_and_authen_check(self):
        with isolated_cisco_env() as (tmpdir, common, _):
            # Baseline commands <=30 and >30
            common.get_baseline_commands(printout=True)
            self.assertEqual(common.show_commands, ["show version", "show ip route"])

            common.show_commands = [f"show cmd {i}" for i in range(32)]
            common.get_baseline_commands(printout=True)

            # Deploy commands
            common.load_deploy_command()
            self.assertIn("hostname SW1", common.deploy_commands)

            # Loaders: ok then skipped
            self.assertEqual(common.load_credential()[0], True)
            self.assertEqual(common.load_credential()[0], True)
            common.sessions_limit = ""
            self.assertEqual(common.load_ssh()[0], True)
            common.sessions_limit = "4"
            self.assertEqual(common.load_ssh()[0], True)
            common.baseline_dir = ""
            self.assertEqual(common.load_result_path()[0], True)
            self.assertEqual(common.load_result_path()[0], True)
            common.sessions_limit = ""
            self.assertEqual(common.load_session()[0], True)
            self.assertEqual(common.load_session()[0], True)

            common.load_image()
            self.assertIn("2960L", common.image_info_inventory)
            self.assertEqual(common.get_inventory_image("WS-C2960L-24TS")[1], "IOS")
            self.assertEqual(common.get_inventory_image("UNKNOWN-PID")[0], "-")

            common.image_info_inventory = ""
            with patch.object(common, "load_image"):
                self.assertEqual(common.get_inventory_image("2960L")[0], "-")

            common.load_remote()
            self.assertEqual(common.ftp_server, "10.0.0.50")
            common.load_remote()  # skipped branch

            # initialize() success
            common.username = ""
            common.sessions_limit = ""
            common.baseline_dir = ""
            common.device_ip = {"192.168.1.1": make_device_entry()}
            fake_conn = FakeSSHChannel()
            with patch.object(common, "secure_ssh", return_value=(fake_conn, True, "")):
                self.assertTrue(common.initialize())
            self.assertTrue(fake_conn.closed)

            # authen_check bypassed and failed
            common.bypass_authen = True
            self.assertTrue(common.authen_check()[0])
            common.bypass_authen = False
            with patch.object(common, "secure_ssh", return_value=(None, False, "Auth failed")):
                self.assertFalse(common.authen_check()[0])

            # initialize() failure branch (remove_pycache_dirs returns None so `and exit(1)` short-circuits)
            common.username = ""
            os.remove(os.path.join(tmpdir, "information", "credential.json"))
            self.assertFalse(common.initialize())

            # Missing file error branches for loaders
            os.remove(os.path.join(tmpdir, "resources", "baseline_commands.txt"))
            common.show_commands = []
            with self.assertRaises(SystemExit):
                common.get_baseline_commands(printout=False)

            os.remove(os.path.join(tmpdir, "resources", "deploy_commands.txt"))
            with self.assertRaises(SystemExit):
                common.load_deploy_command()

            os.remove(os.path.join(tmpdir, "information", "images.json"))
            with self.assertRaises(SystemExit):
                common.load_image()

            os.remove(os.path.join(tmpdir, "config", "remoteServer.json"))
            common.ftp_server = ""
            with self.assertRaises(SystemExit):
                common.load_remote()

            os.remove(os.path.join(tmpdir, "config", "configSSH.json"))
            common.sessions_limit = ""
            self.assertFalse(common.load_ssh()[0])
            os.remove(os.path.join(tmpdir, "config", "resultPATH.json"))
            common.baseline_dir = ""
            self.assertFalse(common.load_result_path()[0])
            os.remove(os.path.join(tmpdir, "config", "configSessions.json"))
            common.sessions_limit = ""
            self.assertFalse(common.load_session()[0])

            common.launching_start()
            common.co_work = True
            common.launching_start()

    def test_ssh_and_command_methods(self):
        with isolated_cisco_env() as (_, common, _):
            common.device_ip = {"10.1.1.1": make_device_entry()}
            common.username = "u"
            common.password = "p"
            common.enable = "en"

            # Missing paramiko -> MissingDependencyError
            with patch.object(tools, "SSHClient", None), patch(
                "utilities.deps.require_dependency", side_effect=deps.MissingDependencyError("no paramiko")
            ):
                with self.assertRaises(deps.MissingDependencyError):
                    common.secure_ssh("10.1.1.1")

            # Success with privileged enable flow ('>' then 'Password:' then '#')
            chan = FakeSSHChannel(recv_chunks=[b"Switch>", b"Password:", b"Switch#"])
            client = FakeSSHClient(channel=chan)
            with patch.object(tools, "SSHClient", return_value=client), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                conn, ok, err = common.secure_ssh("10.1.1.1")
            self.assertTrue(ok)
            self.assertEqual(err, "")
            self.assertIn("enable\n", chan.sent)
            self.assertTrue(common.is_ssh_connection_alive(conn))
            self.assertTrue(common.is_ssh_alive(conn))
            self.assertFalse(common.is_ssh_alive(None))

            # Inactive transport / send error
            bad_chan = FakeSSHChannel(active=False)
            self.assertFalse(common.is_ssh_connection_alive(bad_chan))
            bad_chan.send = MagicMock(side_effect=RuntimeError("closed"))
            bad_chan._transport._active = True
            self.assertFalse(common.is_ssh_connection_alive(bad_chan))

            # Retry / error paths in secure_ssh
            with patch.object(tools, "SSHClient", return_value=FakeSSHClient(connect_side_effect=tools.AuthenticationException("bad"))), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                conn, ok, err = common.secure_ssh("10.1.1.1", max_retries=2, retry_delay=0)
            self.assertFalse(ok)
            self.assertIn("Authentication failed", err)

            with patch.object(tools, "SSHClient", return_value=FakeSSHClient(connect_side_effect=tools.SSHException("ssh err"))), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                _, ok, err = common.secure_ssh("10.1.1.1", max_retries=1, retry_delay=0)
            self.assertFalse(ok)
            self.assertIn("SSH error", err)

            with patch.object(tools, "SSHClient", return_value=FakeSSHClient(connect_side_effect=socket.timeout("t"))), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                _, ok, err = common.secure_ssh("10.1.1.1", max_retries=1, retry_delay=0)
            self.assertFalse(ok)
            self.assertIn("Connection timed out", err)

            with patch.object(tools, "SSHClient", return_value=FakeSSHClient(connect_side_effect=RuntimeError("other"))), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                _, ok, err = common.secure_ssh("10.1.1.1", max_retries=1, retry_delay=0)
            self.assertFalse(ok)

            # Shell invocation exception
            bad_shell_client = FakeSSHClient()
            bad_shell_client.invoke_shell = MagicMock(side_effect=RuntimeError("shell fail"))
            with patch.object(tools, "SSHClient", return_value=bad_shell_client), patch.object(
                tools, "AutoAddPolicy", return_value=object()
            ):
                _, ok, err = common.secure_ssh("10.1.1.1", max_retries=1)
            self.assertFalse(ok)
            self.assertIn("Shell invocation failed", err)

            # promts_check timeout and generic exception
            timeout_chan = FakeSSHChannel(recv_chunks=[socket.timeout("timed out")])
            _, ok, err = common.promts_check(timeout_chan, "#")
            self.assertFalse(ok)
            self.assertIn("Timeout", err)

            err_chan = FakeSSHChannel(recv_chunks=[RuntimeError("boom")])
            _, ok, err = common.promts_check(err_chan, "#")
            self.assertFalse(ok)
            self.assertIn("boom", err)

            # send_command: dead conn reconnect fail, valid command, error keyword
            with patch.object(common, "secure_ssh", return_value=(None, False, "down")):
                _, ok, err = common.send_command("10.1.1.1", "R1", None, "show ver", "#", logging=True)
            self.assertFalse(ok)

            ok_chan = FakeSSHChannel(recv_chunks=[b"show ver\nCisco IOS\nR1#"])
            out, ok, _ = common.send_command("10.1.1.1", "R1", ok_chan, "show ver", "#", logging=True)
            self.assertTrue(ok)
            self.assertIn("Cisco IOS", out)

            err_out_chan = FakeSSHChannel(recv_chunks=[b"% Invalid input\nR1#"])
            _, ok, err = common.send_command("10.1.1.1", "R1", err_out_chan, "bad", "#", logging=False)
            self.assertFalse(ok)

    def test_formatting_and_text_and_ftp_and_build_success(self):
        with isolated_cisco_env() as (_, common, _):
            common.highlight_blue = ["Member"]
            self.assertEqual(str(common.format_cell("-")), "-")
            self.assertIn("None", str(common.format_cell("▇▇▇▇ None. ▇▇▇▇")))
            self.assertIn("Failed", str(common.format_cell("▇▇▇ Failed. ▇▇▇")))
            self.assertIn("Passed", str(common.format_cell("▇▇▇ Passed. ▇▇▇")))
            self.assertIn("Done", str(common.format_cell("▇▇▇▇ Done. ▇▇▇▇")))
            self.assertIn("✅", str(common.format_cell("✅ ok")))
            self.assertIn("error", str(common.format_cell("error happened")))
            self.assertIn("custom", str(common.format_cell("custom", text_color="cyan")))
            self.assertIn("plain", str(common.format_cell("plain")))

            styled = common.format_style([["Active", "Standby", "Member", "-", "Provisioned", "other"], "single"])
            self.assertIn("Active", str(styled))

            self.assertEqual(common.remove_text_before("abc:def", ":", True), ":def")
            self.assertEqual(common.remove_text_before("abc:def", ":", False), "def")
            self.assertEqual(common.remove_text_after("abc:def", ":", True), "abc:")
            self.assertEqual(common.remove_text_after("abc:def", ":", False), "abc")

            common.ftp_server = "10.0.0.50"
            common.ftp_user = "u"
            common.ftp_pass = "p"
            fake_ftp = MagicMock()
            fake_ftp.nlst.return_value = ["ios.bin"]
            with patch("ftplib.FTP", return_value=fake_ftp):
                self.assertTrue(common.ftp_check_file_exists("ios.bin")[0])
                self.assertFalse(common.ftp_check_file_exists("missing.bin")[0])
            with patch("ftplib.FTP", side_effect=OSError("ftp down")):
                self.assertFalse(common.ftp_check_file_exists("ios.bin")[0])

            t_done = threading.Thread(target=lambda: None)
            t_done.start()
            t_done.join()
            self.assertIn("100%", str(common.build_success([t_done], 10)))

    def test_cisco_parsing_and_connectivity_and_ios_classes(self):
        with isolated_cisco_env() as (_, common, _):
            common.device_ip = {"10.1.1.1": make_device_entry()}
            conn = FakeSSHChannel()

            # get_hostname cached, prompt-parsed, and fallback
            with patch.object(common, "send_command", return_value=("SW1#", True, "")):
                self.assertEqual(common.get_hostname("10.1.1.1", conn, update=True), "SW1")
                self.assertEqual(common.get_hostname("10.1.1.1", conn, update=False), "SW1")

            common.device_ip["10.1.1.1"]["hostname"] = ""
            with patch.object(
                common,
                "send_command",
                side_effect=[
                    ("", True, ""),
                    ("", True, ""),
                    ("no prompt", True, ""),
                    ("hostname SW-RUN\n", True, ""),
                ],
            ):
                self.assertEqual(common.get_hostname("10.1.1.1", conn, update=True), "SW-RUN")

            # show_version Bundle, Install, Unknown, fail
            bundle_out = (
                "Cisco IOS Software, Version 15.2(7)E12, RELEASE SOFTWARE\n"
                'System image file is "flash:/c2960l-universalk9-mz.152-7.E12.bin"\n'
                "ROM: Bootstrap program is C2960L boot loader 15.2(7r)E1\n"
                "SW1 uptime is 2 weeks, 3 days, 4 hours, 5 minutes\n"
                "System returned to ROM by power-on at 10:20:30 UTC Mon Jan 01 2024\n"
            )
            with patch.object(common, "send_command", return_value=(bundle_out, True, "")):
                ok, ver = common.show_version("10.1.1.1", "SW1", conn)
            self.assertTrue(ok)
            self.assertEqual(ver["mode"], "Bundle")

            install_out = (
                "Cisco IOS-XE Software, Version 17.12.05, RELEASE SOFTWARE\n"
                'System image file is "flash:packages.conf"\n'
                "BOOTLDR: Version 17.12.5r\n"
                "System returned to ROM by reload\n"
                "System restarted at 12:00:00 UTC Tue Feb 02 2024\n"
            )
            with patch.object(common, "send_command", return_value=(install_out, True, "")):
                ok, ver = common.show_version("10.1.1.1", "SW1", conn)
            self.assertTrue(ok)
            self.assertEqual(ver["mode"], "Install")

            with patch.object(common, "send_command", return_value=("", False, "10.1.1.1: err")):
                ok, _ = common.show_version("10.1.1.1", "SW1", conn)
            self.assertFalse(ok)

            # show_license (both paths)
            with patch.object(
                common,
                "send_command",
                side_effect=[
                    ("PID:C9200,SN:ABC123", True, ""),
                    ("Smart Licensing is ENABLED", True, ""),
                    ("Feature: network-advantage", True, ""),
                    ("Feature: network-advantage", True, ""),
                    ("Status: IN USE", True, ""),
                    ("License Type: Perpetual", True, ""),
                ],
            ):
                ok, lic = common.show_license("10.1.1.1", "SW1", conn)
            self.assertTrue(ok)
            self.assertEqual(lic["smart_license"], "Enabled")

            with patch.object(
                common,
                "send_command",
                side_effect=[
                    ("", False, "err"),
                    ("", False, "err"),
                    ("", False, "err"),
                    ("Name: lanbase\nType: Permanent\nState: Active\n", True, ""),
                ],
            ), patch.object(common, "get_pid_sn", return_value=("-", "-", "2960L", "SN1")):
                ok, lic = common.show_license("10.1.1.1", "SW1", conn)
            self.assertTrue(ok)

            # check_stack & get_pid_sn & type_storage & get_storage_info
            stack_out = (
                "1 1 C9200L-24P FDO1234 aabb.ccdd.eeff V01 17.12.05\n"
                "2 1 C9200L-24P FDO5678 aabb.ccdd.ee00 V01 17.12.05\n"
                "*1 Active 15 Ready\n"
                "2 Standby 14 Ready\n"
            )
            with patch.object(common, "send_command", return_value=(stack_out, True, "")):
                ch, pr, pids, sns = common.get_pid_sn("10.1.1.1", conn, "SW1")
            self.assertEqual(len(ch), 2)

            common.device_ip["10.1.1.1"]["storage_name"] = ""
            with patch.object(
                common,
                "send_command",
                side_effect=[
                    ("Directory of flash:/", True, ""),
                    (stack_out, True, ""),
                ],
            ):
                common.type_storage("10.1.1.1", conn, "SW1")
            self.assertEqual(common.device_ip["10.1.1.1"]["storage_name"], "flash:")

            with patch.object(
                common,
                "send_command",
                return_value=("1000000000 bytes total (400000000 bytes free)", True, ""),
            ):
                totals, frees, usages = common.get_storage_info("10.1.1.1", conn, "SW1", ["flash:", "Check Failed"])
            self.assertEqual(totals[0], "1000.00")
            self.assertEqual(totals[1], "-")

            # query_route
            route_out = (
                "Routing Table: VRF_A\n"
                "     10.0.0.0/24 is subnetted, 1 subnets\n"
                "C    10.0.0.0 is directly connected, GigabitEthernet0/1\n"
                "S    10.1.0.0 [1/0] via 10.0.0.1\n"
                "B    10.2.0.0 [20/0] via 10.0.0.2, 01:00:00\n"
                "m    10.3.0.0 [251/0] via 10.0.0.3, 00:10:00\n"
                "n    10.4.0.0 [1/0] via 10.0.0.4\n"
                "O E2 10.5.0.0/24 [110/20] via 10.0.0.5, 00:05:00, Gi0/2\n"
                "     via 10.0.0.6\n"
                "SW1#\n"
            )
            with patch.object(common, "promts_check", return_value=(route_out, True, "")):
                ok, routes = common.query_route(conn, "SW1")
            self.assertTrue(ok)
            self.assertIn("10.5.0.0/24", routes)

            # process_upload, save_config, telnet_func
            common.ftp_user = "u"
            common.ftp_pass = "p"
            common.ftp_server = "10.0.0.50"
            with patch.object(
                common,
                "send_command",
                side_effect=[
                    ("Password:", True, ""),
                    ("vrf ", True, ""),
                    ("Confirm (y/n)?", True, ""),
                    ("SW1#", True, ""),
                ],
            ):
                ok, _ = common.process_upload("10.1.1.1", "SW1", conn, "img.bin", "flash:", "Mgmt")
            self.assertTrue(ok)

            with patch.object(common, "send_command", return_value=("Error: Timed out", True, "")):
                ok, err = common.process_upload("10.1.1.1", "SW1", conn, "img.bin", "flash:", "default")
            self.assertFalse(ok)
            self.assertEqual(err, "Timeout")

            with patch.object(common, "send_command", side_effect=[("Destination filename?", True, ""), ("SW1#", True, "")]), patch.object(
                common, "promts_check", return_value=("SW1#", True, "")
            ):
                self.assertTrue(common.save_config("10.1.1.1", conn, "SW1"))

            with patch.object(common, "send_command", return_value=("", True, "")):
                common.telnet_func("10.1.1.1", conn, "SW1", mode="all")
            self.assertEqual(common.device_ip["10.1.1.1"]["vty"], "all")

            # icmp_ping, check_ssh, check_telnet
            with patch.object(tools, "ping", side_effect=[12.3, None, RuntimeError("err")]):
                self.assertEqual(common.icmp_ping("10.1.1.1"), "⬆")
                self.assertEqual(common.icmp_ping("10.1.1.1"), "-")
                self.assertEqual(common.icmp_ping("10.1.1.1"), "-")

            mock_sock = MagicMock()
            mock_sock.__enter__ = MagicMock(return_value=mock_sock)
            mock_sock.__exit__ = MagicMock(return_value=False)
            with patch("socket.create_connection", side_effect=[mock_sock, OSError("refused"), mock_sock, OSError("refused")]):
                self.assertEqual(common.check_ssh("10.1.1.1"), "⬆")
                self.assertEqual(common.check_ssh("10.1.1.1"), "-")
                self.assertEqual(common.check_telnet("10.1.1.1"), "⬆")
                self.assertEqual(common.check_telnet("10.1.1.1"), "-")

            common.device_ip["10.1.1.1"]["status"] = False
            common.device_ip["10.1.1.1"]["progress"]["on_progress"] = False
            common.co_work = True
            self.assertEqual(common.icmp_ping("10.1.1.1"), "▇ skip ▇")
            self.assertEqual(common.check_ssh("10.1.1.1"), "▇ skip ▇")
            self.assertEqual(common.check_telnet("10.1.1.1"), "▇ skip ▇")
            common.co_work = False
            self.assertEqual(common.icmp_ping("10.1.1.1"), "-")
            self.assertEqual(common.check_ssh("10.1.1.1"), "-")
            self.assertEqual(common.check_telnet("10.1.1.1"), "-")

            # IOS & IOSXE
            ios_obj = tools.IOS()
            iosxe_obj = tools.IOSXE()
            iosxe_obj.install("10.1.1.1", conn, "SW1", "flash:")
            with patch.object(common, "send_command", return_value=("boot system flash:/img.bin", True, "")), patch.object(
                common, "save_config", return_value=True
            ):
                ok, _ = ios_obj.install("10.1.1.1", conn, "SW1", "img.bin", "flash:")
                self.assertTrue(ok)
            with patch.object(common, "send_command", return_value=("other.bin", True, "")), patch.object(
                common, "save_config", return_value=True
            ):
                ok, _ = ios_obj.install("10.1.1.1", conn, "SW1", "img.bin", "flash:")
                self.assertFalse(ok)
            with patch.object(common, "send_command", return_value=("", False, "err")):
                ok, msg = ios_obj.install("10.1.1.1", conn, "SW1", "img.bin", "flash:")
                self.assertFalse(ok)
                self.assertIn("Error saving config", msg)

            common.reset_status()
            self.assertTrue(common.device_ip["10.1.1.1"]["status"])

    def test_m3_security_and_bug_regressions(self):
        with isolated_cisco_env() as (tmpdir, common, _):
            common.device_ip = {"10.1.1.1": make_device_entry()}
            common.username = "u"
            common.password = "SecretPass123!"
            common.enable = "EnablePass456!"
            common.ftp_pass = "FtpSecret789!"

            # QA-08: authen_check sets bool True (not a 2-tuple)
            fake_conn = FakeSSHChannel()
            with patch.object(common, "secure_ssh", return_value=(fake_conn, True, "")):
                ok_auth, _ = common.authen_check()
                self.assertTrue(ok_auth)
                self.assertIs(common.bypass_authen, True)

            # QA-09: send_command handles send() exception cleanly without UnboundLocalError
            err_send_conn = FakeSSHChannel()
            err_send_conn.send = MagicMock(side_effect=OSError("Timeout while sending"))
            _, ok_cmd, err_cmd = common.send_command("10.1.1.1", "R1", err_send_conn, "show ver", "#", logging=False)
            self.assertFalse(ok_cmd)
            self.assertIn("Connection error", err_cmd)

            # QA-10: single-member stack retains PID and writes "serial" key
            common.device_ip["10.1.1.1"]["properties"]["stack_switch"] = True
            common.device_ip["10.1.1.1"]["properties"]["switch_number"] = {
                "1": {"pid": "C9200L-24P", "serial": "FDO9999", "role": "Active", "priority": "15", "state": "Ready"}
            }
            with patch.object(common, "check_stack"):
                ch, pr, pids, sns = common.get_pid_sn("10.1.1.1", fake_conn, "SW1")
            self.assertEqual(len(ch), 1)
            self.assertEqual(common.device_ip["10.1.1.1"]["pid"], "C9200L-24P")
            self.assertEqual(common.device_ip["10.1.1.1"]["serial"], "FDO9999")

            # Single non-stack device fallback also populates "serial" key
            common.device_ip["10.1.1.2"] = make_device_entry()
            with patch.object(common, "check_stack"), patch.object(
                common, "send_command", return_value=("PID: C2960L-24TS , VID: V01 , SN: FOC1234\n", True, "")
            ):
                common.get_pid_sn("10.1.1.2", fake_conn, "SW2")
            self.assertEqual(common.device_ip["10.1.1.2"]["pid"], "C2960L-24TS")
            self.assertEqual(common.device_ip["10.1.1.2"]["serial"], "FOC1234")

            # SEC-07: secure_ssh loads system host keys and uses RejectPolicy / WarningPolicy
            for strict_val, expected_attr in ((True, "RejectPolicy"), (False, "WarningPolicy")):
                with self.subTest(strict_host_key=strict_val):
                    client = FakeSSHClient(channel=FakeSSHChannel(recv_chunks=[b"SW1#"]))
                    client.load_system_host_keys = MagicMock()
                    client.set_missing_host_key_policy = MagicMock()
                    pol_obj = object()
                    with patch.object(tools, "SSHClient", return_value=client), \
                         patch.object(tools, expected_attr, return_value=pol_obj, create=True):
                        _, ok_ssh, _ = common.secure_ssh("10.1.1.1", strict_host_key=strict_val)
                        self.assertTrue(ok_ssh)
                        client.load_system_host_keys.assert_called_once()
                        client.set_missing_host_key_policy.assert_called_once_with(pol_obj)

            # SEC-08 & SEC-17: session_log redacts credentials/URL passwords (incl. '@') & inline short passwords & sanitizes hostname
            common.password = "ab"
            common.session_log(
                "10.1.1.1",
                "../../evil_host",
                "copy ftp://ftpuser:p@ssword@10.0.0.4/c.bin flash:\n"
                "copy ftp://ftpuser:FtpSecret789!@10.0.0.50/img.bin flash:\n"
                "Password: ab\nEnablePass456!\n",
            )
            safe_log = os.path.join(tmpdir, "baseline", "evil_host_10.1.1.1", "session_log.txt")
            self.assertTrue(os.path.isfile(safe_log))
            with open(safe_log, "r", encoding="utf-8") as fh:
                logged = fh.read()
            self.assertNotIn("p@ssword", logged)
            self.assertNotIn("FtpSecret789!", logged)
            self.assertNotIn("Password: ab", logged)
            self.assertNotIn("EnablePass456!", logged)
            self.assertIn("Password: ****", logged)
            self.assertIn("ftp://ftpuser:****@10.0.0.4/c.bin", logged)

            # resolve_writable_base: NE_SCAN_HOME, writable parentdir, frozen/read-only -> ne_paths, fallback
            with patch.dict(os.environ, {"NE_SCAN_HOME": os.path.join(tmpdir, "ne_home")}, clear=False):
                self.assertEqual(
                    common.resolve_writable_base(tmpdir),
                    os.path.join(os.path.abspath(os.path.join(tmpdir, "ne_home")), "data", "cisco_ios"),
                )
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NE_SCAN_HOME", None)
                self.assertEqual(common.resolve_writable_base(tmpdir), tmpdir)
                import ne_paths
                with patch.object(sys, "frozen", True, create=True):
                    self.assertEqual(common.resolve_writable_base(tmpdir), os.path.join(ne_paths.DATA_DIR, "cisco_ios"))
                with patch.object(sys, "frozen", True, create=True), \
                     patch.dict(sys.modules, {"ne_paths": None}):
                    self.assertTrue(common.resolve_writable_base(tmpdir).endswith(os.path.join("NE_Scan", "data", "cisco_ios")))


if __name__ == "__main__":
    unittest.main()
