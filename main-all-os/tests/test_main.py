"""Mocked unit tests for main.py (100% function coverage)."""

import json
import sys
import unittest
from unittest import mock

import main
from tests.helpers import FakeCompletedProcess, FakeSocket, suppress_output, temp_cwd


class TestMain(unittest.TestCase):
    def test_clear_screen_and_banner_and_check_scripts(self):
        with mock.patch("main.os.system") as m_sys, suppress_output() as (out, _):
            main.clear_screen()
            main.print_banner()
            m_sys.assert_called_once()
            self.assertIn("Network Security Toolkit", out.getvalue())

        with mock.patch("main.is_beta", return_value=True), \
             mock.patch("main.format_version_banner", return_value="v2.7.0-beta.2026123001 [BETA]"), \
             suppress_output() as (out, _):
            main.print_banner()
            self.assertIn("[BETA]", out.getvalue())

        self.assertEqual(main.check_scripts(), [])

        with mock.patch("main.os.path.exists", return_value=False):
            missing = main.check_scripts()
            self.assertEqual(len(missing), len(main.REQUIRED_SCRIPTS))

    def test_run_script_menu_script_and_sudo_script(self):
        with mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(0)) as m_run:
            res = main.run_script("port_scanner.py", ["-t", "10.0.0.1"])
            self.assertEqual(res.returncode, 0)
            self.assertIn("-t", m_run.call_args[0][0])

        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(0)) as m_run:
            main.run_script("port_scanner.py", ["-t", "10.0.0.1"])
            self.assertEqual(m_run.call_args[0][0][1:3], ["--run-module", "port_scanner.py"])

        with mock.patch("main.run_script", return_value=FakeCompletedProcess(2)), suppress_output() as (out, _):
            res = main._run_menu_script("x.py")
            self.assertEqual(res.returncode, 2)
            self.assertIn("status code 2", out.getvalue())

        with mock.patch("main.platform.system", return_value="Darwin"), \
             mock.patch("main.subprocess.run") as m_run:
            main.run_sudo_script("bcast_simple.py", ["-i", "en0"])
            self.assertEqual(m_run.call_args[0][0][0], "sudo")

        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch("main.platform.system", return_value="Windows"), \
             mock.patch("main.subprocess.run") as m_run:
            main.run_sudo_script("bcast_simple.py", ["-i", "eth0"])
            self.assertEqual(m_run.call_args[0][0][1:3], ["--run-module", "bcast_simple.py"])

        with mock.patch("main.platform.system", return_value="Windows"), \
             mock.patch("main.subprocess.run", side_effect=FileNotFoundError("no exe")), suppress_output() as (out, _):
            main.run_sudo_script("bcast_simple.py")
            self.assertIn("Error running script", out.getvalue())

        with mock.patch("main.platform.system", return_value="Linux"), \
             mock.patch("main.subprocess.run", side_effect=KeyboardInterrupt):
            main.run_sudo_script("bcast_simple.py")

    def test_show_main_menu_and_quick_full_scan(self):
        with mock.patch("main.check_scripts", return_value=["missing.py"]), \
             mock.patch("main.socket.socket", return_value=FakeSocket(sockname=("10.10.10.5", 1234))), \
             mock.patch("main.is_beta", return_value=True), \
             suppress_output() as (out, _):
            main.show_main_menu()
            txt = out.getvalue()
            self.assertIn("[BETA]", txt)
            self.assertIn("[C]", txt)
            self.assertIn("[D]", txt)
            self.assertIn("[E]", txt)
            self.assertIn("[F]", txt)
            self.assertIn("missing.py", txt)

        with mock.patch("main.socket.socket", side_effect=OSError("no net")):
            lip, s24, scope = main.get_local_subnet_hint()
            self.assertEqual(lip, "127.0.0.1")
            self.assertEqual(s24, "192.168.1.0/24")
            self.assertEqual(scope, "Loopback")

        with mock.patch("main.run_script") as m_run, suppress_output():
            main.quick_full_scan("192.168.1.10")
            self.assertEqual(m_run.call_count, 2)

    def test_ping_host_get_mac_is_port_open_get_service(self):
        # ping succeeds on Windows, Darwin, Linux
        for plat in ("Windows", "Darwin", "Linux"):
            with mock.patch("main.platform.system", return_value=plat), \
                 mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(0)):
                self.assertTrue(main.ping_host("192.168.1.1"))

        # ping fails -> TCP port fallback succeeds
        with mock.patch("main.subprocess.run", side_effect=OSError("no ping")), \
             mock.patch("main.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(main.ping_host("192.168.1.2"))

        # ping fails, port fails -> ARP fallback succeeds
        with mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(1)), \
             mock.patch("main.socket.socket", return_value=FakeSocket(connect_ex_result=1)), \
             mock.patch("main.get_mac", return_value="AA:BB:CC:DD:EE:FF"):
            self.assertTrue(main.ping_host("192.168.1.3"))

        # all fail
        with mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(1)), \
             mock.patch("main.socket.socket", side_effect=OSError("fail")), \
             mock.patch("main.get_mac", return_value="N/A"):
            self.assertFalse(main.ping_host("192.168.1.4"))

        # get_mac
        with mock.patch("main.subprocess.run", return_value=FakeCompletedProcess(0, stdout="? (192.168.1.1) at a:b:c:d:e:f")):
            self.assertEqual(main.get_mac("192.168.1.1"), "0A:0B:0C:0D:0E:0F")
        with mock.patch("main.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(main.get_mac("192.168.1.1"), "N/A")

        # is_port_open
        with mock.patch("main.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(main.is_port_open("192.168.1.1", 80))
        with mock.patch("main.socket.socket", side_effect=OSError("err")):
            self.assertFalse(main.is_port_open("192.168.1.1", 80))

        self.assertEqual(main.get_service(22), "SSH")
        self.assertEqual(main.get_service(65000), "Unknown")

    def test_subnet_full_scan(self):
        with temp_cwd() as tmp:
            # Invalid subnet
            with suppress_output() as (out, _):
                main.subnet_full_scan("bad_subnet")
                self.assertIn("Invalid subnet", out.getvalue())

            # Empty online hosts
            with mock.patch("main.ping_host", return_value=False), suppress_output() as (out, _):
                main.subnet_full_scan("192.168.1.0/30")
                self.assertIn("ไม่พบอุปกรณ์ออนไลน์", out.getvalue())

            # Online hosts with dangerous ports -> writes JSON inside temp_cwd
            with mock.patch("main.ping_host", side_effect=lambda ip: ip == "192.168.1.1"), \
                 mock.patch("main.get_mac", return_value="AA:BB:CC:11:22:33"), \
                 mock.patch("main.is_port_open", side_effect=lambda ip, p: p in (22, 23, 80)), \
                 suppress_output():
                main.subnet_full_scan("192.168.1.0/30")
            files = list(tmp.glob("subnet_scan_*.json"))
            self.assertEqual(len(files), 1)
            data = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(data["online_hosts"], 1)
            self.assertEqual(data["results"][0]["open_ports"], [22, 23, 80])

        # QA-04: _ip_sort_key handles IPv4, IPv6, and invalid strings safely
        mixed = ["invalid", "fe80::1", "192.168.1.10", "192.168.1.2"]
        ordered = sorted(mixed, key=main._ip_sort_key)
        self.assertEqual(ordered, ["192.168.1.2", "192.168.1.10", "fe80::1", "invalid"])

    def test_main_cli_modes(self):
        cases = [
            (["main.py", "-t", "192.168.1.1", "-m", "port"], "port_scanner.py"),
            (["main.py", "-t", "192.168.1.1", "-m", "vuln"], "vuln_scanner.py"),
            (["main.py", "-t", "192.168.1.1", "-m", "net-dev"], "net_device_audit.py"),
            (["main.py", "-m", "win"], "windows_audit.py"),
            (["main.py", "-t", "192.168.1.0/24", "-m", "map"], "network_mapper.py"),
            (["main.py", "-m", "cisco"], "CiscoIOS"),
            (["main.py", "-m", "scp-server", "--", "--port", "2222"], "scp_server.py"),
            (["main.py", "-m", "lookup", "-t", "8.8.8.8"], "lookup_tool.py"),
            (["main.py", "-m", "update", "--", "--check"], "updater.py"),
            (["main.py", "-m", "sec"], "security_monitor.py"),
            (["main.py", "-t", "192.168.1.1", "-m", "net"], "network_scanner.py"),
        ]
        for argv, expected in cases:
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch("main.clear_screen"), \
                 mock.patch("main.print_banner"), \
                 mock.patch("main.run_script", return_value=FakeCompletedProcess(0)) as m_run, \
                 suppress_output():
                main.main()
                self.assertIn(expected, m_run.call_args[0][0])

        # net / full with subnet CIDR
        with mock.patch.object(sys, "argv", ["main.py", "-t", "192.168.1.0/30", "-m", "net"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.subnet_full_scan") as m_sub, suppress_output():
            main.main()
            m_sub.assert_called_once_with("192.168.1.0/30")

        with mock.patch.object(sys, "argv", ["main.py", "-t", "192.168.1.0/30", "-m", "full"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.subnet_full_scan") as m_sub, suppress_output():
            main.main()
            m_sub.assert_called_once_with("192.168.1.0/30")

        with mock.patch.object(sys, "argv", ["main.py", "-t", "192.168.1.1", "-m", "full"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.quick_full_scan") as m_q, suppress_output():
            main.main()
            m_q.assert_called_once_with("192.168.1.1")

        # Nonzero exit code propagation & Windows branch & extra args error
        with mock.patch.object(sys, "argv", ["main.py", "-m", "cisco"]), \
             mock.patch("main.platform.system", return_value="Windows"), \
             mock.patch("main.os.system"), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.run_script", return_value=FakeCompletedProcess(3)), suppress_output():
            with self.assertRaises(SystemExit) as cm:
                main.main()
            self.assertEqual(cm.exception.code, 3)

        with mock.patch.object(sys, "argv", ["main.py", "--version"]), suppress_output() as (out, _):
            main.main()
            self.assertIn("NE_Scan v", out.getvalue())

        with mock.patch.object(sys, "argv", ["main.py", "-m", "toolkit", "--", "--help"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.run_script", return_value=FakeCompletedProcess(0)) as m_run:
            main.main()
            m_run.assert_called_once_with("toolkit_cli.py", ["--help"])

        with mock.patch.object(sys, "argv", ["main.py", "-m", "cisco", "--unknown"]), suppress_output():
            with self.assertRaises(SystemExit):
                main.main()

    def test_main_interactive_mode(self):
        inputs = iter([
            "1", "",
            "2", "10.0.0.1", "",
            "3", "10.0.0.1", "",
            "4", "10.0.0.1", "",
            "5", "",
            "6", "10.0.0.1", "",
            "7", "10.0.0.0/30", "",
            "8", "",
            "9", "",
            "a", "",
            "b", "",
            "c", "",
            "d", "",
            "e", "",
            "f", "",
            "t", "",
            "u", "",
            "invalid", "",
            "0",
        ])
        with mock.patch.object(sys, "argv", ["main.py"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.show_main_menu"), \
             mock.patch("main._run_menu_script", return_value=FakeCompletedProcess(0)) as m_menu, \
             mock.patch("main.run_sudo_script") as m_sudo, \
             mock.patch("main.quick_full_scan") as m_quick, \
             mock.patch("main.subnet_full_scan") as m_sub, \
             mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             suppress_output():
            main.main()
            self.assertGreaterEqual(m_menu.call_count, 12)
            m_sudo.assert_called_once()
            m_quick.assert_called_once_with("10.0.0.1")
            m_sub.assert_called_once_with("10.0.0.0/30")

        # EOFError / KeyboardInterrupt exit
        with mock.patch.object(sys, "argv", ["main.py"]), \
             mock.patch("main.clear_screen"), mock.patch("main.print_banner"), \
             mock.patch("main.show_main_menu"), \
             mock.patch("builtins.input", side_effect=EOFError), \
             suppress_output():
            with self.assertRaises(SystemExit) as cm:
                main.main()
            self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
