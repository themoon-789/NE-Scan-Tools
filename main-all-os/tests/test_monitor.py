"""Mocked unit tests for monitor.py (100% function coverage)."""

import json
import os
import sys
import unittest
from unittest import mock

import monitor
from tests.helpers import FakeCompletedProcess, FakeSocket, suppress_output, temp_cwd


class TestMonitor(unittest.TestCase):
    def test_clear_banner_ping_mac_hostname(self):
        with mock.patch("monitor.os.system") as m_sys, suppress_output():
            monitor.clear_screen()
            monitor.print_banner()
            m_sys.assert_called_once()

        for plat in ("Windows", "Darwin", "Linux"):
            with mock.patch("monitor.platform.system", return_value=plat), \
                 mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(0)):
                self.assertTrue(monitor.ping_host("192.168.1.1"))

        with mock.patch("monitor.subprocess.run", side_effect=OSError("fail")), \
             mock.patch("monitor.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(monitor.ping_host("192.168.1.2"))

        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(1)), \
             mock.patch("monitor.socket.socket", side_effect=OSError("fail")), \
             mock.patch("monitor.get_mac", return_value="AA:BB:CC:11:22:33"):
            self.assertTrue(monitor.ping_host("192.168.1.3"))

        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(1)), \
             mock.patch("monitor.socket.socket", side_effect=OSError("fail")), \
             mock.patch("monitor.get_mac", return_value="N/A"):
            self.assertFalse(monitor.ping_host("192.168.1.4"))

        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout="? (192.168.1.1) at 0:a:b:c:d:e")):
            self.assertEqual(monitor.get_mac("192.168.1.1"), "00:0A:0B:0C:0D:0E")
        with mock.patch("monitor.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(monitor.get_mac("192.168.1.1"), "N/A")

        with mock.patch("monitor.socket.gethostbyaddr", return_value=("pc.local", [], ["192.168.1.5"])):
            self.assertEqual(monitor.get_hostname("192.168.1.5"), "pc.local")
        with mock.patch("monitor.socket.gethostbyaddr", side_effect=OSError("err")):
            self.assertEqual(monitor.get_hostname("192.168.1.5"), "N/A")

    def test_detect_windows_and_os_ttl_and_scan_network(self):
        for ver, expected in [("10.0", "Windows 10/11"), ("8.5", "Windows 8.1"), ("8.0", "Windows 8"), ("7.5", "Windows 7"), ("6.0", "IIS/6.0")]:
            sock = FakeSocket(recv_chunks=[f"Server: Microsoft-IIS/{ver}\r\n".encode()])
            with mock.patch("monitor.socket.socket", return_value=sock):
                self.assertIn(expected, monitor.detect_windows_version("192.168.1.5"))

        with mock.patch("monitor.socket.socket", side_effect=[OSError("no")] * 3 + [FakeSocket(connect_ex_result=0, recv_chunks=[b"Windows Server 2016"])]):
            self.assertEqual(monitor.detect_windows_version("192.168.1.5"), "Windows Server 2016")

        with mock.patch("monitor.socket.socket", side_effect=OSError("none")):
            self.assertEqual(monitor.detect_windows_version("192.168.1.5"), "Windows")

        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"ttl=64")):
            self.assertEqual(monitor.detect_os_ttl("192.168.1.1"), "Linux/Unix")
        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"ttl=128")), \
             mock.patch("monitor.detect_windows_version", return_value="Windows 11"):
            self.assertEqual(monitor.detect_os_ttl("192.168.1.2"), "Windows 11")
        with mock.patch("monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"ttl=255")):
            self.assertEqual(monitor.detect_os_ttl("192.168.1.3"), "Network Device")
        with mock.patch("monitor.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(monitor.detect_os_ttl("192.168.1.4"), "Unknown")

        with suppress_output():
            self.assertEqual(monitor.scan_network("invalid"), {})

        with mock.patch("monitor.ping_host", side_effect=lambda ip: ip == "192.168.1.1"), \
             mock.patch("monitor.get_mac", return_value="AA:BB:CC:11:22:33"), \
             mock.patch("monitor.get_hostname", return_value="gw"), \
             mock.patch("monitor.detect_os_ttl", return_value="Network Device"):
            res = monitor.scan_network("192.168.1.0/30", max_workers=2)
            self.assertIn("192.168.1.1", res)

    def test_baseline_print_run_monitor_and_main(self):
        with temp_cwd() as tmp:
            bfile = str(tmp / "base.json")
            self.assertEqual(monitor.load_baseline(bfile), {})
            sample = {"192.168.1.1": {"mac": "AA:BB:CC:11:22:33", "hostname": "gw", "os": "Linux", "first_seen": "2026-01-01T00:00:00", "last_seen": "2026-01-01T00:00:00"}}
            monitor.save_baseline(sample, bfile)
            loaded = monitor.load_baseline(bfile)
            self.assertIn("192.168.1.1", loaded)

            with suppress_output():
                monitor.print_device_info("192.168.1.1", sample["192.168.1.1"], "BASELINE")

            # run_monitor: first scan builds baseline, second scan sees 1 new and 1 gone, then KeyboardInterrupt on sleep
            scan_seq = [
                {"192.168.1.1": dict(sample["192.168.1.1"])},
                {"192.168.1.2": dict(sample["192.168.1.1"])},
            ]
            with mock.patch("monitor.scan_network", side_effect=scan_seq), \
                 mock.patch("monitor.time.sleep", side_effect=KeyboardInterrupt), \
                 mock.patch("builtins.input", return_value="y"), \
                 suppress_output():
                monitor.run_monitor("192.168.1.0/30", interval=1, baseline_file=str(tmp / "new_base.json"))
            evt_files = list(tmp.glob("monitor_events_*.json"))
            self.assertEqual(len(evt_files), 1)

        with mock.patch.object(sys, "argv", ["monitor.py", "-n", "192.168.1.0/30", "-i", "5"]), \
             mock.patch("monitor.clear_screen"), mock.patch("monitor.print_banner"), \
             mock.patch("monitor.run_monitor") as m_run:
            monitor.main()
            m_run.assert_called_once_with("192.168.1.0/30", interval=5)

        with mock.patch.object(sys, "argv", ["monitor.py"]), \
             mock.patch("monitor.clear_screen"), mock.patch("monitor.print_banner"), \
             mock.patch("monitor.socket.gethostname", return_value="host"), \
             mock.patch("monitor.socket.gethostbyname", return_value="10.20.30.40"), \
             mock.patch("builtins.input", return_value=""), \
             mock.patch("monitor.run_monitor") as m_run, \
             suppress_output():
            monitor.main()
            m_run.assert_called_once_with("10.20.30.0/24", interval=60)

    def test_detect_local_ip_fallback_and_baseline_path_resolution(self):
        # Loopback from gethostbyname or OSError -> UDP getsockname fallback
        with mock.patch("monitor.socket.gethostname", return_value="mac.local"), \
             mock.patch("monitor.socket.gethostbyname", return_value="127.0.0.1"), \
             mock.patch("monitor.socket.socket", return_value=FakeSocket(sockname=("192.168.50.12", 5555))):
            self.assertEqual(monitor._detect_local_ip(), "192.168.50.12")

        with mock.patch("monitor.socket.gethostname", side_effect=OSError("no host")), \
             mock.patch("monitor.socket.socket", return_value=FakeSocket(sockname=("10.1.2.3", 5555))):
            self.assertEqual(monitor._detect_local_ip(), "10.1.2.3")

        with mock.patch("monitor.socket.gethostname", side_effect=OSError("no host")), \
             mock.patch("monitor.socket.socket", side_effect=OSError("no net")):
            self.assertIsNone(monitor._detect_local_ip())

        # Default relative baseline resolves under DATA_DIR; explicit paths are preserved
        with temp_cwd() as tmp, mock.patch.object(monitor, "DATA_DIR", str(tmp)):
            resolved_default = monitor._resolve_baseline_path("monitor_baseline.json")
            self.assertEqual(resolved_default, os.path.join(str(tmp), "monitor_baseline.json"))
            explicit = "/tmp/custom_baseline.json"
            self.assertEqual(monitor._resolve_baseline_path(explicit), explicit)


if __name__ == "__main__":
    unittest.main()
