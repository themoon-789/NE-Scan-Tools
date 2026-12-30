"""Mocked unit tests for broadcast_monitor.py (100% function coverage)."""

import json
import signal
import sys
import unittest
from unittest import mock

import broadcast_monitor as bm
from tests.helpers import FakeCompletedProcess, FakePopen, suppress_output, temp_cwd


class TestBroadcastMonitor(unittest.TestCase):
    def setUp(self):
        bm.stats.reset()
        bm.stop_event.clear()
        bm.ALERT_THRESHOLD = 50
        bm.STORM_THRESHOLD = 200

    def test_broadcast_stats_lifecycle(self):
        st = bm.BroadcastStats()
        st.add_packet("192.168.1.10", "broadcast", "ARP", "raw")
        st.add_packet("192.168.1.11", "multicast", "mDNS", "raw")

        # Simulate high pps + storm
        st.window_start = 1000.0
        st.window_packets = 300
        st.window_src["192.168.1.10"] = 200
        with mock.patch("broadcast_monitor.time.time", return_value=1001.0):
            pps = st.compute_window()
            self.assertAlmostEqual(pps, 300.0)
            self.assertTrue(st.storm_active)

        # Simulate storm end
        st.window_start = 1001.0
        st.window_packets = 1
        with mock.patch("broadcast_monitor.time.time", return_value=1002.0):
            st.compute_window()
            self.assertFalse(st.storm_active)

        snap = st.snapshot()
        self.assertEqual(snap["total"], 2)
        self.assertEqual(snap["broadcast"], 1)
        self.assertEqual(snap["multicast"], 1)

    def test_parse_tcpdump_line_and_capture_thread(self):
        self.assertEqual(bm.parse_tcpdump_line("tcpdump: listening on en0"), (None, None, None))
        self.assertEqual(
            bm.parse_tcpdump_line("12:00:00.1 IP 192.168.1.5.68 > 255.255.255.255.67: BOOTP/DHCP"),
            ("192.168.1.5", "broadcast", "DHCP")
        )
        self.assertEqual(
            bm.parse_tcpdump_line("12:00:00.2 IP 192.168.1.6 > 239.1.2.3: UDP"),
            ("192.168.1.6", "multicast", "UDP-Other")
        )

        lines = [
            "12:00:00.1 IP 192.168.1.5 > 255.255.255.255: ARP\n",
        ]
        with mock.patch("broadcast_monitor.subprocess.Popen", return_value=FakePopen(lines)):
            bm.capture_thread("en0", duration=5)
        self.assertEqual(bm.stats.total_packets, 1)

        with mock.patch("broadcast_monitor.subprocess.Popen", side_effect=FileNotFoundError("no tcpdump")), suppress_output():
            bm.capture_thread("en0")
            self.assertTrue(bm.stop_event.is_set())
        bm.stop_event.clear()

        with mock.patch("broadcast_monitor.subprocess.Popen", side_effect=PermissionError("perm")), suppress_output():
            bm.capture_thread("en0")
            self.assertTrue(bm.stop_event.is_set())
        bm.stop_event.clear()

    def test_dashboard_and_export_report(self):
        self.assertIn("█", bm.format_bar(5, 10))
        snap = {
            "total": 2000,
            "broadcast": 1500,
            "multicast": 500,
            "sources": {"192.168.1.10": 1500, "192.168.1.11": 500},
            "source_pps": {"192.168.1.10": 100.0},
            "protocols": {"ARP": 1200, "DHCP": 600},
            "alerts": [
                {"type": "HIGH_BROADCAST", "src": "192.168.1.10", "pps": 100.0, "time": "2026-01-01T12:00:00"},
                {"type": "STORM_END", "peak_pps": 250.0, "time": "2026-01-01T12:00:05"},
            ],
            "storm": True,
            "elapsed": 10.0,
            "storm_peak": 250.0,
        }
        with mock.patch("broadcast_monitor.os.system"), suppress_output():
            bm.print_dashboard(snap, 250.0, "en0")

        with temp_cwd() as tmp:
            out = bm.export_report(snap, "en0", str(tmp / "bcast.json"))
            data = json.loads((tmp / "bcast.json").read_text(encoding="utf-8"))
            self.assertEqual(out, str(tmp / "bcast.json"))
            self.assertTrue(len(data["recommendations"]) >= 3)

    def test_interfaces_helpers(self):
        with mock.patch("broadcast_monitor.platform.system", return_value="Darwin"), \
             mock.patch("broadcast_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout="  interface: en0\n")):
            self.assertEqual(bm.get_default_interface(), "en0")
        with mock.patch("broadcast_monitor.platform.system", return_value="Linux"), \
             mock.patch("broadcast_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout="default via 10.0.0.1 dev eth0\n")):
            self.assertEqual(bm.get_default_interface(), "eth0")
        with mock.patch("broadcast_monitor.platform.system", return_value="Windows"):
            self.assertEqual(bm.get_default_interface(), "Ethernet")

        darwin_if = "en0: flags=8863\n\tether aa:bb:cc:11:22:33\n\tinet 192.168.1.50 netmask 0xffffff00\n"
        with mock.patch("broadcast_monitor.platform.system", return_value="Darwin"), \
             mock.patch("broadcast_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=darwin_if)):
            info = bm.get_iface_ip_mac()
            self.assertEqual(info["en0"]["ip"], "192.168.1.50")

        linux_ip = "2: eth0: <BROADCAST>\n    link/ether 11:22:33:44:55:66\n    inet 10.0.0.5/24\n"
        with mock.patch("broadcast_monitor.platform.system", return_value="Linux"), \
             mock.patch("broadcast_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=linux_ip)):
            info = bm.get_iface_ip_mac()
            self.assertEqual(info["eth0"]["ip"], "10.0.0.5")

        with mock.patch("broadcast_monitor.platform.system", return_value="Darwin"), \
             mock.patch("broadcast_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout="1.en0 [Up, Running, Associated]\n")), \
             mock.patch("broadcast_monitor.get_iface_ip_mac", return_value={"en0": {"ip": "192.168.1.50", "mac": "AA:BB:CC:11:22:33"}}), \
             suppress_output():
            bm.list_interfaces()

        win_out = json.dumps([{"Name": "Wi-Fi'; whoami", "InterfaceDescription": "Intel Wi-Fi", "MacAddress": "AA-BB-CC-11-22-33"}])
        with mock.patch("broadcast_monitor.platform.system", return_value="Windows"), \
             mock.patch("broadcast_monitor.subprocess.run", side_effect=[FakeCompletedProcess(0, stdout=win_out), FakeCompletedProcess(0, stdout="192.168.1.60")]) as m_bm_run, \
             suppress_output():
            bm.list_interfaces()
            ps_call = m_bm_run.call_args_list[1]
            self.assertIn("$env:NE_IFACE", " ".join(ps_call[0][0]))
            self.assertEqual(ps_call[1]["env"]["NE_IFACE"], "Wi-Fi'; whoami")
            self.assertIn("PATH", ps_call[1]["env"])

    def test_main_list_nonroot_and_capture_with_sigint_handler(self):
        with mock.patch.object(sys, "argv", ["broadcast_monitor.py", "--list-interfaces"]), \
             mock.patch("broadcast_monitor.list_interfaces") as m_list:
            bm.main()
            m_list.assert_called_once()

        if hasattr(bm.os, "geteuid"):
            with mock.patch.object(sys, "argv", ["broadcast_monitor.py", "-i", "en0"]), \
                 mock.patch("broadcast_monitor.os.name", "posix"), \
                 mock.patch("broadcast_monitor.os.geteuid", return_value=1000), \
                 suppress_output():
                with self.assertRaises(SystemExit) as cm:
                    bm.main()
                self.assertEqual(cm.exception.code, 1)

        registered_handler = {}
        def fake_signal(sig, handler):
            registered_handler[sig] = handler

        sleep_count = [0]
        def fake_sleep(sec):
            sleep_count[0] += 1
            if sleep_count[0] >= 2 and signal.SIGINT in registered_handler:
                # Directly exercise nested handle_sigint!
                registered_handler[signal.SIGINT](signal.SIGINT, None)

        bm.stats.add_packet("192.168.1.10", "broadcast", "ARP", "raw")
        with temp_cwd() as tmp, \
             mock.patch.object(sys, "argv", ["broadcast_monitor.py", "-i", "en0", "-t", "5", "-o", str(tmp / "bm.json")]), \
             mock.patch("broadcast_monitor.os.geteuid", return_value=0, create=True), \
             mock.patch("broadcast_monitor.os.system"), \
             mock.patch("broadcast_monitor.capture_thread"), \
             mock.patch("broadcast_monitor.signal.signal", side_effect=fake_signal), \
             mock.patch("broadcast_monitor.time.sleep", side_effect=fake_sleep), \
             mock.patch("broadcast_monitor.print_dashboard"), \
             mock.patch("builtins.input", return_value="y"), \
             suppress_output():
            bm.main()
            self.assertTrue((tmp / "bm.json").exists())


if __name__ == "__main__":
    unittest.main()
