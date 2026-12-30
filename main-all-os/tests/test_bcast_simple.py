"""Mocked unit tests for bcast_simple.py (100% function coverage)."""

import json
import unittest
from unittest import mock

import bcast_simple as bs
from tests.helpers import FakeCompletedProcess, FakePopen, suppress_output


class TestBcastSimple(unittest.TestCase):
    def setUp(self):
        bs.src_count.clear()
        bs.proto_count.clear()
        bs.port_count.clear()
        bs.src_services.clear()
        bs.window_src.clear()
        bs.total_pkts[0] = 0
        bs.bcast_pkts[0] = 0
        bs.mcast_pkts[0] = 0
        bs.window_pkts[0] = 0
        bs.alerts.clear()
        bs.storm_flag[0] = False
        bs.stop_flag.clear()
        bs.mac_cache.clear()

    def test_mac_vendor_device_type_and_iface(self):
        with mock.patch("bcast_simple.subprocess.run", return_value=FakeCompletedProcess(0, stdout="? (192.168.1.1) at 0:0:c:1:2:3")):
            self.assertEqual(bs.get_mac_arp("192.168.1.1"), "00:00:0C:01:02:03")
        self.assertEqual(bs.get_mac_arp("192.168.1.1"), "00:00:0C:01:02:03")  # from cache
        with mock.patch("bcast_simple.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(bs.get_mac_arp("192.168.1.99"), "N/A")

        self.assertEqual(bs.lookup_vendor("N/A"), "Unknown")
        self.assertEqual(bs.lookup_vendor("00:00:0C:11:22:33"), "Cisco")
        self.assertEqual(bs.lookup_vendor("FF:EE:DD:CC:BB:AA"), "Unknown")

        for vend in ("Hikvision", "Fortinet", "Cisco", "Synology", "Espressif", "Private/Randomized MAC", "Apple", "Samsung", "VMware", "HP", "Intel", "Unknown"):
            label, _ = bs.get_device_type(vend)
            self.assertTrue(len(label) > 0)

        with mock.patch("bcast_simple.platform.system", return_value="Darwin"), \
             mock.patch("bcast_simple.subprocess.run", return_value=FakeCompletedProcess(0, stdout="   interface: en0\n")):
            self.assertEqual(bs.detect_iface(), "en0")
        with mock.patch("bcast_simple.platform.system", return_value="Linux"), \
             mock.patch("bcast_simple.subprocess.run", return_value=FakeCompletedProcess(0, stdout="default via 10.0.0.1 dev eth0\n")):
            self.assertEqual(bs.detect_iface(), "eth0")

    def test_get_all_interfaces_and_pick_interface(self):
        # Windows branch parses JSON properly and passes interface name via NE_IFACE env
        win_json = json.dumps({"Name": "Ethernet0'; calc", "InterfaceDescription": "Intel NIC", "MacAddress": "00-11-22-33-44-55"})
        with mock.patch("bcast_simple.platform.system", return_value="Windows"), \
             mock.patch("bcast_simple.subprocess.run", side_effect=[
                 FakeCompletedProcess(0, stdout=win_json),
                 FakeCompletedProcess(0, stdout="192.168.1.50\n"),
             ]) as m_ps_run:
            ifaces = bs.get_all_interfaces()
            self.assertEqual(len(ifaces), 1)
            self.assertEqual(ifaces[0]["mac"], "00:11:22:33:44:55")
            ps_call = m_ps_run.call_args_list[1]
            self.assertIn("$env:NE_IFACE", " ".join(ps_call[0][0]))
            self.assertEqual(ps_call[1]["env"]["NE_IFACE"], "Ethernet0'; calc")
            self.assertIn("PATH", ps_call[1]["env"])

        ifconfig_out = "en0: flags=8863\n\tether aa:bb:cc:dd:ee:ff\n\tinet 192.168.1.50 netmask 0xffffff00\n"
        tcpdump_out = "1.en0 [Up, Running]\n2.lo0 [Loopback]\n"
        with mock.patch("bcast_simple.platform.system", return_value="Darwin"), \
             mock.patch("bcast_simple.subprocess.run", side_effect=[FakeCompletedProcess(0, stdout=ifconfig_out), FakeCompletedProcess(0, stdout=tcpdump_out)]):
            ifaces = bs.get_all_interfaces()
            self.assertEqual(len(ifaces), 2)

        with mock.patch("bcast_simple.get_all_interfaces", return_value=[]), \
             mock.patch("builtins.input", return_value=""):
            self.assertEqual(bs.pick_interface("en0"), "en0")

        sample_ifaces = [
            {"num": "1", "name": "en0", "flags": "Up", "ip": "192.168.1.50", "mac": "AA:BB:CC:DD:EE:FF"},
            {"num": "2", "name": "utun0", "flags": "Disconnected", "ip": "-", "mac": "-"},
        ]
        with mock.patch("bcast_simple.get_all_interfaces", return_value=sample_ifaces), \
             mock.patch("builtins.input", return_value="1"), suppress_output():
            self.assertEqual(bs.pick_interface("en0"), "en0")

    def test_parse_line_capture_loop_bar_draw_window_summary(self):
        self.assertEqual(
            bs.parse_line("aa:bb:cc:11:22:33 > ff:ff:ff:ff:ff:ff, IP 192.168.1.10.5353 > 224.0.0.251.5353: UDP")[2],
            "multicast"
        )
        self.assertEqual(
            bs.parse_line("ARP, Request who-has 192.168.1.1 tell 192.168.1.5")[3],
            "ARP"
        )
        self.assertEqual(
            bs.parse_line("IP 192.168.1.2 > 224.0.0.18: VRRP")[3],
            "VRRP"
        )

        lines = [
            "aa:bb:cc:11:22:33 > ff:ff:ff:ff:ff:ff, IP 192.168.1.10.68 > 255.255.255.255.67: UDP\n",
            "IP 192.168.1.20 > 224.0.0.22: IGMP\n",
        ]
        with mock.patch("bcast_simple.subprocess.Popen", return_value=FakePopen(lines)):
            bs.capture_loop("en0")
        self.assertEqual(bs.total_pkts[0], 2)

        with mock.patch("bcast_simple.subprocess.Popen", side_effect=FileNotFoundError("no tcpdump")), suppress_output():
            bs.capture_loop("en0")
            self.assertTrue(bs.stop_flag.is_set())
        bs.stop_flag.clear()

        self.assertIn("█", bs.bar(5, 10, w=10))
        self.assertIn("░", bs.bar(0, 0, w=5))

        with mock.patch("bcast_simple.time.time", return_value=1010.0):
            bs.window_pkts[0] = 3000
            bs.window_src["192.168.1.10"] = 1000
            pps, _ = bs.compute_window(1000.0)
            self.assertGreater(pps, bs.STORM_PPS)
            self.assertTrue(bs.storm_flag[0])

        with mock.patch("bcast_simple.os.system") as m_sys, \
             mock.patch("bcast_simple.get_mac_arp", return_value="00:00:0C:11:22:33"), \
             suppress_output():
            with mock.patch("bcast_simple.os.name", "nt"):
                bs.draw("en0", 10.0, pps)
                m_sys.assert_called_with("cls")
            with mock.patch("bcast_simple.os.name", "posix"):
                bs.draw("en0", 10.0, pps)
                m_sys.assert_called_with("clear")
            bs.summary("en0", 990.0)

    def test_main(self):
        # Non-root branch
        if hasattr(bs.os, "geteuid"):
            with mock.patch("bcast_simple.os.name", "posix"), \
                 mock.patch("bcast_simple.os.geteuid", return_value=1000), \
                 suppress_output():
                with self.assertRaises(SystemExit) as cm:
                    bs.main()
                self.assertEqual(cm.exception.code, 1)

        # Root branch with mocked sleep raising KeyboardInterrupt on loop
        sleep_calls = [0]
        def fake_sleep(sec):
            sleep_calls[0] += 1
            if sleep_calls[0] >= 3:
                raise KeyboardInterrupt()

        with mock.patch("bcast_simple.os.geteuid", return_value=0, create=True), \
             mock.patch("bcast_simple.detect_iface", return_value="en0"), \
             mock.patch("bcast_simple.pick_interface", return_value="en0"), \
             mock.patch("bcast_simple.capture_loop"), \
             mock.patch("bcast_simple.time.sleep", side_effect=fake_sleep), \
             mock.patch("bcast_simple.draw"), \
             mock.patch("bcast_simple.summary") as m_sum, \
             suppress_output():
            bs.main()
            m_sum.assert_called_once()


if __name__ == "__main__":
    unittest.main()
