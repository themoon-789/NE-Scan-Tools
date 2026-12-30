"""Mocked unit tests for network_scanner.py (100% function coverage)."""

import json
import sys
import unittest
from unittest import mock

import network_scanner as ns
from tests.helpers import FakeCompletedProcess, FakeSocket, suppress_output, temp_cwd


class TestNetworkScanner(unittest.TestCase):
    def test_clear_banner_local_ip_and_hostname(self):
        with mock.patch("network_scanner.os.system") as m_sys, suppress_output():
            ns.clear_screen()
            ns.print_banner()
            m_sys.assert_called_once()

        with mock.patch("network_scanner.socket.socket", return_value=FakeSocket(sockname=("192.168.10.5", 1234))):
            self.assertEqual(ns.get_local_ip(), "192.168.10.5")
        with mock.patch("network_scanner.socket.socket", side_effect=OSError("err")):
            self.assertEqual(ns.get_local_ip(), "127.0.0.1")

        with mock.patch("network_scanner.socket.gethostbyaddr", return_value=("cam01.local", [], ["192.168.1.10"])):
            self.assertEqual(ns.get_hostname("192.168.1.10"), "cam01.local")
        with mock.patch("network_scanner.socket.gethostbyaddr", side_effect=OSError("no ptr")):
            self.assertEqual(ns.get_hostname("192.168.1.10"), "N/A")

    def test_ping_host_and_get_mac_address(self):
        for plat in ("Windows", "Darwin", "Linux"):
            with mock.patch("network_scanner.platform.system", return_value=plat), \
                 mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0)):
                self.assertTrue(ns.ping_host("192.168.1.1"))

        with mock.patch("network_scanner.subprocess.run", side_effect=OSError("err")):
            self.assertFalse(ns.ping_host("192.168.1.1"))

        with mock.patch("network_scanner.platform.system", return_value="Windows"), \
             mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0, stdout="192.168.1.1 00-50-56-aa-bb-cc dynamic")):
            self.assertEqual(ns.get_mac_address("192.168.1.1"), "00:50:56:AA:BB:CC")

        with mock.patch("network_scanner.platform.system", return_value="Darwin"), \
             mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0, stdout="? (192.168.1.1) at 0:c:29:1:2:3")):
            self.assertEqual(ns.get_mac_address("192.168.1.1"), "00:0C:29:01:02:03")

        with mock.patch("network_scanner.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(ns.get_mac_address("192.168.1.1"), "N/A")

    def test_lookup_vendor_and_detect_device_type(self):
        self.assertEqual(ns.lookup_vendor("N/A"), "Unknown")
        self.assertNotEqual(ns.lookup_vendor("00:50:56:11:22:33"), "Unknown")
        self.assertNotEqual(ns.lookup_vendor("02:42:ac:11:00:02"), "Unknown")
        self.assertEqual(ns.lookup_vendor("FF:EE:DD:CC:BB:AA"), "Unknown")

        # Test prefix 4 and 3.5 octets branches if present or with patched OUI_DATABASE
        with mock.patch.dict(ns.OUI_DATABASE, {"11:22:33:44": "FourOctet", "22:33:44:5": "ThreeHalfOctet"}):
            self.assertEqual(ns.lookup_vendor("11:22:33:44:55:66"), "FourOctet")
            self.assertEqual(ns.lookup_vendor("22:33:44:55:66:77"), "ThreeHalfOctet")

        self.assertIn("Camera", ns.detect_device_type("N/A", "Hikvision"))
        self.assertIn("Camera", ns.detect_device_type("cam-front", "Unknown"))
        self.assertIn("Firewall", ns.detect_device_type("fw", "Fortinet"))
        self.assertIn("Router", ns.detect_device_type("gw-main", "Unknown"))
        self.assertIn("Router", ns.detect_device_type("N/A", "Cisco"))
        self.assertIn("Access Point", ns.detect_device_type("ap-floor1", "Unknown"))
        self.assertIn("Printer", ns.detect_device_type("hp-printer", "Unknown"))
        self.assertIn("Server", ns.detect_device_type("srv-db", "Unknown"))
        self.assertIn("Server", ns.detect_device_type("N/A", "Dell"))
        self.assertIn("Virtual", ns.detect_device_type("vm-01", "VMware"))
        self.assertIn("Docker", ns.detect_device_type("N/A", "Docker Container"))
        self.assertIn("Mobile", ns.detect_device_type("iphone-15", "Unknown"))
        self.assertIn("Mobile", ns.detect_device_type("N/A", "Samsung"))
        self.assertIn("Mac", ns.detect_device_type("macbook-pro", "Apple"))
        self.assertIn("Apple", ns.detect_device_type("N/A", "Apple"))
        self.assertIn("Raspberry", ns.detect_device_type("N/A", "Raspberry Pi"))
        self.assertIn("PC", ns.detect_device_type("N/A", "Intel"))
        self.assertIn("ASUS", ns.detect_device_type("N/A", "ASUSTek"))
        self.assertIn("PC/Embedded", ns.detect_device_type("N/A", "Realtek"))
        self.assertIn("Oracle", ns.detect_device_type("N/A", "Sun Microsystems"))
        self.assertIn("NAS", ns.detect_device_type("N/A", "Synology"))
        self.assertIn("IoT", ns.detect_device_type("N/A", "Espressif"))
        self.assertIn("Virtual", ns.detect_device_type("N/A", "Proxmox"))
        self.assertIn("Starlink", ns.detect_device_type("N/A", "SpaceX/Starlink"))
        self.assertIn("Private MAC", ns.detect_device_type("N/A", "Private/Randomized MAC"))
        self.assertIn("Router", ns.detect_device_type("N/A", "Aruba/HPE"))
        self.assertIn("Printer", ns.detect_device_type("N/A", "Brother"))
        self.assertIn("PC/Laptop", ns.detect_device_type("N/A", "Lenovo"))
        self.assertIn("Device", ns.detect_device_type("N/A", "CustomVendor"))
        self.assertIn("Unknown", ns.detect_device_type("N/A", "Unknown"))

    def test_detect_windows_version_and_os_ttl(self):
        for iis_ver, expected in [("10.0", "Windows 10/11"), ("8.5", "Windows 8.1"), ("8.0", "Windows 8"),
                                  ("7.5", "Windows 7"), ("7.0", "Vista"), ("6.0", "2003"), ("5.0", "IIS/5.0")]:
            sock = FakeSocket(recv_chunks=[f"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/{iis_ver}\r\n\r\n".encode()])
            with mock.patch("network_scanner.socket.socket", return_value=sock):
                self.assertIn(expected, ns.detect_windows_version("192.168.1.5"))

        for smb_str, expected in [("Windows 10", "Windows 10/11"), ("Windows Server 2022", "2019/2022"),
                                  ("Windows Server 2016", "2016"), ("Windows 7", "Windows 7"),
                                  ("Windows 8", "Windows 8"), ("OtherSMB", "Windows (SMB)")]:
            def _sock_factory(*a, **kw):
                s = FakeSocket(connect_ex_result=0, recv_chunks=[smb_str.encode()])
                return s
            # First 4 HTTP ports fail, then SMB succeeds
            calls = [OSError("no http")] * 4 + [_sock_factory()]
            with mock.patch("network_scanner.socket.socket", side_effect=calls):
                self.assertIn(expected, ns.detect_windows_version("192.168.1.5"))

        with mock.patch("network_scanner.socket.socket", side_effect=OSError("none")):
            self.assertEqual(ns.detect_windows_version("192.168.1.5"), "Windows")

        # detect_os_ttl
        for plat in ("Windows", "Darwin", "Linux"):
            with mock.patch("network_scanner.platform.system", return_value=plat), \
                 mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"64 bytes ttl=64")):
                self.assertEqual(ns.detect_os_ttl("192.168.1.1"), "Linux/Unix")

        with mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"ttl=128")), \
             mock.patch("network_scanner.detect_windows_version", return_value="Windows 10/11"):
            self.assertEqual(ns.detect_os_ttl("192.168.1.2"), "Windows 10/11")

        with mock.patch("network_scanner.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"ttl=255")):
            self.assertEqual(ns.detect_os_ttl("192.168.1.3"), "Network Device")

        with mock.patch("network_scanner.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(ns.detect_os_ttl("192.168.1.4"), "Unknown")

    def test_check_port_open_scan_host_and_run_scan(self):
        with mock.patch("network_scanner.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(ns.check_port_open("192.168.1.1", ports=(80,)))
        with mock.patch("network_scanner.socket.socket", side_effect=OSError("err")):
            self.assertFalse(ns.check_port_open("192.168.1.1", ports=(80,)))

        with mock.patch("network_scanner.ping_host", return_value=False), \
             mock.patch("network_scanner.check_port_open", return_value=False), \
             mock.patch("network_scanner.get_mac_address", return_value="00:50:56:AA:BB:CC"), \
             mock.patch("network_scanner.get_hostname", return_value="vm1"), \
             mock.patch("network_scanner.detect_os_ttl", return_value="Linux/Unix"):
            res = ns.scan_host("192.168.1.10")
            self.assertEqual(res["vendor"], "VMware")

        with mock.patch("network_scanner.ping_host", return_value=False), \
             mock.patch("network_scanner.check_port_open", return_value=False), \
             mock.patch("network_scanner.get_mac_address", return_value="N/A"):
            self.assertIsNone(ns.scan_host("192.168.1.11"))

        with mock.patch("network_scanner.scan_host", side_effect=[{"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:FF", "hostname": "gw", "vendor": "Cisco", "device_type": "Router", "os": "Network Device", "status": "Online"}, None]), \
             suppress_output():
            res = ns.run_scan(["192.168.1.1", "192.168.1.2"], max_threads=2)
            self.assertEqual(len(res), 1)

    def test_subnet_class_parse_target_print_export_menu_help(self):
        self.assertEqual(ns.get_subnet_class("10.0.0.1")[0], "A")
        self.assertEqual(ns.get_subnet_class("172.16.0.1")[0], "B")
        self.assertEqual(ns.get_subnet_class("192.168.1.1")[0], "C")
        self.assertEqual(ns.get_subnet_class("224.0.0.1")[0], "D/E")

        self.assertEqual(ns.parse_target("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(ns.parse_target("192.168.1.1-3"), ["192.168.1.1", "192.168.1.2", "192.168.1.3"])
        self.assertEqual(ns.parse_target("192.168.1.5"), ["192.168.1.5"])
        self.assertEqual(len(ns.parse_target("192.168.1.*")), 254)
        with suppress_output():
            for bad_target in ("bad/cidr", "bad-range", "10.*", "not_an_ip", "999.999.1.1-5", "192.168.1.10-5", "999.1.1.1", "999.1.1.*"):
                with self.subTest(bad_target=bad_target):
                    self.assertEqual(ns.parse_target(bad_target), [])
        self.assertEqual(ns.parse_target("fe80::1"), ["fe80::1"])

        with suppress_output():
            ns.print_results_table([])
            ns.print_results_table([
                {"ip": "192.168.1.10", "mac": "AA:BB:CC:DD:EE:FF", "hostname": "pc1", "vendor": "Intel", "device_type": "PC", "os": "Windows 11", "status": "Online"},
                {"ip": "fe80::1", "mac": "11:22:33:44:55:66", "hostname": "srv", "vendor": "Dell", "device_type": "Server", "os": "Linux/Unix", "status": "Online"},
                {"ip": "192.168.1.2", "mac": "22:33:44:55:66:77", "hostname": "sw", "vendor": "Cisco", "device_type": "Router", "os": "Network Device", "status": "Online"},
            ])

        with temp_cwd() as tmp, suppress_output():
            sample = [{"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:FF", "hostname": "=cmd|' /C calc'!A0", "vendor": "+evil", "device_type": "💻 -PC", "os": "@Linux", "status": "\tOnline\r"}]
            ns.export_results(sample, str(tmp / "out.json"))
            ns.export_results(sample, str(tmp / "out"))
            self.assertTrue((tmp / "out.json").exists())
            csv_txt = (tmp / "out.csv").read_text(encoding="utf-8")
            self.assertIn("'=cmd|", csv_txt)
            self.assertIn("'+evil", csv_txt)
            self.assertIn("'@Linux", csv_txt)
            for prefix in ("=", "+", "-", "@", "\t", "\r"):
                self.assertEqual(ns._csv_safe(f"{prefix}X"), f"'{prefix}X")
            for lead_formula in ("\n=1+1", " =1+1", "  +cmd"):
                self.assertEqual(ns._csv_safe(lead_formula), f"'{lead_formula}")
            self.assertEqual(ns._csv_safe(" 192.168.1.1"), " 192.168.1.1")
            self.assertEqual(ns._csv_safe(""), "")
            self.assertEqual(ns._csv_safe("normal"), "normal")

        with mock.patch("network_scanner.get_local_ip", return_value="192.168.1.50"), suppress_output():
            ns.show_menu()
            ns.show_help()

    def test_main_interactive_flow(self):
        fake_results = [{"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:FF", "hostname": "gw", "vendor": "Cisco", "device_type": "Router", "os": "Network Device", "status": "Online"}]
        inputs = iter([
            "5",  # help
            "bad",  # invalid
            "2", "n",  # /16 cancelled
            "3", "192.168.1.1", "y", "scan_out.csv", "y",  # custom + export + topology map
            "4", "192.168.1.2", "n", "n",  # single ip
            "1", "n", "n",  # /24
            "0",  # exit
        ])
        with temp_cwd(), \
             mock.patch("network_scanner.clear_screen"), \
             mock.patch("network_scanner.print_banner"), \
             mock.patch("network_scanner.show_menu"), \
             mock.patch("network_scanner.get_local_ip", return_value="192.168.1.50"), \
             mock.patch("network_scanner.run_scan", return_value=fake_results), \
             mock.patch("network_mapper.get_local_network_info", return_value={"local_ip": "192.168.1.50", "local_mac": "AA:BB:CC:DD:EE:FF", "gateway_ip": "192.168.1.1"}), \
             mock.patch("network_mapper.build_topology_data", return_value={"nodes": [], "edges": [], "meta": {}, "summary": {}}), \
             mock.patch("network_mapper.print_ascii_topology"), \
             mock.patch("network_mapper.save_outputs"), \
             mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             suppress_output():
            with self.assertRaises(SystemExit) as cm:
                ns.main([])
            self.assertEqual(cm.exception.code, 0)

        # CLI mode: -t, -o, --map, --no-open + empty target
        with temp_cwd() as tmp, \
             mock.patch("network_scanner.clear_screen"), \
             mock.patch("network_scanner.print_banner"), \
             mock.patch("network_scanner.run_scan", return_value=fake_results), \
             mock.patch("network_mapper.get_local_network_info", return_value={"local_ip": "192.168.1.50", "local_mac": "AA:BB:CC:DD:EE:FF", "gateway_ip": "192.168.1.1"}), \
             mock.patch("network_mapper.build_topology_data", return_value={"nodes": [], "edges": [], "meta": {}, "summary": {}}), \
             mock.patch("network_mapper.print_ascii_topology"), \
             mock.patch("network_mapper.save_outputs") as m_save, \
             suppress_output():
            ns.main(["-t", "192.168.1.1", "-o", str(tmp / "cli.csv"), "--map", "--no-open"])
            self.assertTrue((tmp / "cli.csv").exists())
            self.assertIn("OS", (tmp / "cli.csv").read_text(encoding="utf-8").splitlines()[0])
            m_save.assert_called_once()
            ns.main(["-t", "invalid_target"])


if __name__ == "__main__":
    unittest.main()
