"""Mocked unit tests for network_mapper.py (100% function coverage)."""

import json
import os
import ssl
import sys
import unittest
from unittest import mock

import ne_paths
import network_mapper as nm
from tests.helpers import FakeCompletedProcess, FakeHTTPResponse, FakeSocket, suppress_output, temp_cwd


class TestNetworkMapper(unittest.TestCase):
    def test_delegation_and_utility_helpers(self):
        # With ns active
        self.assertEqual(nm._lookup_vendor("00:50:56:11:22:33"), "VMware")
        self.assertIn("Camera", nm._detect_device_type("cam01", "Hikvision"))
        with mock.patch.object(nm.ns, "detect_windows_version", return_value="Windows 11"):
            self.assertEqual(nm._detect_windows_version("192.168.1.5"), "Windows 11")
        with mock.patch.object(nm.ns, "get_local_ip", return_value="192.168.1.50"):
            self.assertEqual(nm._get_local_ip(), "192.168.1.50")
        with mock.patch.object(nm.ns, "get_hostname", return_value="pc1"):
            self.assertEqual(nm._get_hostname("192.168.1.50"), "pc1")
        with mock.patch.object(nm.ns, "get_mac_address", return_value="AA:BB:CC:11:22:33"):
            self.assertEqual(nm._get_mac_single("192.168.1.50"), "AA:BB:CC:11:22:33")
        self.assertEqual(nm._parse_single_target("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])

        # Fallback path when ns is None (uses mac_ip_db directly)
        with mock.patch.object(nm, "ns", None), \
             mock.patch("network_mapper.socket.socket", return_value=FakeSocket(sockname=("10.0.0.5", 1))), \
             mock.patch("network_mapper.socket.gethostbyaddr", return_value=("srv", [], [])):
            self.assertEqual(nm._lookup_vendor("FF:EE:DD:CC:BB:AA"), "Unknown")
            self.assertEqual(nm._lookup_vendor("AA:BB:CC:11:22:33"), "Private/Randomized MAC")
            self.assertEqual(nm._lookup_vendor("00:50:56:11:22:33"), "VMware")
            with mock.patch("network_mapper.mac_ip_db.lookup_vendor_online", return_value="OnlineVendor"):
                self.assertEqual(nm._lookup_vendor("FF:EE:DD:CC:BB:AA", online=True), "OnlineVendor")
            self.assertIn("Device", nm._detect_device_type("h", "Dell"))
            self.assertEqual(nm._detect_windows_version("10.0.0.5"), "Windows")
            self.assertEqual(nm._get_local_ip(), "10.0.0.5")
            self.assertEqual(nm._get_hostname("10.0.0.5"), "srv")
            self.assertEqual(nm._get_mac_single("10.0.0.5"), "N/A")
            self.assertEqual(nm._parse_single_target("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])

        self.assertEqual(nm.sanitize_network_name("Office LAN / Floor 2"), "Office_LAN_Floor_2")
        self.assertEqual(nm.normalize_mac("0050.56ab.cdef"), "00:50:56:AB:CD:EF")
        self.assertEqual(nm.normalize_mac("a-b-c-d-e-f"), "0A:0B:0C:0D:0E:0F")
        self.assertEqual(nm.normalize_mac("00:00:00:00:00:00"), "N/A")
        self.assertEqual(nm.ip_sort_key("192.168.1.10"), (192, 168, 1, 10))
        self.assertEqual(nm.ip_sort_key("bad"), (999, 999, 999, 999))
        self.assertEqual(nm.get_subnet_24("192.168.1.55"), "192.168.1.0/24")
        self.assertEqual(nm.get_subnet_24("bad"), "Unknown")

        with mock.patch("network_mapper.os.system") as m_sys, suppress_output():
            nm.clear_screen()
            nm.print_banner()
            m_sys.assert_called_once()

    def test_public_ip_local_net_and_traceroute(self):
        self.assertTrue(nm._is_valid_public_ip("8.8.8.8"))
        self.assertFalse(nm._is_valid_public_ip("192.168.1.1"))
        self.assertFalse(nm._is_valid_public_ip("not-an-ip"))

        # ipinfo.io success (exercises nested _fetch)
        payload = json.dumps({"ip": "1.2.3.4", "org": "AS1234 ISP", "city": "Bangkok", "region": "BKK", "country": "TH"}).encode()
        with mock.patch("network_mapper.urllib.request.urlopen", return_value=FakeHTTPResponse(200, body=payload)):
            pub = nm.get_public_ip_info()
            self.assertEqual(pub["ip"], "1.2.3.4")
            self.assertEqual(pub["source"], "ipinfo.io")

        # HTTPS-only by default (allow_http=False skips ip-api.com -> goes straight to https://api.ipify.org)
        ipapi_payload = json.dumps({"status": "success", "query": "5.6.7.8", "isp": "TestISP", "city": "BKK", "country": "TH"}).encode()
        seen_urls = []

        def fake_urlopen_https_only(req, timeout=None, context=None, **kwargs):
            seen_urls.append(req.full_url)
            self.assertIsInstance(context, ssl.SSLContext)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            if "ipify.org" in req.full_url:
                return FakeHTTPResponse(200, body=b"9.9.9.9")
            raise OSError("fail")

        with mock.patch("network_mapper.urllib.request.urlopen", side_effect=fake_urlopen_https_only):
            pub_default = nm.get_public_ip_info()
            self.assertEqual(pub_default["source"], "ipify.org")
            self.assertEqual(pub_default["ip"], "9.9.9.9")
        self.assertTrue(all(u.startswith("https://") for u in seen_urls), msg=f"Unexpected HTTP URL: {seen_urls}")
        self.assertFalse(any("ip-api.com" in u for u in seen_urls))

        # Opt-in allow_http=True -> ip-api.com fallback works
        seen_http_urls = []

        def fake_urlopen_allow_http(req, timeout=None, context=None, **kwargs):
            seen_http_urls.append(req.full_url)
            if "ip-api.com" in req.full_url:
                return FakeHTTPResponse(200, body=ipapi_payload)
            raise OSError("1")

        with mock.patch("network_mapper.urllib.request.urlopen", side_effect=fake_urlopen_allow_http):
            pub_http = nm.get_public_ip_info(allow_http=True)
            self.assertEqual(pub_http["source"], "ip-api.com")
            self.assertEqual(pub_http["ip"], "5.6.7.8")
        self.assertTrue(any(u.startswith("http://ip-api.com") for u in seen_http_urls))

        with mock.patch("network_mapper.urllib.request.urlopen", side_effect=OSError("offline")), \
             mock.patch("network_mapper.platform.system", return_value="Darwin"), \
             mock.patch("network_mapper.subprocess.run", return_value=FakeCompletedProcess(0, stdout="4.3.2.1\n")):
            self.assertEqual(nm.get_public_ip_info()["source"], "opendns")

        # get_local_network_info across Darwin, Linux, Windows
        with mock.patch("network_mapper._get_local_ip", return_value="192.168.1.50"), \
             mock.patch("network_mapper.platform.system", return_value="Darwin"), \
             mock.patch("network_mapper.subprocess.run", side_effect=[
                 FakeCompletedProcess(0, stdout="gateway: 192.168.1.1\ninterface: en0\n"),
                 FakeCompletedProcess(0, stdout="ether aa:bb:cc:11:22:33\n"),
             ]):
            info = nm.get_local_network_info(detect_public_ip=False)
            self.assertEqual(info["gateway_ip"], "192.168.1.1")
            self.assertEqual(info["local_mac"], "AA:BB:CC:11:22:33")

        with mock.patch("network_mapper._get_local_ip", return_value="10.0.0.5"), \
             mock.patch("network_mapper.platform.system", return_value="Linux"), \
             mock.patch("network_mapper.subprocess.run", side_effect=[
                 FakeCompletedProcess(0, stdout="default via 10.0.0.1 dev eth0\n"),
                 FakeCompletedProcess(0, stdout="link/ether 11:22:33:44:55:66\n"),
             ]):
            info = nm.get_local_network_info(detect_public_ip=False)
            self.assertEqual(info["gateway_ip"], "10.0.0.1")

        win_gw = json.dumps({"NextHop": "172.16.0.1", "InterfaceAlias": "Ethernet' ; calc"})
        with mock.patch("network_mapper._get_local_ip", return_value="172.16.0.10"), \
             mock.patch("network_mapper.platform.system", return_value="Windows"), \
             mock.patch("network_mapper.subprocess.run", side_effect=[
                 FakeCompletedProcess(0, stdout=win_gw),
                 FakeCompletedProcess(0, stdout="AA-BB-CC-DD-EE-FF\n"),
             ]) as m_win_run:
            info = nm.get_local_network_info(detect_public_ip=False)
            self.assertEqual(info["gateway_ip"], "172.16.0.1")
            ps_call = m_win_run.call_args_list[1]
            self.assertIn("$env:NE_IFACE", " ".join(ps_call[0][0]))
            self.assertEqual(ps_call[1]["env"]["NE_IFACE"], "Ethernet' ; calc")
            self.assertIn("PATH", ps_call[1]["env"])

        # trace_upstream_hops
        tr_out = " 1  192.168.1.1  1.23 ms\n 2  10.10.0.1  8.50 ms\n"
        with mock.patch("network_mapper.platform.system", return_value="Darwin"), \
             mock.patch("network_mapper.subprocess.run", return_value=FakeCompletedProcess(0, stdout=tr_out)):
            hops = nm.trace_upstream_hops()
            self.assertEqual(len(hops), 2)
        with mock.patch("network_mapper.subprocess.run", side_effect=OSError("no trace")):
            self.assertEqual(nm.trace_upstream_hops(), [])

    def test_probing_classification_and_file_loading(self):
        with mock.patch("network_mapper.subprocess.run", return_value=FakeCompletedProcess(0, stdout=b"64 bytes ttl=64 time=2.5 ms")):
            ok, rtt, ttl = nm.ping_with_rtt("192.168.1.1")
            self.assertTrue(ok)
            self.assertEqual(rtt, 2.5)
            self.assertEqual(ttl, 64)
        with mock.patch("network_mapper.subprocess.run", side_effect=OSError("err")):
            self.assertEqual(nm.ping_with_rtt("192.168.1.1"), (False, None, None))

        with mock.patch("network_mapper.subprocess.run", return_value=FakeCompletedProcess(0, stdout="? (192.168.1.1) at aa:bb:cc:11:22:33")):
            self.assertEqual(nm.get_arp_table(), {"192.168.1.1": "AA:BB:CC:11:22:33"})

        # probe_key_ports (exercises nested _check)
        with mock.patch("network_mapper.socket.socket", side_effect=lambda *a: FakeSocket(connect_ex_result=0)):
            ports = nm.probe_key_ports("192.168.1.1", ports=[22, 80])
            self.assertEqual([p["port"] for p in ports], [22, 80])

        self.assertEqual(nm._os_from_ttl("192.168.1.1", 64), "Linux/Unix")
        self.assertEqual(nm._os_from_ttl("192.168.1.1", 255), "Network Device")
        self.assertEqual(nm._os_from_ttl("192.168.1.1", None), "Unknown")
        with mock.patch("network_mapper._detect_windows_version", return_value="Windows 11"):
            self.assertEqual(nm._os_from_ttl("192.168.1.1", 128), "Windows 11")

        with mock.patch("network_mapper.ping_with_rtt", return_value=(True, 1.5, 64)), \
             mock.patch("network_mapper._get_mac_single", return_value="00:50:56:11:22:33"), \
             mock.patch("network_mapper._get_hostname", return_value="srv1"), \
             mock.patch("network_mapper.probe_key_ports", return_value=[{"port": 22, "service": "SSH", "risky": False}]):
            host = nm.scan_host_for_map("192.168.1.10", scan_ports=True)
            self.assertEqual(host["vendor"], "VMware")

        with mock.patch("network_mapper.ping_with_rtt", return_value=(False, None, None)), \
             mock.patch("network_mapper.socket.socket", side_effect=OSError("closed")), \
             mock.patch("network_mapper._get_mac_single", return_value="N/A"):
            self.assertIsNone(nm.scan_host_for_map("192.168.1.99"))

        self.assertEqual(len(nm._normalize_ports_list([22, {"port": 80}])), 2)
        self.assertEqual(nm.classify_role({"ip": "192.168.1.1"}, gateway_ip="192.168.1.1")[0], "gateway")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.10", "vendor": "Hikvision"})[0], "camera")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.20", "vendor": "Cisco"})[0], "network")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.30", "vendor": "HP", "open_ports": [9100]})[0], "printer")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.40", "vendor": "Dell"})[0], "server")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.50", "vendor": "Xiaomi"})[0], "mobile")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.60", "vendor": "Apple"})[0], "workstation")
        self.assertEqual(nm.classify_role({"ip": "192.168.1.70"})[0], "unknown")

        # load_hosts_from_file using temp CSV fixture + JSONs in temp
        with temp_cwd() as tmp:
            sample_csv = tmp / "sample_scan.csv"
            sample_csv.write_text(
                "IP,MAC,Hostname,Vendor,OS\n192.168.1.10,00:50:56:11:22:33,cam1,Hikvision,Linux\n",
                encoding="utf-8",
            )
            hosts, _, existing = nm.load_hosts_from_file(str(sample_csv))
            self.assertIsNone(existing)
            self.assertEqual(len(hosts), 1)
            with self.assertRaises(FileNotFoundError):
                nm.load_hosts_from_file(str(tmp / "missing.json"))
            j1 = tmp / "list.json"
            j1.write_text(json.dumps([{"ip": "192.168.1.10", "mac": "00:50:56:11:22:33", "open_ports": [22]}]), encoding="utf-8")
            hosts, _, _ = nm.load_hosts_from_file(str(j1))
            self.assertEqual(len(hosts), 1)

    def test_topology_rendering_export_and_cli_interactive(self):
        hosts = [
            {"ip": "192.168.1.1", "mac": "00:00:0C:11:22:33", "hostname": "gw", "vendor": "Cisco", "os": "Network Device", "open_ports": [{"port": 22, "service": "SSH", "risky": False}]},
            {"ip": "192.168.1.10", "mac": "00:50:56:11:22:33", "hostname": "srv", "vendor": "VMware", "device_type": "🖥️ Server", "os": "Linux/Unix", "open_ports": [{"port": 3306, "service": "MySQL", "risky": True}], "rtt_ms": 1.2},
            {"ip": "192.168.2.20", "mac": "AA:BB:CC:11:22:33", "hostname": "cam", "vendor": "Hikvision", "os": "Embedded Linux", "open_ports": [{"port": 554, "service": "RTSP", "risky": True}]},
        ]
        meta = {"network_name": "Office-LAN", "local_ip": "192.168.1.10", "gateway_ip": "192.168.1.1", "public_ip": "1.2.3.4", "public_isp": "TestISP", "public_location": "BKK"}
        topo = nm.build_topology_data(hosts, meta=meta, upstream_hops=[{"hop": 1, "ip": "10.0.0.1", "rtt_ms": 5.0}])
        self.assertEqual(topo["type"], "topology")
        self.assertEqual(topo["meta"]["network_name"], "Office-LAN")
        self.assertEqual(topo["summary"]["mac_resolved_count"], 3)
        html_str = nm.render_html_map_str(topo)
        self.assertIn("Office-LAN", html_str)
        self.assertIn("00:50:56:11:22:33", html_str)

        with temp_cwd() as tmp, \
             mock.patch("network_mapper.webbrowser.open") as m_wb, \
             suppress_output():
            nm.save_outputs(
                topo,
                html_out=str(tmp / "map.html"),
                json_out=str(tmp / "map.json"),
                mermaid_out=str(tmp / "map.mmd"),
                open_browser=True,
            )
            self.assertTrue((tmp / "map.html").exists())
            self.assertTrue((tmp / "map.json").exists())
            self.assertTrue((tmp / "map.mmd").exists())
            m_wb.assert_called_once()

            # _pick_scan_file
            with mock.patch("builtins.input", return_value="1"):
                picked = nm._pick_scan_file()
                self.assertEqual(picked, "map.json")

        # generate_html_map succeeds from read-only root CWD by routing bare filename through out_path
        with temp_cwd() as tmp:
            out_dir = tmp / "ro_out"
            with mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)):
                orig_cwd = os.getcwd()
                try:
                    os.chdir(os.path.abspath(os.sep))
                    written_html = nm.generate_html_map(topo, "map_ro_cwd.html")
                finally:
                    os.chdir(orig_cwd)
                self.assertEqual(os.path.dirname(written_html), str(out_dir))
                self.assertTrue((out_dir / "map_ro_cwd.html").is_file())

        # scan_targets_for_map
        with mock.patch("network_mapper.get_local_network_info", return_value={"local_ip": "192.168.1.50", "local_mac": "AA:BB:CC:11:22:33", "gateway_ip": "192.168.1.1", "interface": "en0", "public_ip": None, "public_isp": None, "public_location": None}), \
             mock.patch("network_mapper.scan_host_for_map", return_value=hosts[1]), \
             mock.patch("network_mapper.get_arp_table", return_value={"192.168.1.10": "00:50:56:11:22:33"}), \
             mock.patch("network_mapper.trace_upstream_hops", return_value=[{"hop": 1, "ip": "10.0.0.1", "rtt_ms": 4.2}]), \
             suppress_output():
            t = nm.scan_targets_for_map("192.168.1.10", trace=True)
            self.assertEqual(t["summary"]["total_devices"], 1)

        # CLI main (-i and -t)
        with temp_cwd() as tmp, suppress_output():
            in_j = tmp / "in.json"
            in_j.write_text(json.dumps(hosts), encoding="utf-8")
            with mock.patch.object(sys, "argv", ["network_mapper.py", "-i", str(in_j), "--name", "CCTV-Floor2", "-o", str(tmp / "o.html"), "--json", str(tmp / "o.json"), "--mermaid", str(tmp / "o.mmd"), "--no-open"]), \
                 mock.patch("network_mapper.print_banner"):
                nm.main()
            self.assertTrue((tmp / "o.html").exists())
            self.assertIn("CCTV-Floor2", (tmp / "o.json").read_text(encoding="utf-8"))

        with temp_cwd() as tmp, \
             mock.patch.object(sys, "argv", ["network_mapper.py", "-t", "192.168.1.10", "-o", str(tmp / "t.html"), "--json", str(tmp / "t.json"), "--no-open", "--no-public-ip", "--switch-map", "--routes", "--switch-ip", "10.0.0.2", "--router-ip", "10.0.0.1"]), \
             mock.patch("network_mapper.print_banner"), \
             mock.patch("network_mapper.scan_targets_for_map", return_value=topo), \
             mock.patch("network_mapper.enrich_topology_snmp", return_value=topo) as m_enr, \
             suppress_output():
            nm.main()
            self.assertTrue((tmp / "t.html").exists())
            m_enr.assert_called_once()

        # enrich_topology_snmp functional test
        sw_res = {"rows": [{"switch_port": 3, "if_name": "Gi0/3", "vlan": "10 (DATA)", "mac": "00:50:56:11:22:33", "ip": "192.168.1.10", "speed": "1.0 Gbps"}]}
        rt_res = {"rows": [{"subnet": "192.168.1.0", "cidr": "192.168.1.0/24"}]}
        t_copy = json.loads(json.dumps(topo))
        with mock.patch("network_mapper.switch_port_mapper", return_value=sw_res), mock.patch(
            "network_mapper.subnet_list", return_value=rt_res
        ):
            enriched = nm.enrich_topology_snmp(t_copy, switch_ip="10.0.0.2", router_ip="10.0.0.1")
        self.assertEqual(len(enriched["meta"]["routes"]), 1)
        self.assertIn("switch_mappings", enriched["meta"])

        # interactive_menu
        inputs = iter([
            "1", "n", "n",
            "2", "192.168.1.10", "y", "n", "n",
            "3", "",
            "4", "y",
            "bad",
            "0",
        ])
        with temp_cwd() as tmp, \
             mock.patch("network_mapper.get_local_network_info", return_value={"local_ip": "192.168.1.50", "local_mac": "AA:BB:CC:11:22:33", "gateway_ip": "192.168.1.1", "interface": "en0", "subnet_cidr": "192.168.1.0/24", "public_ip": "1.2.3.4", "public_isp": "ISP", "public_location": "BKK"}), \
             mock.patch("network_mapper.scan_targets_for_map", return_value=topo), \
             mock.patch("network_mapper._pick_scan_file", return_value=str(tmp / "loaded.json")), \
             mock.patch("network_mapper.load_hosts_from_file", return_value=(hosts, {}, None)), \
             mock.patch("network_mapper.webbrowser.open"), \
             mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             suppress_output():
            nm.interactive_menu()


if __name__ == "__main__":
    unittest.main()
