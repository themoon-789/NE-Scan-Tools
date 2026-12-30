"""Mocked unit tests for report_generator.py (100% function coverage)."""

import json
import os
import sys
import unittest
from unittest import mock

import ne_paths
import report_generator as rg
from tests.helpers import suppress_output, temp_cwd


class TestReportGenerator(unittest.TestCase):
    def test_classes_and_sections(self):
        self.assertEqual(rg.get_device_class("IP Camera"), "device-camera")
        self.assertEqual(rg.get_device_class("Cisco Router"), "device-router")
        self.assertEqual(rg.get_device_class("Linux Server"), "device-server")
        self.assertEqual(rg.get_device_class("Other"), "device-unknown")

        self.assertEqual(rg.get_os_class("Windows 11"), "os-windows")
        self.assertEqual(rg.get_os_class("Linux/Unix"), "os-linux")
        self.assertEqual(rg.get_os_class("Network Device"), "os-network")
        self.assertEqual(rg.get_os_class("Other"), "")

        self.assertEqual(rg.build_network_section("not-list"), "")
        s_net, c_net = rg.build_network_section([
            {"ip": "192.168.1.10", "mac": "AA:BB:CC:11:22:33", "hostname": "cam1", "vendor": "Hikvision", "device_type": "IP Camera", "os": "Linux"}
        ])
        self.assertIn("192.168.1.10", c_net)
        self.assertIn("Online Hosts", s_net)

        self.assertEqual(rg.build_port_section("bad"), ("", ""))
        s_port, c_port = rg.build_port_section({"targets": {"192.168.1.1": [{"port": 80, "proto": "TCP", "state": "OPEN", "service": "HTTP", "banner": "nginx"}]}})
        self.assertIn("nginx", c_port)
        self.assertIn("Open Ports", s_port)

        s_vuln, c_vuln = rg.build_vuln_section([
            {"check": "SMBv1", "result": {"severity": "CRITICAL", "detail": "Enabled", "recommendation": "Disable"}},
            {"severity": "HIGH", "title": "Telnet", "description": "Plaintext", "recommendation": "Use SSH"},
        ])
        self.assertIn("Critical", s_vuln)
        self.assertIn("CRITICAL", c_vuln)
        self.assertIn("Telnet", c_vuln)

        s_vuln2, _ = rg.build_vuln_section({"target": "10.0.0.1", "findings": []})
        self.assertIn("LOW RISK", s_vuln2)

    def test_detect_report_type_and_topology_fallback(self):
        self.assertEqual(rg.detect_report_type([{"ip": "1.1.1.1", "mac": "AA"}]), "network")
        self.assertEqual(rg.detect_report_type([{"port": 80, "state": "OPEN"}]), "port")
        self.assertEqual(rg.detect_report_type([{"check": "c", "result": {}}]), "vuln")
        self.assertEqual(rg.detect_report_type([{"severity": "HIGH", "title": "t"}]), "vuln")
        self.assertEqual(rg.detect_report_type({"type": "topology", "nodes": [], "edges": []}), "topology")
        self.assertEqual(rg.detect_report_type({"findings": []}), "vuln")
        self.assertEqual(rg.detect_report_type({"targets": {}}), "port")
        self.assertEqual(rg.detect_report_type({"results": []}), "network")
        self.assertEqual(rg.detect_report_type({"foo": "bar"}), "unknown")

        topo = {
            "type": "topology",
            "nodes": [
                {"ip": "192.168.1.1", "mac": "AA:BB:CC:11:22:33", "is_virtual": False, "role_label": "Gateway", "icon": "🌐", "vendor": "Cisco", "hostname": "gw", "os": "IOS", "open_ports": [{"port": 22, "service": "SSH"}]}
            ],
            "edges": [],
            "summary": {"subnet_count": 1},
        }
        s_t, c_t = rg._build_topology_fallback(topo)
        self.assertIn("Mapped Devices", s_t)
        self.assertIn("192.168.1.1", c_t)

    def test_generate_html_report_and_main(self):
        with temp_cwd() as tmp, suppress_output():
            self.assertIsNone(rg.generate_html_report(str(tmp / "missing.json")))

            # Network, port, vuln, generic JSONs
            net_j = tmp / "net.json"
            net_j.write_text(json.dumps([{"ip": "192.168.1.1", "mac": "AA:BB:CC:11:22:33"}]), encoding="utf-8")
            out1 = rg.generate_html_report(str(net_j))
            self.assertTrue(out1.endswith("_report.html"))

            port_j = tmp / "port.json"
            port_j.write_text(json.dumps([{"port": 80, "state": "OPEN", "service": "HTTP"}]), encoding="utf-8")
            rg.generate_html_report(str(port_j), str(tmp / "port.html"))

            vuln_j = tmp / "vuln.json"
            vuln_j.write_text(json.dumps({"target": "10.0.0.1", "findings": [{"severity": "MEDIUM", "title": "Test"}]}), encoding="utf-8")
            rg.generate_html_report(str(vuln_j), str(tmp / "vuln.html"))

            raw_j = tmp / "raw.json"
            raw_j.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
            rg.generate_html_report(str(raw_j), str(tmp / "raw.html"))

            # Topology with network_mapper import failing -> exercises _build_topology_fallback
            topo_j = tmp / "topo.json"
            topo_j.write_text(json.dumps({"type": "topology", "nodes": [], "edges": [], "summary": {"subnet_count": 1}}), encoding="utf-8")
            with mock.patch.dict(sys.modules, {"network_mapper": None}):
                out_topo = rg.generate_html_report(str(topo_j), str(tmp / "topo.html"))
                self.assertTrue((tmp / "topo.html").exists())
                self.assertEqual(out_topo, str(tmp / "topo.html"))

            # CLI main
            with mock.patch.object(sys, "argv", ["report_generator.py", "-i", str(net_j), "-o", str(tmp / "cli.html")]):
                rg.main()
            self.assertTrue((tmp / "cli.html").exists())

            # Interactive main
            with mock.patch.object(sys, "argv", ["report_generator.py"]), \
                 mock.patch("builtins.input", return_value="1"), \
                 mock.patch("webbrowser.open") as m_wb:
                rg.main()
                m_wb.assert_called_once()

        # Empty dir interactive main
        with temp_cwd(), mock.patch.object(sys, "argv", ["report_generator.py"]), suppress_output():
            rg.main()

        # Bare output_file from read-only root CWD routes through out_path into OUTPUT_DIR
        with temp_cwd() as tmp, suppress_output():
            src_j = tmp / "net_ro.json"
            src_j.write_text(json.dumps([{"ip": "192.168.1.5", "mac": "AA:BB:CC:11:22:33"}]), encoding="utf-8")
            out_dir = tmp / "ro_out"
            with mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)):
                orig_cwd = os.getcwd()
                try:
                    os.chdir(os.path.abspath(os.sep))
                    written = rg.generate_html_report(str(src_j), "bare_report.html")
                finally:
                    os.chdir(orig_cwd)
                self.assertEqual(written, os.path.join(str(out_dir), "bare_report.html"))
                self.assertTrue((out_dir / "bare_report.html").is_file())

    def test_xss_escaping_csp_and_offline_template(self):
        payload = '<script>alert("xss")</script>'
        self.assertEqual(rg._esc(payload), "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;")
        self.assertIn("Content-Security-Policy", rg.HTML_TEMPLATE)
        self.assertNotIn("fonts.googleapis.com", rg.HTML_TEMPLATE)

        with temp_cwd() as tmp, suppress_output():
            for name, content in (
                ("net_xss.json", [{"ip": payload, "mac": payload, "hostname": payload, "vendor": payload, "device_type": payload, "os": payload}]),
                ("port_xss.json", {"targets": {payload: [{"port": 80, "proto": "TCP", "state": "OPEN", "service": payload, "banner": payload}]}}),
                ("vuln_xss.json", {"target": payload, "findings": [{"severity": "HIGH", "module": payload, "title": payload, "description": payload, "recommendation": payload}]}),
                ("topo_xss.json", {"type": "topology", "nodes": [{"ip": payload, "mac": payload, "role_label": payload, "vendor": payload, "hostname": payload, "os": payload, "open_ports": []}], "edges": [], "summary": {"subnet_count": payload}}),
                ("raw_xss.json", {"raw": payload}),
            ):
                with self.subTest(case=name):
                    src = tmp / name
                    out_html = tmp / f"{name}.html"
                    src.write_text(json.dumps(content), encoding="utf-8")
                    with mock.patch.dict(sys.modules, {"network_mapper": None}):
                        rg.generate_html_report(str(src), str(out_html))
                    rendered = out_html.read_text(encoding="utf-8")
                    self.assertNotIn(payload, rendered)
                    self.assertIn("&lt;script&gt;", rendered)
                    self.assertIn("Content-Security-Policy", rendered)
                    self.assertNotIn("fonts.googleapis.com", rendered)


if __name__ == "__main__":
    unittest.main()
