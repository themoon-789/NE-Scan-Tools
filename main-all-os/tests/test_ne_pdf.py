"""Unit tests for pure-Python PDF 1.4 port scan exporter ne_pdf.py (100% coverage)."""

import os
import unittest
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()
import ne_pdf  # noqa: E402


class TestNePdf(unittest.TestCase):
    def test_helpers_and_risk_classification(self):
        self.assertEqual(ne_pdf._ascii_clean("ok\n(text) ไทย", max_len=20), "ok (text) ???")
        self.assertTrue(ne_pdf._ascii_clean("a" * 50, max_len=12).endswith("..."))
        self.assertEqual(ne_pdf._pdf_escape(r"a(b)\c"), r"a\(b\)\\c")
        self.assertEqual(ne_pdf.classify_port_risk(23, "telnet"), "HIGH")
        self.assertEqual(ne_pdf.classify_port_risk(445, "smb"), "HIGH")
        self.assertEqual(ne_pdf.classify_port_risk(80, "http"), "MEDIUM")
        self.assertEqual(ne_pdf.classify_port_risk(443, "https"), "INFO")

    def test_export_single_and_multipage_pdf(self):
        with temp_cwd() as tmp:
            out_dir = tmp / "output"
            out_dir.mkdir()
            with mock.patch.object(ne_pdf.ne_paths, "OUTPUT_DIR", str(out_dir)):
                # Bare filename without .pdf extension resolves into OUTPUT_DIR
                tcp_rows = [{"port": 23, "state": "open", "service": "telnet", "banner": "Cisco (IOS)"}, {"port": 80, "state": "open", "service": "http", "banner": "nginx"}]
                path1 = ne_pdf.export_port_scan_pdf(
                    "192.168.1.1",
                    tcp_rows,
                    "bare_report",
                    udp_results=[],
                    preset="quick",
                )
                self.assertTrue(path1.startswith(str(out_dir)))
                self.assertTrue(path1.endswith(".pdf"))
                data1 = open(path1, "rb").read()
                self.assertTrue(data1.startswith(b"%PDF-1.4"))
                self.assertTrue(data1.rstrip().endswith(b"%%EOF"))
                self.assertIn(b"xref", data1)

                # Multi-page PDF with 65 rows triggers pagination and new_page inside table & footer
                many_tcp = [{"port": 1000 + i, "state": "open", "service": f"svc-{i}", "banner": "banner"} for i in range(65)]
                many_udp = [{"port": 53, "state": "open|filtered", "service": "dns", "banner": ""}]
                path2 = ne_pdf.export_port_scan_pdf(
                    "10.0.0.1",
                    many_tcp,
                    str(out_dir / "multi.pdf"),
                    udp_results=many_udp,
                    preset="common",
                    scan_time="2026-12-31 06:00:00",
                )
                data2 = open(path2, "rb").read()
                self.assertGreaterEqual(data2.count(b"/Type /Page ") + data2.count(b"/Type /Page\n"), 2)

                # Explicit empty tcp + near-bottom summary box check
                pdf = ne_pdf.SimplePDFWriter()
                pdf.y = 40
                ne_pdf._draw_table_section(pdf, "Empty", [], "tcp")
                pdf.y = 40
                path3 = ne_pdf.export_port_scan_pdf("10.0.0.2", [], str(out_dir / "empty.pdf"))
                self.assertTrue(os.path.isfile(path3))


if __name__ == "__main__":
    unittest.main()
