"""Mocked unit tests for vuln_scanner.py (100% function coverage)."""

import io
import json
import ssl
import sys
import unittest
import urllib.error
from unittest import mock

import vuln_scanner as vs
from tests.helpers import FakeHTTPResponse, FakeSocket, suppress_output, temp_cwd


class TestVulnScanner(unittest.TestCase):
    def test_helpers_banner_port_and_http_request(self):
        with mock.patch("vuln_scanner.os.system") as m_sys, suppress_output():
            vs.clear_screen()
            vs.print_banner()
            vs.print_severity(vs.Severity.HIGH, "test")
            m_sys.assert_called_once()

        with mock.patch("vuln_scanner.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(vs.is_port_open("192.168.1.1", 80))
        with mock.patch("vuln_scanner.socket.socket", side_effect=OSError("fail")):
            self.assertFalse(vs.is_port_open("192.168.1.1", 80))

        with mock.patch("vuln_scanner.socket.socket", return_value=FakeSocket(recv_chunks=[b"Server: Apache/2.4.49\r\n"])):
            self.assertIn("Apache", vs.get_banner("192.168.1.1", 80))
        with mock.patch("vuln_scanner.socket.socket", return_value=FakeSocket(recv_chunks=[b"RTSP/1.0 200 OK\r\n"])):
            self.assertIn("RTSP", vs.get_banner("192.168.1.1", 554))
        with mock.patch("vuln_scanner.socket.socket", side_effect=OSError("err")):
            self.assertEqual(vs.get_banner("192.168.1.1", 22), "")

        with mock.patch("vuln_scanner.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {"Server": "Test"}, b"hello")):
            r = vs.http_request("192.168.1.1", 80, "/", auth=("admin", "1234"), headers={"X-Test": "1"})
            self.assertEqual(r["status"], 200)

        err = urllib.error.HTTPError("http://192.168.1.1", 401, "Unauthorized", {}, io.BytesIO(b"denied"))
        with mock.patch("vuln_scanner.urllib.request.urlopen", side_effect=err):
            r = vs.http_request("192.168.1.1", 443, "/")
            self.assertEqual(r["status"], 401)
            err.close()

        with mock.patch("vuln_scanner.urllib.request.urlopen", side_effect=OSError("timeout")):
            self.assertIsNone(vs.http_request("192.168.1.1", 80, "/"))

    def test_check_open_ports_and_default_credentials(self):
        findings = []
        with mock.patch("vuln_scanner.is_port_open", side_effect=lambda ip, p: p in (23, 80, 554, 22, 6379)), \
             suppress_output():
            open_ports = vs.check_open_ports("192.168.1.1", findings)
            self.assertEqual(open_ports, [22, 23, 80, 554, 6379])
            self.assertTrue(len(findings) >= 2)

        def fake_http(ip, port, path="/", method="GET", timeout=5, auth=None, headers=None):
            if auth is None:
                return {"status": 200, "headers": {"Server": "Hikvision"}, "body": "hikvision dashboard"}
            return {"status": 200, "headers": {}, "body": "welcome"}

        findings = []
        rtsp_sock = FakeSocket(recv_chunks=[b"RTSP/1.0 200 OK\r\n\r\n"])
        ssh_sock = FakeSocket(recv_chunks=[b"SSH-2.0-OpenSSH_8.9\r\n"])
        with mock.patch("vuln_scanner.http_request", side_effect=fake_http), \
             mock.patch("vuln_scanner.socket.socket", side_effect=[rtsp_sock, ssh_sock]), \
             suppress_output():
            vs.check_default_credentials("192.168.1.1", [22, 80, 554], findings)
            self.assertTrue(any(f["severity"] == vs.Severity.CRITICAL for f in findings))

    def test_http_security_ssl_rtsp_cves_misconfig(self):
        findings = []
        with mock.patch("vuln_scanner.http_request", return_value={
            "status": 200,
            "headers": {"X-Powered-By": "PHP/7.4"},
            "body": "<title>Index of /</title> Apache/2.4.49"
        }), suppress_output():
            vs.check_http_security("192.168.1.1", [80], findings)
            self.assertTrue(len(findings) > 0)

        # SSL/TLS checks: no ssl ports -> http warning
        f_no_ssl = []
        with suppress_output():
            vs.check_ssl_tls("192.168.1.1", [80], f_no_ssl)
            self.assertEqual(len(f_no_ssl), 1)

        # SSL/TLS weak protocol + weak cipher + self-signed
        fake_conn = mock.MagicMock()
        fake_conn.version.return_value = "TLSv1.0"
        fake_conn.cipher.return_value = ("RC4-SHA", "TLSv1.0", 128)
        fake_conn.getpeercert.return_value = b"cert"

        ctx1 = mock.MagicMock()
        ctx1.wrap_socket.return_value = fake_conn
        ctx2 = mock.MagicMock()
        ctx2.wrap_socket.return_value.connect.side_effect = ssl.SSLCertVerificationError("self-signed")

        f_ssl = []
        with mock.patch("vuln_scanner.ssl.SSLContext", side_effect=[ctx1, ctx2]), \
             mock.patch("vuln_scanner.socket.socket", return_value=FakeSocket()), \
             suppress_output():
            vs.check_ssl_tls("192.168.1.1", [443], f_ssl)
            self.assertGreaterEqual(len(f_ssl), 3)

        # RTSP check
        f_rtsp = []
        s1 = FakeSocket(recv_chunks=[b"RTSP/1.0 200 OK\r\nServer: CamRTSP\r\n\r\n"])
        s2 = FakeSocket()
        s3 = FakeSocket(recv_chunks=[b"RTSP/1.0 200 OK\r\n\r\n"])
        with mock.patch("vuln_scanner.socket.socket", side_effect=[s1, s2, s3]), suppress_output():
            vs.check_rtsp_vuln("192.168.1.1", [554], f_rtsp)
            self.assertEqual(len(f_rtsp), 1)

        # Known CVEs (2026-12 DB + Palo Alto / Ivanti / NAS / Generic)
        import re as _re
        self.assertEqual(vs.CVE_DB_UPDATED, "2026-12")
        seen_cves = set()
        for vendor_key in ("hikvision", "dahua", "cisco", "fortinet", "paloalto", "ivanti", "nas", "generic"):
            self.assertIn(vendor_key, vs.KNOWN_CVES)
            self.assertTrue(len(vs.KNOWN_CVES[vendor_key]) >= 1)
        for items in vs.KNOWN_CVES.values():
            for entry in items:
                self.assertRegex(entry["cve"], r"^CVE-\d{4}-\d{4,}$")
                self.assertNotIn(entry["cve"], seen_cves)
                seen_cves.add(entry["cve"])
                if entry["check_type"] == "banner_match":
                    _re.compile(entry["pattern"])

        f_cve = []
        def fake_cve_http(ip, port, path="/", method="GET", **kw):
            if path == "/":
                return {"status": 200, "headers": {}, "body": "hikvision"}
            return {"status": 200, "headers": {}, "body": "A" * 50}
        with mock.patch("vuln_scanner.http_request", side_effect=fake_cve_http), \
             mock.patch("vuln_scanner.get_banner", return_value="Apache/2.4.49"), \
             suppress_output():
            vs.check_known_cves("192.168.1.1", [80], f_cve)
            self.assertTrue(len(f_cve) > 0)

        for body_hint in ("PAN-OS GlobalProtect", "Ivanti Connect Secure", "Synology DSM"):
            f_vendor = []
            with mock.patch("vuln_scanner.http_request", return_value={"status": 200, "headers": {}, "body": body_hint}), \
                 mock.patch("vuln_scanner.get_banner", return_value=body_hint), \
                 suppress_output():
                vs.check_known_cves("192.168.1.1", [443], f_vendor)
                self.assertTrue(len(f_vendor) > 0)

        # Misconfig
        f_misc = []
        with mock.patch("vuln_scanner.http_request", return_value={"status": 200, "headers": {}, "body": "DB_PASSWORD=" + "x" * 60}), \
             suppress_output():
            vs.check_common_misconfig("192.168.1.1", [23, 80, 161, 3306], f_misc)
            self.assertGreaterEqual(len(f_misc), 4)

    def test_report_export_run_full_and_cli_interactive(self):
        findings = [
            {"module": "=Test", "severity": vs.Severity.CRITICAL, "title": "+Crit", "description": "-Desc", "recommendation": "@Fix"},
            {"module": "Test", "severity": vs.Severity.HIGH, "title": "High", "description": "\tDesc", "recommendation": "Fix"},
            {"module": "Test", "severity": vs.Severity.MEDIUM, "title": "Med", "description": "\rDesc", "recommendation": "Fix"},
        ]
        with temp_cwd() as tmp, suppress_output():
            vs.print_report("192.168.1.1", findings, 1.5)
            vs.export_report("192.168.1.1", findings, 1.5, str(tmp / "v.json"))
            vs.export_report("192.168.1.1", findings, 1.5, str(tmp / "v"))
            self.assertTrue((tmp / "v.json").exists())
            csv_txt = (tmp / "v.csv").read_text(encoding="utf-8")
            self.assertIn("'=Test", csv_txt)
            self.assertIn("'+Crit", csv_txt)
            self.assertIn("'-Desc", csv_txt)
            self.assertIn("'@Fix", csv_txt)
            for prefix in ("=", "+", "-", "@", "\t", "\r"):
                self.assertEqual(vs._csv_safe(f"{prefix}X"), f"'{prefix}X")
            for lead_formula in ("\n=1+1", " =1+1", "  +cmd"):
                self.assertEqual(vs._csv_safe(lead_formula), f"'{lead_formula}")
            self.assertEqual(vs._csv_safe(" 192.168.1.1"), " 192.168.1.1")
            self.assertEqual(vs._csv_safe(""), "")
            vs.show_menu()

        # run_full_scan empty and populated
        with mock.patch("vuln_scanner.check_open_ports", return_value=[]), suppress_output():
            self.assertEqual(vs.run_full_scan("192.168.1.1"), [])

        with mock.patch("vuln_scanner.check_open_ports", return_value=[80]), \
             mock.patch("vuln_scanner.check_default_credentials"), \
             mock.patch("vuln_scanner.check_http_security"), \
             mock.patch("vuln_scanner.check_ssl_tls"), \
             mock.patch("vuln_scanner.check_rtsp_vuln"), \
             mock.patch("vuln_scanner.check_known_cves"), \
             mock.patch("vuln_scanner.check_common_misconfig"), \
             suppress_output():
            vs.run_full_scan("192.168.1.1")

        # main CLI modes
        for mode in ("all", "camera", "cred", "web", "ssl"):
            with temp_cwd() as tmp, \
                 mock.patch.object(sys, "argv", ["vuln_scanner.py", "-t", "192.168.1.1", "-m", mode, "-o", str(tmp / "out.json")]), \
                 mock.patch("vuln_scanner.print_banner"), \
                 mock.patch("vuln_scanner.check_open_ports", side_effect=lambda ip, f: f.append({"module": "m", "severity": "HIGH", "title": "t", "description": "d", "recommendation": "r"}) or [80]), \
                 mock.patch("vuln_scanner.check_default_credentials"), \
                 mock.patch("vuln_scanner.check_http_security"), \
                 mock.patch("vuln_scanner.check_ssl_tls"), \
                 mock.patch("vuln_scanner.check_rtsp_vuln"), \
                 mock.patch("vuln_scanner.check_known_cves"), \
                 mock.patch("vuln_scanner.check_common_misconfig"), \
                 suppress_output():
                vs.main()

        # interactive_mode
        inputs = iter(["1", "192.168.1.1", "y", "rep.json", "0"])
        with temp_cwd() as tmp, \
             mock.patch.object(sys, "argv", ["vuln_scanner.py"]), \
             mock.patch("vuln_scanner.clear_screen"), \
             mock.patch("vuln_scanner.print_banner"), \
             mock.patch("vuln_scanner.show_menu"), \
             mock.patch("vuln_scanner.run_full_scan", return_value=findings), \
             mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             suppress_output():
            with self.assertRaises(SystemExit) as cm:
                vs.main()
            self.assertEqual(cm.exception.code, 0)
            self.assertTrue((tmp / "rep.json").exists())


if __name__ == "__main__":
    unittest.main()
