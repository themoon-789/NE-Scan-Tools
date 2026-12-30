"""Mocked unit tests for port_scanner.py (100% function coverage)."""

import sys
import types
import unittest
from unittest import mock

import port_scanner as ps
from tests.helpers import FakeSocket, suppress_output, temp_cwd


class TestPortScanner(unittest.TestCase):
    def test_clear_screen_and_print_banner(self):
        with mock.patch("port_scanner.os.system") as m_sys, suppress_output():
            ps.clear_screen()
            ps.print_banner()
            m_sys.assert_called_once()

    def test_scan_port_and_grab_banner(self):
        # Open port + HTTP banner
        http_sock = FakeSocket(connect_ex_result=0, recv_chunks=[b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n\r\n"])
        with mock.patch("port_scanner.socket.socket", return_value=http_sock):
            res = ps.scan_port("192.168.1.1", 80)
            self.assertEqual(res["state"], "OPEN")
            self.assertIn("nginx", res["banner"])

        # Closed port
        with mock.patch("port_scanner.socket.socket", return_value=FakeSocket(connect_ex_result=1)):
            self.assertIsNone(ps.scan_port("192.168.1.1", 81))

        # Timeout/OSError
        with mock.patch("port_scanner.socket.socket", side_effect=TimeoutError("t")):
            self.assertIsNone(ps.scan_port("192.168.1.1", 82))

        # grab_banner RTSP and generic TCP banner
        rtsp_sock = FakeSocket(recv_chunks=[b"RTSP/1.0 200 OK\r\nServer: Hikvision\r\n\r\n"])
        with mock.patch("port_scanner.socket.socket", return_value=rtsp_sock):
            self.assertEqual(ps.grab_banner(rtsp_sock, "192.168.1.1", 554), "Hikvision")

        ssh_sock = FakeSocket(recv_chunks=[b"SSH-2.0-OpenSSH_8.9\r\n"])
        self.assertIn("OpenSSH", ps.grab_banner(ssh_sock, "192.168.1.1", 22))

    def test_parse_ports_and_parse_targets_and_presets(self):
        self.assertEqual(ps.parse_ports("80,443,22-20"), [20, 21, 22, 80, 443])
        with suppress_output():
            self.assertEqual(ps.parse_ports("abc,1-bad"), [])

        self.assertEqual(ps.parse_targets("192.168.1.1-3"), ["192.168.1.1", "192.168.1.2", "192.168.1.3"])
        self.assertEqual(ps.parse_targets("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(ps.parse_targets("10.0.0.1,bad-range"), ["10.0.0.1", "bad-range"])
        with suppress_output():
            for bad_tgt in ("999.999.1.1-5", "192.168.1.10-5", "999.1.1.1"):
                with self.subTest(bad_tgt=bad_tgt):
                    self.assertEqual(ps.parse_targets(bad_tgt), [])

        self.assertEqual(ps.PORTS_DB_UPDATED, "2026-12")
        keys = list(ps.SERVICE_PORTS.keys())
        self.assertEqual(keys, sorted(keys))
        self.assertGreaterEqual(len(ps.SERVICE_PORTS), 415)
        self.assertTrue(all(1 <= port <= 65535 and str(name).strip() for port, name in ps.SERVICE_PORTS.items()))
        self.assertEqual(ps.SERVICE_PORTS[4317], "OpenTelemetry-gRPC")
        self.assertEqual(ps.SERVICE_PORTS[4318], "OpenTelemetry-HTTP")
        self.assertEqual(ps.SERVICE_PORTS[5684], "CoAPS")
        self.assertEqual(ps.SERVICE_PORTS[7844], "Cloudflare-Tunnel")
        self.assertEqual(ps.SERVICE_PORTS[8883], "MQTTS")
        self.assertEqual(ps.SERVICE_PORTS[11434], "Ollama-LLM")
        self.assertEqual(ps.SERVICE_PORTS[41641], "Tailscale")
        self.assertEqual(ps.SERVICE_PORTS[51820], "WireGuard")

        self.assertEqual(ps.get_preset_ports("web"), ps.WEB_PORTS)
        self.assertEqual(ps.get_preset_ports("unknown"), ps.QUICK_PORTS)

    def test_run_port_scan_tables_and_udp(self):
        with mock.patch("port_scanner.scan_port", side_effect=[{"port": 80, "state": "OPEN", "service": "HTTP", "banner": "nginx"}, None]), \
             suppress_output():
            res = ps.run_port_scan("192.168.1.1", [80, 81], max_threads=2)
            self.assertEqual(len(res), 1)

        with suppress_output():
            ps.print_results_table("192.168.1.1", [])
            ps.print_results_table("192.168.1.1", [
                {"port": 22, "state": "OPEN", "service": "SSH", "banner": "OpenSSH"},
                {"port": 80, "state": "OPEN", "service": "HTTP", "banner": "nginx"},
                {"port": 554, "state": "OPEN", "service": "RTSP", "banner": ""},
                {"port": 3306, "state": "OPEN", "service": "MySQL", "banner": ""},
            ])

        # UDP scan
        udp_sock = FakeSocket(recvfrom_result=(b"SNMP-OK", ("192.168.1.1", 161)))
        with mock.patch("port_scanner.socket.socket", return_value=udp_sock):
            r = ps.scan_udp_port("192.168.1.1", 161)
            self.assertEqual(r["state"], "OPEN")
        with mock.patch("port_scanner.socket.socket", return_value=FakeSocket(recvfrom_result=ps.socket.timeout())):
            r = ps.scan_udp_port("192.168.1.1", 53)
            self.assertEqual(r["state"], "OPEN|FILTERED")
        with mock.patch("port_scanner.socket.socket", side_effect=OSError("err")):
            self.assertIsNone(ps.scan_udp_port("192.168.1.1", 123))

        with mock.patch("port_scanner.scan_udp_port", return_value={"port": 53, "proto": "UDP", "state": "OPEN", "service": "DNS", "banner": "ok"}), \
             suppress_output():
            ures = ps.run_udp_scan("192.168.1.1")
            self.assertTrue(len(ures) > 0)

    def test_export_menu_cli_and_interactive(self):
        sample = [{"port": 80, "state": "OPEN", "service": "+HTTP", "banner": '=HYPERLINK("http://evil")'}]
        with temp_cwd() as tmp, suppress_output():
            ps.export_results("192.168.1.1", sample, str(tmp / "p.json"))
            ps.export_results("192.168.1.1", sample, str(tmp / "p"))
            pdf_out = ps.export_results("192.168.1.1", sample, str(tmp / "p.pdf"), preset="quick")
            self.assertTrue((tmp / "p.json").exists())
            self.assertTrue(pdf_out.endswith(".pdf"))
            self.assertTrue(open(pdf_out, "rb").read().startswith(b"%PDF-1.4"))
            csv_txt = (tmp / "p.csv").read_text(encoding="utf-8")
            self.assertIn("'+HTTP", csv_txt)
            self.assertIn("'=HYPERLINK", csv_txt)
            for prefix in ("=", "+", "-", "@", "\t", "\r"):
                self.assertEqual(ps._csv_safe(f"{prefix}X"), f"'{prefix}X")
            for lead_formula in ("\n=1+1", " =1+1", "  +cmd"):
                self.assertEqual(ps._csv_safe(lead_formula), f"'{lead_formula}")
            self.assertEqual(ps._csv_safe(" 192.168.1.1"), " 192.168.1.1")
            self.assertEqual(ps._csv_safe(""), "")
            ps.show_port_menu()

        # cli_mode + main (with --pdf)
        with temp_cwd() as tmp, \
             mock.patch.object(sys, "argv", ["port_scanner.py", "-t", "192.168.1.1", "-p", "quick", "-o", str(tmp / "cli.json"), "--pdf", str(tmp / "cli.pdf")]), \
             mock.patch("port_scanner.print_banner"), \
             mock.patch("port_scanner.run_port_scan", return_value=sample), \
             suppress_output():
            ps.main()
            self.assertTrue((tmp / "cli.json").exists())
            self.assertTrue((tmp / "cli.pdf").exists())

        # cli_mode with other presets
        for preset in ("camera", "web", "common", "db", "remote"):
            args = types.SimpleNamespace(target="192.168.1.1", ports=preset, output=None, timeout=1.0, threads=10)
            with mock.patch("port_scanner.print_banner"), \
                 mock.patch("port_scanner.run_port_scan", return_value=[]), \
                 suppress_output():
                ps.cli_mode(args)

        # interactive_mode
        inputs = iter([
            "192.168.1.1",
            "0", "80",
            "y", "out_int.json",
            "n",
        ])
        with temp_cwd() as tmp, \
             mock.patch.object(sys, "argv", ["port_scanner.py"]), \
             mock.patch("port_scanner.clear_screen"), \
             mock.patch("port_scanner.print_banner"), \
             mock.patch("port_scanner.show_port_menu"), \
             mock.patch("port_scanner.socket.socket", return_value=FakeSocket()), \
             mock.patch("port_scanner.run_port_scan", return_value=sample), \
             mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             suppress_output():
            ps.main()
            self.assertTrue((tmp / "out_int.json").exists())


if __name__ == "__main__":
    unittest.main()
