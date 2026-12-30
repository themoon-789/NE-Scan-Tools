"""Mocked unit tests for lookup_tool.py (100% function coverage)."""

import unittest
from unittest import mock

import lookup_tool as lt
from tests.helpers import suppress_output


class TestLookupTool(unittest.TestCase):
    def test_detect_query_type(self):
        self.assertEqual(lt.detect_query_type("192.168.1.0/24"), "cidr")
        self.assertEqual(lt.detect_query_type("8.8.8.8"), "ip")
        self.assertEqual(lt.detect_query_type("2001:db8::1"), "ip")
        self.assertEqual(lt.detect_query_type("BC:24:11:01:02:03"), "mac")
        self.assertEqual(lt.detect_query_type("0050.56ab.cdef"), "mac")
        self.assertEqual(lt.detect_query_type("BC:24:11"), "mac")
        self.assertEqual(lt.detect_query_type("ubiquiti"), "vendor")

    def test_print_db_stats_and_handle_query(self):
        with suppress_output() as (out, _):
            lt.print_db_stats()
            self.assertIn("Built-in OUIs", out.getvalue())

        with suppress_output() as (out, _):
            lt.handle_query("")
            lt.handle_query("192.168.10.0/26")
            lt.handle_query("8.8.8.8/32")
            lt.handle_query("bad/cidr")
            lt.handle_query("8.8.8.8")
            lt.handle_query("BC:24:11")
            lt.handle_query("0050.56ab.cdef")
            lt.handle_query("cisco")
            lt.handle_query("no_such_vendor_xyz")
            txt = out.getvalue()
            self.assertIn("Wildcard Mask", txt)
            self.assertIn("Google Public DNS", txt)
            self.assertIn("Proxmox", txt)
            self.assertIn("VMware", txt)
            self.assertIn("OUI Search", txt)

        # Cover invalid IP / MAC display branches
        with mock.patch("lookup_tool.classify_ip", return_value={"valid": False}), \
             mock.patch("ne_intel.enrich_ip", return_value={"valid": False}), \
             suppress_output() as (out, _):
            lt.handle_query("1.2.3.4")
            self.assertIn("Invalid IP", out.getvalue())
        with mock.patch("ne_intel.enrich_ip", return_value={
            "valid": True, "ip": "8.8.8.8", "version": 4, "legacy_class": "A",
            "scope": "Public / Global", "rfc": "IANA", "description": "Global",
            "service": "Google DNS", "service_category": "DNS",
            "is_public": True, "is_bogon": False, "ptr_hostname": "dns.google",
            "ipinfo_online": {"ok": True, "city": "MV", "region": "CA", "country": "US", "timezone": "UTC", "org": "AS15169 Google"},
            "virustotal": {"ok": True, "verdict": "CLEAN", "malicious": 0, "total_engines": 90, "reputation": 100},
        }), suppress_output() as (out, _):
            lt.handle_query("8.8.8.8", include_online=True, resolve_ptr=True)
            txt = out.getvalue()
            self.assertIn("dns.google", txt)
            self.assertIn("AS15169 Google", txt)
            self.assertIn("CLEAN", txt)
        with mock.patch("lookup_tool.analyze_mac", return_value={"valid": False}), suppress_output() as (out, _):
            lt.handle_query("00:50:56:11:22:33")
            self.assertIn("Invalid MAC", out.getvalue())

    def test_run_update_oui(self):
        with mock.patch("lookup_tool.update_oui_cache", return_value=(1234, "/tmp/oui.json")), suppress_output() as (out, _):
            self.assertEqual(lt.run_update_oui(), 0)
            self.assertIn("1,234", out.getvalue())
        with mock.patch("lookup_tool.update_oui_cache", side_effect=OSError("offline")), suppress_output() as (out, _):
            self.assertEqual(lt.run_update_oui(), 1)
            self.assertIn("offline", out.getvalue())

    def test_interactive_loop_and_main(self):
        inputs = iter(["stats", "update", "8.8.8.8", "q"])
        with mock.patch("builtins.input", side_effect=lambda *a: next(inputs)), \
             mock.patch("lookup_tool.print_db_stats") as m_stats, \
             mock.patch("lookup_tool.run_update_oui") as m_upd, \
             mock.patch("lookup_tool.handle_query") as m_hq, \
             suppress_output():
            lt.interactive_loop()
            m_stats.assert_called_once()
            m_upd.assert_called_once()
            m_hq.assert_called_once_with("8.8.8.8")

        with mock.patch("builtins.input", side_effect=EOFError), suppress_output():
            lt.interactive_loop()

        with mock.patch("lookup_tool.print_db_stats") as m_stats:
            lt.main(["--stats"])
            m_stats.assert_called_once()

        with mock.patch("lookup_tool.run_update_oui", return_value=0) as m_upd:
            lt.main(["--update-oui"])
            m_upd.assert_called_once()

        with mock.patch("lookup_tool.run_update_oui", return_value=1):
            with self.assertRaises(SystemExit) as cm:
                lt.main(["--update-oui"])
            self.assertEqual(cm.exception.code, 1)

        with mock.patch("ne_intel.download_ipinfo_databases", return_value={"ok": True, "dir": "/tmp/ipinfo", "total_rows": 400}), suppress_output() as (out, _):
            self.assertEqual(lt.run_update_ipinfo(), 0)
            self.assertIn("400", out.getvalue())
        with mock.patch("ne_intel.download_ipinfo_databases", side_effect=OSError("net")), suppress_output():
            self.assertEqual(lt.run_update_ipinfo(), 1)
        with mock.patch("lookup_tool.run_update_ipinfo", return_value=0):
            lt.main(["--update-ipinfo"])
        with mock.patch("lookup_tool.run_update_ipinfo", return_value=1):
            with self.assertRaises(SystemExit) as cm:
                lt.main(["--update-ipinfo"])
            self.assertEqual(cm.exception.code, 1)

        with mock.patch("lookup_tool.handle_query") as m_hq:
            lt.main(["1.1.1.1"])
            m_hq.assert_called_once_with("1.1.1.1")

        with mock.patch("lookup_tool.interactive_loop") as m_loop:
            lt.main([])
            m_loop.assert_called_once()

        with mock.patch("mac_ip_db.socket.gethostbyaddr", return_value=("host.lan", [], ["10.0.0.1"])), suppress_output() as (out, _):
            lt.main(["10.0.0.1", "--mask", "255.255.255.0", "--vlsm", "4", "--ptr"])
            txt = out.getvalue()
            self.assertIn("VLSM Child Subnets", txt)
            self.assertIn("host.lan", txt)


if __name__ == "__main__":
    unittest.main()
