#!/usr/bin/env python3
"""
Unit Tests for `toolkit_cli.py` & `ne_toolkit.__init__`
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

MAIN_DIR = Path(__file__).resolve().parent.parent
if str(MAIN_DIR) not in sys.path:
    sys.path.insert(0, str(MAIN_DIR))

import ne_toolkit  # noqa: E402
import toolkit_cli  # noqa: E402
from ne_toolkit.models import ToolkitExecutionError  # noqa: E402


class TestToolkitCli(unittest.TestCase):
    """ทดสอบ toolkit_cli.py และ ne_toolkit exports"""

    def test_exports_and_cli_commands(self):
        self.assertIn("SnmpClient", ne_toolkit.__all__)
        self.assertTrue(hasattr(ne_toolkit, "switch_port_mapper"))

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = toolkit_cli.main(["--json", "mib-view", "sysDescr"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["rows"][0]["name"], "sysDescr")

        # CSV export
        csv_buf = io.StringIO()
        with mock.patch("toolkit_cli.ping_monitor", return_value={"status": "ok", "summary": "ok", "export_csv": "target,status\n1.1.1.1,ok\n"}):
            with redirect_stdout(csv_buf):
                self.assertEqual(toolkit_cli.main(["--csv", "ping", "1.1.1.1"]), 0)
        self.assertIn("1.1.1.1,ok", csv_buf.getvalue())

        # File-based commands + error path
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "run.cfg"
            p2 = Path(tmp) / "start.cfg"
            p1.write_text("hostname r1\n", encoding="utf-8")
            p2.write_text("hostname r0\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(toolkit_cli.main(["cfg-diff", str(p1), str(p2)]), 0)
                self.assertEqual(toolkit_cli.main(["cfg-edit", "inspect", "--file", str(p1)]), 0)

        with mock.patch("toolkit_cli.ping_monitor", side_effect=ToolkitExecutionError("boom")):
            with redirect_stderr(io.StringIO()):
                self.assertEqual(toolkit_cli.main(["ping", "1.1.1.1"]), 2)

        # Exercise every _dispatch_command branch cleanly with mocks
        dispatch_cases = [
            (["trace", "1.1.1.1"], "traceroute_tool"),
            (["avail", "1.1.1.1"], "availability_monitor"),
            (["wol", "aa:bb:cc:dd:ee:ff"], "wake_on_lan"),
            (["type7", "02050D480809"], "cisco_type7_tool"),
            (["dns-whois", "example.com"], "dns_whois_resolver"),
            (["dns-struct", "example.com"], "dns_structure_analyzer"),
            (["dns-audit", "example.com"], "dns_audit"),
            (["ipam", "list", "--subnet", "10.0.0.0/24"], "ip_address_manager"),
            (["mib-walk", "10.0.0.1"], "mib_walk"),
            (["snmp-browser", "10.0.0.1", "1.3.6.1.2.1.1.1.0"], "snmp_mib_browser"),
            (["mib-scan", "10.0.0.1"], "mib_scanner"),
            (["sysmib", "10.0.0.1"], "update_system_mibs"),
            (["snmp-sweep", "10.0.0.0/30"], "snmp_sweep"),
            (["switch-map", "10.0.0.2", "--vlans", "10,20"], "switch_port_mapper"),
            (["subnets", "10.0.0.1"], "subnet_list"),
            (["tcp-reset", "10.0.0.1"], "remote_tcp_reset"),
            (["proxy-ping", "10.0.0.1", "8.8.8.8"], "proxy_ping"),
            (["health", "10.0.0.1"], "snmp_health_monitor"),
            (["oid-graph", "10.0.0.1", "1.3.6.1.2.1.1.3.0"], "snmp_oid_graph"),
            (["syslog", "query"], "syslog_message_center"),
            (["traps", "query"], "snmp_trap_receiver_action"),
            (["send-trap", "10.0.0.1"], "snmp_trap_editor"),
            (["netflow", "query"], "netflow_realtime"),
            (["tftp", "status"], "tftp_server_action"),
        ]
        for argv, target_fn in dispatch_cases:
            with mock.patch(f"toolkit_cli.{target_fn}", return_value={"status": "ok", "summary": target_fn, "rows": [{"k": "v"}]}) as m_fn:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(toolkit_cli.main(argv), 0)
                m_fn.assert_called_once()

    def test_interactive_menu_all_choices(self):
        inputs = iter([
            "1", "1.1.1.1",
            "2", "1.1.1.1",
            "3", "example.com",
            "4", "sysDescr",
            "5",
            "6", "10.0.0.2", "public",
            "7", "10.0.0.1", "public",
            "8", "127.0.0.1",
            "9", "aa:bb:cc:dd:ee:ff",
            "9", "02050D480809",
            "bad",
            "0",
        ])
        with mock.patch("toolkit_cli.ping_monitor", return_value={"status": "ok", "summary": "ok", "rows": []}), mock.patch(
            "toolkit_cli.traceroute_tool", return_value={"status": "ok", "summary": "ok", "rows": []}
        ), mock.patch("toolkit_cli.dns_whois_resolver", return_value={"status": "ok", "summary": "ok", "rows": []}), mock.patch(
            "toolkit_cli.ip_address_manager", return_value={"status": "ok", "summary": "ok", "rows": []}
        ), mock.patch("toolkit_cli.switch_port_mapper", return_value={"status": "ok", "summary": "ok", "rows": []}), mock.patch(
            "toolkit_cli.subnet_list", return_value={"status": "ok", "summary": "ok", "rows": []}
        ), mock.patch("toolkit_cli.snmp_health_monitor", return_value={"status": "ok", "summary": "ok", "rows": []}), mock.patch(
            "toolkit_cli.wake_on_lan", return_value={"status": "ok", "summary": "ok", "rows": []}
        ), mock.patch("toolkit_cli.cisco_type7_tool", return_value={"status": "ok", "summary": "ok", "rows": []}):
            with redirect_stdout(io.StringIO()):
                rc = toolkit_cli.interactive_menu(input_fn=lambda _p: next(inputs))
        self.assertEqual(rc, 0)

        # No-arg main invokes interactive_menu
        with mock.patch("toolkit_cli.interactive_menu", return_value=0) as m_menu:
            self.assertEqual(toolkit_cli.main([]), 0)
            m_menu.assert_called_once()


if __name__ == "__main__":
    unittest.main()
