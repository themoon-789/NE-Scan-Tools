"""Comprehensive offscreen unit tests for ne_scan_desktop.py and ne_desktop/* (100% AST coverage)."""

import contextlib
import io
import os
import sys
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QCloseEvent, QPainter, QPaintEvent, QPixmap
from PySide6.QtWidgets import QApplication, QGraphicsSceneMouseEvent, QMessageBox, QSystemTrayIcon

from tests.helpers import ensure_repo_on_path, suppress_output, temp_cwd

ensure_repo_on_path()

import ne_desktop  # noqa: E402
from ne_desktop import main_window, report_viewer, theme, toolkit_tabs, topology_view, widgets, workers  # noqa: E402
import ne_scan_desktop  # noqa: E402

_APP = QApplication.instance() or QApplication([])


def _sync_pool_start(worker):
    """Run QRunnable synchronously on main thread for deterministic coverage tracing."""
    worker.run()


class _FakeProc:
    def __init__(self, lines=None, rc=0):
        self.stdout = io.StringIO("".join(lines or ["line1\n", "line2\n"]))
        self._rc = rc
        self._alive = True

    def poll(self):
        return None if self._alive else self._rc

    def terminate(self):
        self._alive = False

    def kill(self):
        self._alive = False

    def wait(self, timeout=None):
        self._alive = False
        return self._rc


class TestNeScanDesktopAndTheme(unittest.TestCase):
    def test_entrypoint_and_exports(self):
        self.assertTrue(callable(ne_desktop.run_desktop_app))
        with suppress_output() as (out, _):
            self.assertEqual(ne_scan_desktop.main(["--version"]), 0)
            self.assertIn("Standalone Native Desktop", out.getvalue())

        with mock.patch("ne_desktop.main_window.run_desktop_app", return_value=0) as m_run:
            self.assertEqual(ne_scan_desktop.main(["--theme", "dark"]), 0)
            m_run.assert_called_once_with(theme="dark")

        with mock.patch.object(main_window, "QApplication", return_value=mock.MagicMock(exec=lambda: 0)), \
             mock.patch.object(main_window, "NEScanMainWindow") as m_win:
            m_win.return_value.show.return_value = None
            self.assertEqual(main_window.run_desktop_app(theme="light", argv=[]), 0)

        with mock.patch.object(main_window.QApplication, "instance", return_value=None), \
             mock.patch.object(main_window, "QApplication", side_effect=lambda _a: _APP), \
             mock.patch.object(main_window, "NEScanMainWindow") as m_win:
            m_win.return_value.show.return_value = None
            with mock.patch.object(_APP, "exec", return_value=0):
                self.assertEqual(main_window.run_desktop_app(theme="dark", argv=[]), 0)

    def test_theme_icons_and_settings(self):
        self.assertEqual(theme.resolve_theme_mode("dark", _APP), "dark")
        self.assertEqual(theme.resolve_theme_mode("light", _APP), "light")
        hints_mock = mock.MagicMock()
        hints_mock.colorScheme.return_value = Qt.ColorScheme.Light
        with mock.patch.object(_APP, "styleHints", return_value=hints_mock):
            self.assertEqual(theme.resolve_theme_mode("system", _APP), "light")
        hints_mock.colorScheme.return_value = Qt.ColorScheme.Dark
        with mock.patch.object(_APP, "styleHints", return_value=hints_mock):
            self.assertEqual(theme.resolve_theme_mode("system", _APP), "dark")

        self.assertEqual(theme.apply_theme(_APP, "light"), "light")
        self.assertEqual(theme.get_current_theme(), "light")
        self.assertEqual(theme.apply_theme(_APP, "dark"), "dark")
        self.assertEqual(theme.get_current_theme(), "dark")

        # Verify 2027 design tokens, font helpers, and WCAG AA contrast ratios
        self.assertGreater(len(theme.ui_font(12).families()), 0)
        self.assertGreater(len(theme.mono_font(11).families()), 0)
        for mode in ("dark", "light"):
            tokens = theme.get_theme_tokens(mode)
            self.assertIn("bg", tokens)
            self.assertIn("canvas_bg", tokens)
            self.assertEqual(len(theme.get_chart_palette(mode)), 6)
            self.assertIn("CRITICAL", theme.get_severity_colors(mode))
            self.assertIn("gateway", theme.get_node_colors(mode))

        def _rel_lum(hex_col: str) -> float:
            h = hex_col.lstrip("#")
            rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
            lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
            return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

        def _contrast(fg: str, bg: str) -> float:
            l1, l2 = _rel_lum(fg), _rel_lum(bg)
            hi, lo = max(l1, l2), min(l1, l2)
            return (hi + 0.05) / (lo + 0.05)

        for mode in ("dark", "light"):
            t = theme.get_theme_tokens(mode)
            self.assertGreaterEqual(_contrast(t["text"], t["bg"]), 4.5, msg=f"{mode} text/bg contrast")
            self.assertGreaterEqual(_contrast(t["text"], t["surface"]), 4.5, msg=f"{mode} text/surface contrast")
            self.assertGreaterEqual(_contrast(t["muted"], t["surface"]), 4.5, msg=f"{mode} muted/surface contrast")
            self.assertGreaterEqual(_contrast(t["accent_fg"], t["surface"]), 4.5, msg=f"{mode} accent_fg/surface contrast")
            self.assertGreaterEqual(_contrast(t["accent_fg"], t["node_bg"]), 4.5, msg=f"{mode} accent_fg/node_bg contrast")
            self.assertGreaterEqual(_contrast(t["primary_btn_text"], t["primary_btn_bg"]), 4.5, msg=f"{mode} primary btn contrast")
            self.assertGreaterEqual(_contrast(t["emerald_text"], t["emerald"]), 4.5, msg=f"{mode} accent btn contrast")
            for sev, col in theme.get_severity_colors(mode).items():
                self.assertGreaterEqual(_contrast(col, t["surface"]), 4.5, msg=f"{mode} severity {sev} contrast")

        # Verify zero Qt QSS parse warnings when applying dark & light themes
        from PySide6.QtCore import qInstallMessageHandler

        qt_msgs: list[str] = []
        prev_handler = qInstallMessageHandler(lambda _t, _c, msg: qt_msgs.append(str(msg)))
        try:
            theme.apply_theme(_APP, "light")
            theme.apply_theme(_APP, "dark")
        finally:
            qInstallMessageHandler(prev_handler)
        qss_warnings = [m for m in qt_msgs if "Could not parse stylesheet" in m or "Unknown property" in m]
        self.assertEqual(qss_warnings, [], msg=f"Unexpected QSS warnings: {qss_warnings}")

        pm = theme.create_infinity_pixmap(64)
        self.assertFalse(pm.isNull())
        pm16 = theme.create_infinity_pixmap(16)
        self.assertEqual(pm16.width(), 16)
        icon = theme.create_infinity_icon(64)
        self.assertFalse(icon.isNull())
        icon128 = theme.create_infinity_icon(128)
        self.assertFalse(icon128.isNull())
        avail_widths = {sz.width() for sz in icon128.availableSizes()}
        self.assertTrue({16, 32, 48, 64, 128, 256}.issubset(avail_widths))

        fake_qs = mock.MagicMock()
        fake_qs.value.side_effect = lambda key, default=None: "bad_val" if key == "ui/theme" else None
        with mock.patch.object(theme, "QSettings", return_value=fake_qs):
            loaded = theme.load_ui_settings()
            self.assertEqual(loaded["theme"], "system")
            theme.save_ui_settings(theme="dark", geometry=b"abc")
            fake_qs.setValue.assert_any_call("ui/theme", "dark")
            fake_qs.setValue.assert_any_call("window/geometry", b"abc")
            fake_qs.sync.assert_called_once()

        # Verify Antigravity 2027 theme plugin files exist, parse cleanly, and are not gitignored
        import json
        import subprocess
        from pathlib import Path

        repo_root = Path(__file__).resolve().parents[2]
        theme_dir = repo_root / ".agents" / "themes" / "ne-scan-2027"
        plugin_meta = json.loads((theme_dir / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin_meta["category"], "themes")
        for fname, mode in (("ne-scan-2027-dark.json", "dark"), ("ne-scan-2027-light.json", "light")):
            t_json = json.loads((theme_dir / "themes" / fname).read_text(encoding="utf-8"))
            self.assertEqual(t_json["mode"], mode)
            self.assertIn("background", t_json["seeds"])
            rel = f".agents/themes/ne-scan-2027/themes/{fname}"
            rc = subprocess.run(["git", "check-ignore", "-q", rel], cwd=str(repo_root)).returncode
            self.assertNotEqual(rc, 0, msg=f"{rel} must not be gitignored")


class TestWorkersAndSecurity(unittest.TestCase):
    def test_function_worker_and_process_controller(self):
        seen = []
        w_ok = workers.FunctionWorker(lambda x: x + 1, 41)
        w_ok.signals.finished.connect(seen.append)
        w_ok.run()
        self.assertEqual(seen, [42])

        errs = []

        def _boom():
            raise ValueError("boom")

        w_err = workers.FunctionWorker(_boom)
        w_err.signals.error.connect(errs.append)
        w_err.run()
        self.assertEqual(errs, ["boom"])

        ctrl = workers.ManagedProcessController()
        lines = []
        stopped_rcs = []
        ctrl.line_received.connect(lines.append)
        ctrl.stopped.connect(stopped_rcs.append)
        self.assertFalse(ctrl.is_running())
        ctrl.stop()

        with temp_cwd() as tmp:
            self.assertFalse(ctrl.start("missing_script.py"))
            sc = tmp / "svc.py"
            sc.write_text("print('hi')\n", encoding="utf-8")
            fake_proc = _FakeProc(["hello\n", "world\n"], rc=0)
            with mock.patch.object(workers.ne_paths, "get_bundle_dir", return_value=str(tmp)), \
                 mock.patch.object(workers.ne_paths, "get_base_dir", return_value=str(tmp)), \
                 mock.patch.object(workers.subprocess, "Popen", return_value=fake_proc):
                self.assertTrue(ctrl.start("svc.py", extra_args=["--x"]))
                ctrl.stop(timeout=1.0)
            self.assertFalse(ctrl.is_running())

            # Test frozen branch + already running + TimeoutExpired fallback in stop()
            import threading

            class _BlockingStream:
                def __init__(self, stop_evt):
                    self._stop_evt = stop_evt
                    self.closed = False

                def __iter__(self):
                    yield "ok\n"
                    self._stop_evt.wait(timeout=2.0)

                def close(self):
                    self.closed = True
                    self._stop_evt.set()

            class _StickyProc(_FakeProc):
                def __init__(self):
                    super().__init__(["ok\n"], rc=0)
                    self._stop_evt = threading.Event()
                    self.stdout = _BlockingStream(self._stop_evt)

                def terminate(self):
                    self._stop_evt.set()
                    self._alive = False

                def kill(self):
                    self._stop_evt.set()
                    self._alive = False

                def wait(self, timeout=None):
                    if timeout is not None and not hasattr(self, "_timed_out"):
                        self._timed_out = True
                        raise workers.subprocess.TimeoutExpired("cmd", timeout)
                    self._stop_evt.set()
                    self._alive = False
                    return 0

            fake_proc2 = _StickyProc()
            with mock.patch.object(workers.ne_paths, "get_bundle_dir", return_value=str(tmp)), \
                 mock.patch.object(workers.ne_paths, "get_base_dir", return_value=str(tmp)), \
                 mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(workers.subprocess, "Popen", return_value=fake_proc2):
                self.assertTrue(ctrl.start("svc.py"))
                self.assertFalse(ctrl.start("svc.py"))
                ctrl.stop(timeout=0.5)

    def test_security_guards_and_helpers(self):
        self.assertEqual(workers._slugify_name(""), "")
        self.assertEqual(workers._slugify_name("Office LAN #1!"), "Office_LAN_1")
        self.assertEqual(workers._parse_csv_list(["a", " b ", ""]), ["a", "b"])
        self.assertEqual(workers._parse_csv_list("a, b, "), ["a", "b"])

        self.assertTrue(workers.is_loopback_host("127.0.0.1"))
        self.assertTrue(workers.is_loopback_host("localhost"))
        self.assertTrue(workers.is_loopback_host("::1"))
        self.assertFalse(workers.is_loopback_host("0.0.0.0"))
        self.assertEqual(workers.validate_loopback_listen_ip(""), "127.0.0.1")
        with self.assertRaises(ValueError):
            workers.validate_loopback_listen_ip("192.168.1.10")

        with temp_cwd() as tmp:
            data_dir = tmp / "data"
            out_dir = tmp / "output"
            data_dir.mkdir()
            out_dir.mkdir()
            inp = data_dir / "scan.csv"
            inp.write_text("ip\n1.2.3.4\n", encoding="utf-8")
            out_f = out_dir / "a.json"
            out_f.write_text("{}", encoding="utf-8")
            with mock.patch.object(workers.ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(workers.ne_paths, "OUTPUT_DIR", str(out_dir)):
                self.assertEqual(workers.resolve_safe_input_file(str(inp)), os.path.realpath(inp))
                with self.assertRaises(ValueError):
                    workers.resolve_safe_input_file("../../etc/passwd")
                with self.assertRaises(ValueError):
                    workers.resolve_safe_input_file("")

                self.assertEqual(workers.safe_output_file("a.json"), os.path.realpath(out_f))
                self.assertIsNone(workers.safe_output_file("../evil.json"))
                self.assertIsNone(workers.safe_output_file("missing.json"))

                sub = data_dir / "tftp_sub"
                sub.mkdir()
                self.assertEqual(workers.resolve_safe_tftp_root(""), os.path.join(str(data_dir), "tftp_root"))
                self.assertEqual(workers.resolve_safe_tftp_root(str(sub)), os.path.realpath(sub))
                with self.assertRaises(ValueError):
                    workers.resolve_safe_tftp_root("/etc")

    def test_system_status_lookup_scans_and_reports(self):
        with mock.patch.object(workers.ne_main, "get_local_subnet_hint", return_value=("192.168.1.10", "192.168.1.0/24", "Private")), \
             mock.patch.object(workers.updater, "load_update_channel", return_value="stable"):
            st = workers.get_system_status()
            self.assertEqual(st["default_subnet"], "192.168.1.0/24")
            self.assertEqual(st["update_channel"], "stable")

        self.assertFalse(workers.perform_lookup("")["ok"])
        self.assertEqual(workers.perform_lookup("8.8.8.8")["type"], "ip")
        self.assertEqual(workers.perform_lookup("192.168.1.0/24", include_subnets=2)["type"], "cidr")
        self.assertEqual(workers.perform_lookup("00:50:56")["type"], "mac")
        self.assertEqual(workers.perform_lookup("Cisco")["type"], "vendor")

        with temp_cwd() as tmp:
            out_dir = tmp / "output"
            out_dir.mkdir()
            with mock.patch.object(workers.ne_paths, "OUTPUT_DIR", str(out_dir)):
                with mock.patch.object(workers.network_scanner, "export_results") as m_exp:
                    saved_csv = workers.save_network_scan_csv([{"ip": "1.1.1.1", "mac": "AA", "vendor": "V"}], "Office")
                    self.assertTrue(saved_csv["ok"])
                    m_exp.assert_called_once()

                with mock.patch.object(workers.network_scanner, "parse_target", return_value=["192.168.1.1"]), \
                     mock.patch.object(workers.network_scanner, "run_scan", return_value=[{"ip": "192.168.1.1"}]), \
                     mock.patch.object(workers.network_scanner, "export_results"):
                    ns = workers.run_network_scan_task("192.168.1.0/24", threads=10, save_csv=True, network_name="LAN")
                    self.assertEqual(ns["count"], 1)

                with mock.patch.object(workers.port_scanner, "run_port_scan", return_value=[{"port": 80, "state": "open", "service": "http"}]), \
                     mock.patch.object(workers.port_scanner, "export_results"), \
                     mock.patch.object(workers.port_scanner, "run_udp_scan", return_value=[{"port": 53, "state": "open", "service": "dns"}]):
                    ps = workers.run_port_scan_task("192.168.1.1", preset="custom", custom_ports="80,443", include_udp=True)
                    self.assertEqual(ps["count"], 1)
                    self.assertEqual(ps["udp_count"], 1)

                with mock.patch.object(workers.vuln_scanner, "run_full_scan", return_value=[{"severity": "HIGH"}]), \
                     mock.patch.object(workers.vuln_scanner, "export_report"):
                    vs = workers.run_vuln_scan_task("192.168.1.1")
                    self.assertEqual(vs["count"], 1)

                with mock.patch.object(workers, "run_port_scan_task", return_value={"count": 1}), \
                     mock.patch.object(workers, "run_vuln_scan_task", return_value={"count": 0}):
                    qf = workers.run_quick_full_scan_task("192.168.1.1")
                    self.assertEqual(qf["target"], "192.168.1.1")

                with mock.patch.object(workers.net_device_audit, "audit_network_device", return_value=[{"severity": "HIGH"}]), \
                     mock.patch.object(workers.net_device_audit, "snmp_dictionary_audit", return_value=[{"community": "public"}]):
                    self.assertEqual(workers.run_net_device_audit_task("192.168.1.1", mode="audit")["count"], 1)
                    self.assertEqual(workers.run_net_device_audit_task("192.168.1.1", mode="dict")["count"], 1)

                with mock.patch.object(workers.platform, "system", return_value="Darwin"):
                    self.assertFalse(workers.run_windows_audit_task()["supported"])
                fake_chk = {"status": "PASS", "detail": "ok"}
                with mock.patch.object(workers.platform, "system", return_value="Windows"), \
                     mock.patch.object(workers.windows_audit, "check_windows_version", return_value=fake_chk), \
                     mock.patch.object(workers.windows_audit, "check_smbv1", return_value=fake_chk), \
                     mock.patch.object(workers.windows_audit, "check_firewall", return_value=fake_chk), \
                     mock.patch.object(workers.windows_audit, "check_uac", return_value=fake_chk), \
                     mock.patch.object(workers.windows_audit, "check_rdp_nla", return_value=fake_chk), \
                     mock.patch.object(workers.windows_audit, "check_defender", return_value=fake_chk):
                    wa = workers.run_windows_audit_task()
                    self.assertTrue(wa["supported"])

                # Topology helpers
                topo = {"nodes": [{"id": "n1", "ip": "192.168.1.1", "mac": "00:11:22:33:44:55", "vendor": "Cisco"}]}
                devs = workers.extract_map_devices(topo)
                self.assertEqual(devs[0]["mac_oui"], "00:11:22")
                with mock.patch.object(workers.network_mapper, "generate_html_map"), \
                     mock.patch.object(workers.network_mapper, "export_topology_json"), \
                     mock.patch.object(workers.network_mapper, "export_mermaid_file"):
                    saved = workers.save_topology_outputs(topo, "Lab")
                    self.assertTrue(saved["html_file"].endswith(".html"))
                    self.assertEqual(saved["output_dir"], str(out_dir))
                    self.assertEqual(saved["html_path"], os.path.join(str(out_dir), saved["html_file"]))

                with mock.patch.object(workers.network_mapper, "scan_targets_for_map", return_value=topo), \
                     mock.patch.object(workers.network_mapper, "enrich_topology_snmp") as m_enrich, \
                     mock.patch.object(workers, "save_topology_outputs", return_value={"html_file": "m.html", "json_file": "m.json", "mermaid_file": "m.mmd"}):
                    mt = workers.run_map_task(target="192.168.1.0/24", switch_ip="192.168.1.2", auto_save=True)
                    self.assertEqual(mt["node_count"], 1)
                    m_enrich.assert_called_once()

                with mock.patch.object(workers.network_mapper, "resolve_hosts_mac_vendors"):
                    rm = workers.resolve_map_macs_task(topo, online_oui=True)
                    self.assertEqual(len(rm["devices"]), 1)

                # Output files CRUD + report gen
                jfile = out_dir / "vuln.json"
                jfile.write_text('{"findings": [{"severity": "HIGH"}]}', encoding="utf-8")
                tfile = out_dir / "notes.txt"
                tfile.write_text("hi", encoding="utf-8")
                files = workers.list_output_files()
                self.assertEqual(len(files), 2)
                with mock.patch.object(workers.report_generator, "generate_html_report", return_value=str(out_dir / "vuln_report.html")):
                    rep = workers.generate_html_report_task("vuln.json")
                    self.assertTrue(rep["ok"])
                self.assertTrue(workers.delete_output_file("vuln.json")["ok"])
                self.assertFalse(workers.delete_output_file("vuln.json")["ok"])
                self.assertEqual(workers.clear_output_files()["deleted_count"], 1)

    def test_all_toolkit_actions_and_open_in_terminal(self):
        fake = {"summary": "ok", "rows": []}
        patches = {
            "ping": ("ping_monitor", {}),
            "traceroute": ("traceroute_tool", {"target": "127.0.0.1"}),
            "availability": ("availability_monitor", {}),
            "wol": ("wake_on_lan", {"mac": "AA:BB:CC:DD:EE:FF"}),
            "type7": ("cisco_type7_tool", {"text": "abc"}),
            "mib_view": ("mib_viewer", {"query": "sysDescr"}),
            "mib_walk": ("mib_walk", {"target": "127.0.0.1"}),
            "snmp_browser": ("snmp_mib_browser", {"target": "127.0.0.1"}),
            "mib_scan": ("mib_scanner", {}),
            "sysmib": ("update_system_mibs", {"target": "127.0.0.1"}),
            "snmp_sweep": ("snmp_sweep", {"target": "127.0.0.1/30"}),
            "switch_map": ("switch_port_mapper", {"switch_ip": "127.0.0.1", "vlans": "1,10"}),
            "subnets": ("subnet_list", {"target": "127.0.0.1"}),
            "tcp_reset": ("remote_tcp_reset", {"target": "127.0.0.1"}),
            "proxy_ping": ("proxy_ping", {"router_ip": "127.0.0.1", "destination_ip": "8.8.8.8"}),
            "health": ("snmp_health_monitor", {}),
            "oid_graph": ("snmp_oid_graph", {"target": "127.0.0.1"}),
            "dns_whois": ("dns_whois_resolver", {"query": "example.com"}),
            "dns_struct": ("dns_structure_analyzer", {"domain": "example.com"}),
            "dns_audit": ("dns_audit", {"domain": "example.com"}),
            "ipam": ("ip_address_manager", {"mode": "list"}),
            "cfg_compare": ("config_compare", {"running_config": "a", "startup_config": "b"}),
            "cfg_edit": ("config_editor_viewer", {"mode": "inspect"}),
            "syslog": ("syslog_message_center", {"mode": "query"}),
            "traps": ("snmp_trap_receiver_action", {"mode": "query"}),
            "send_trap": ("snmp_trap_editor", {"target": "127.0.0.1"}),
            "netflow": ("netflow_realtime", {"mode": "query"}),
            "tftp": ("tftp_server_action", {"mode": "status"}),
        }
        with temp_cwd() as tmp:
            data_dir = tmp / "data"
            data_dir.mkdir()
            with mock.patch.object(workers.ne_paths, "DATA_DIR", str(data_dir)):
                for act, (fn_name, params) in patches.items():
                    with mock.patch.object(workers, fn_name, return_value=fake) as m_fn:
                        res = workers.run_toolkit_action(act, params)
                        self.assertTrue(res["ok"])
                        m_fn.assert_called_once()
        with self.assertRaises(ValueError):
            workers.run_toolkit_action("", {})
        with self.assertRaises(ValueError):
            workers.run_toolkit_action("no_such_action", {})

        # open_in_terminal across platforms
        self.assertFalse(workers.open_in_terminal("unknown")["ok"])
        with temp_cwd() as tmp:
            (tmp / "main.py").write_text("# main\n", encoding="utf-8")
            with mock.patch.object(workers.ne_paths, "SCRIPT_DIR", str(tmp)), \
                 mock.patch.object(workers.ne_paths, "get_base_dir", return_value=str(tmp)), \
                 mock.patch.object(workers.subprocess, "Popen") as m_pop:
                with mock.patch.object(workers.platform, "system", return_value="Darwin"):
                    self.assertTrue(workers.open_in_terminal("main")["ok"])
                with mock.patch.object(workers.platform, "system", return_value="Windows"):
                    self.assertTrue(workers.open_in_terminal("main")["ok"])
                with mock.patch.object(workers.platform, "system", return_value="Linux"), \
                     mock.patch.object(workers.shutil, "which", return_value="/usr/bin/xterm"):
                    self.assertTrue(workers.open_in_terminal("main")["ok"])
                self.assertTrue(m_pop.called)


class TestWidgetsTopologyReportsToolkitAndWindow(unittest.TestCase):
    def test_widgets_and_console(self):
        lc = widgets.LineChartWidget()
        lc.resize(400, 180)
        lc.set_data(
            [{"label": "RTT", "unit": "ms", "points": [{"x": "t1", "y": 5.0}, {"x": "t2", "y": 15.0}]}],
            warning_threshold=10.0,
            critical_threshold=14.0,
        )
        theme.apply_theme(_APP, "light")
        lc.grab()
        theme.apply_theme(_APP, "dark")
        lc.grab()
        lc.close()

        rg = widgets.RadialGaugeWidget()
        rg.resize(400, 140)
        rg.set_gauges([{"label": "CPU", "value": 45.0, "max": 100.0, "unit": "%"}, {"label": "RAM", "value": 92.0, "max": 100.0, "unit": "%"}])
        theme.apply_theme(_APP, "light")
        rg.grab()
        theme.apply_theme(_APP, "dark")
        rg.grab()
        rg.close()

        tbl = widgets.ResultsTableWidget("T")
        tbl.set_rows([{"ip": "1.1.1.1", "severity": "CRITICAL"}, {"ip": "2.2.2.2", "status": "OK"}])
        tbl.refresh_theme("light")
        tbl.refresh_theme("dark")
        tbl._apply_filter("1.1")
        self.assertIn("1.1.1.1", tbl.build_csv_text())
        with temp_cwd() as tmp:
            out_csv = str(tmp / "out.csv")
            self.assertEqual(tbl.export_csv_dialog(out_csv), out_csv)
            self.assertTrue(os.path.isfile(out_csv))

            # Verify default dialog path & bare filename route to OUTPUT_DIR
            out_dir = tmp / "output"
            with mock.patch.object(widgets.ne_paths, "OUTPUT_DIR", str(out_dir)), \
                 mock.patch.object(widgets.QFileDialog, "getSaveFileName", return_value=(str(out_dir / "dialog.csv"), "CSV")) as m_save:
                self.assertEqual(tbl.export_csv_dialog(), str(out_dir / "dialog.csv"))
                self.assertEqual(m_save.call_args.args[2], os.path.join(str(out_dir), "ne_scan_export.csv"))
                self.assertEqual(tbl.export_csv_dialog("bare.csv"), os.path.join(str(out_dir), "bare.csv"))
                self.assertTrue((out_dir / "bare.csv").is_file())
        tbl.close()

        cp = widgets.ConsolePanelWidget("SCP", "extras/siraspaces/scp_server.py")
        with mock.patch.object(cp.controller, "start", return_value=True), \
             mock.patch.object(cp.controller, "stop") as m_stop:
            cp.args_input.setText("--port 2222")
            self.assertTrue(cp.start_service())
            cp.stop_service()
            m_stop.assert_called_once()
        cp._on_stopped(0)
        cp.close()

    def test_numeric_spinboxes_multi_digit_and_thai(self):
        from PySide6.QtGui import QValidator

        sb = widgets.NumericSpinBox(1, 1000, 4)
        sb.setPrefix("VLSM: ")
        sb.setSuffix("x")
        self.assertEqual(sb.validate("VLSM: 60x", 8)[0], QValidator.State.Acceptable)
        self.assertEqual(sb.validate("VLSM: ๒๕x", 8)[1], "VLSM: 25x")
        self.assertEqual(sb.validate("", 0)[0], QValidator.State.Intermediate)
        self.assertEqual(sb.validate("VLSM: 9999x", 10)[0], QValidator.State.Intermediate)
        self.assertEqual(sb.validate("VLSM: abcx", 9)[0], QValidator.State.Invalid)
        self.assertEqual(sb.validate("VLSM: 1234567x", 12)[0], QValidator.State.Invalid)
        self.assertEqual(sb.fixup("VLSM: 9999x"), "VLSM: 1000x")
        self.assertEqual(sb.fixup("VLSM: x"), "VLSM: 1x")
        self.assertEqual(sb.fixup("VLSM: ๒๕x"), "VLSM: 25x")
        sb.close()

        dsb = widgets.NumericDoubleSpinBox(0.1, 60.0, 1.0, step=0.1, decimals=2)
        dsb.setSuffix(" s")
        self.assertEqual(dsb.validate("12.5 s", 4)[0], QValidator.State.Acceptable)
        self.assertEqual(dsb.validate("๑๒.๕ s", 4)[1], "12.5 s")
        self.assertEqual(dsb.validate(".", 1)[0], QValidator.State.Intermediate)
        self.assertEqual(dsb.validate("12. s", 3)[0], QValidator.State.Intermediate)
        self.assertEqual(dsb.validate("999.0 s", 5)[0], QValidator.State.Intermediate)
        self.assertEqual(dsb.validate("1.2.3 s", 5)[0], QValidator.State.Invalid)
        self.assertEqual(dsb.validate("12345.0 s", 7)[0], QValidator.State.Invalid)
        self.assertEqual(dsb.fixup("999.9 s"), "60.00 s")
        self.assertEqual(dsb.fixup("bad s"), "0.10 s")
        self.assertEqual(dsb.fixup("๑๒.๕ s"), "12.50 s")
        dsb.close()

        # Negative range edge check
        nsb = widgets.NumericSpinBox(-10, 10, 0)
        self.assertEqual(nsb.validate("-", 1)[0], QValidator.State.Intermediate)
        self.assertEqual(nsb.validate("-5", 2)[0], QValidator.State.Acceptable)
        nsb.close()

    def test_topology_view_and_tab(self):
        topo = {
            "nodes": [
                {"id": "gw", "ip": "192.168.1.1", "mac": "AA:BB:CC:00:00:01", "vendor": "Cisco", "role": "gateway"},
                {"id": "sw", "ip": "192.168.1.2", "mac": "AA:BB:CC:00:00:02", "vendor": "Aruba", "role": "switch"},
                {"id": "cam", "ip": "192.168.1.50", "mac": "AA:BB:CC:00:00:03", "vendor": "Hikvision", "role": "camera"},
            ],
            "edges": [{"source": "gw", "target": "sw"}, {"source": "sw", "target": "cam"}],
        }
        self.assertEqual(len(topology_view.compute_layout_positions(topo["nodes"], "tree")), 3)
        self.assertEqual(len(topology_view.compute_layout_positions(topo["nodes"], "radial")), 3)
        self.assertEqual(len(topology_view.compute_layout_positions(topo["nodes"], "cluster")), 3)
        self.assertEqual(topology_view.compute_layout_positions([]), {})

        view = topology_view.TopologyGraphicsView()
        selected = []
        self.assertEqual(view.render_topology(topo, layout_mode="tree", on_select=selected.append), 3)
        pm = QPixmap(400, 300)
        p = QPainter(pm)
        for item in view.scene().items():
            if isinstance(item, topology_view.TopologyNodeItem):
                item.paint(p, None, None)
                ev_press = QGraphicsSceneMouseEvent(QGraphicsSceneMouseEvent.Type.GraphicsSceneMousePress)
                item.mousePressEvent(ev_press)
                break
        p.end()
        self.assertEqual(len(selected), 1)
        view.fit_all()
        view.reset_zoom()
        view.wheelEvent(mock.MagicMock(angleDelta=lambda: QPoint(0, 120)))

        with temp_cwd() as tmp:
            png = str(tmp / "t.png")
            svg = str(tmp / "t.svg")
            view.apply_theme("light")
            self.assertEqual(view.export_png(png), png)
            self.assertEqual(view.export_svg(svg), svg)
            self.assertTrue(os.path.isfile(png))
            self.assertTrue(os.path.isfile(svg))
            view.apply_theme("dark")
        view.close()

        pool = mock.MagicMock()
        pool.start.side_effect = _sync_pool_start
        tab = topology_view.TopologyTabWidget(pool)
        tab.target_input.setText("192.168.1.0/24")
        fake_res = {"topo": topo, "devices": [{"ip": "192.168.1.1"}], "node_count": 3, "html_file": "map.html"}
        with mock.patch.object(topology_view, "run_map_task", return_value=fake_res), \
             mock.patch.object(topology_view, "save_topology_outputs", return_value={"json_file": "a.json", "mermaid_file": "a.mmd"}), \
             mock.patch.object(topology_view, "resolve_map_macs_task", return_value={"topo": topo, "devices": []}):
            tab.start_live_scan()
            tab.choose_import_file("scan.csv")
            tab.save_current_map()
            tab.resolve_current_macs()
        tab.apply_theme("light")
        tab.apply_theme("dark")
        tab.show_inspector(topo["nodes"][0])
        with mock.patch.object(topology_view, "run_map_task", side_effect=RuntimeError("boom")):
            tab.start_live_scan()
        with temp_cwd() as tmp:
            data_dir = tmp / "data"
            out_dir = tmp / "output"
            with mock.patch.object(topology_view.ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(topology_view.ne_paths, "OUTPUT_DIR", str(out_dir)), \
                 mock.patch.object(topology_view.QFileDialog, "getOpenFileName", return_value=("", "")) as m_open, \
                 mock.patch.object(topology_view.QFileDialog, "getSaveFileName", side_effect=[(str(out_dir / "d.png"), "PNG"), (str(out_dir / "d.svg"), "SVG")]) as m_save:
                tab.choose_import_file()
                self.assertEqual(m_open.call_args.args[2], str(data_dir))
                self.assertEqual(tab.export_png_dialog(), str(out_dir / "d.png"))
                self.assertEqual(tab.export_svg_dialog(), str(out_dir / "d.svg"))
                self.assertEqual(m_save.call_args_list[0].args[2], os.path.join(str(out_dir), "topology.png"))
                self.assertEqual(m_save.call_args_list[1].args[2], os.path.join(str(out_dir), "topology.svg"))
            self.assertTrue(tab.export_png_dialog(str(tmp / "tab.png")).endswith(".png"))
            self.assertTrue(tab.export_svg_dialog(str(tmp / "tab.svg")).endswith(".svg"))
        tab.close()

    def test_report_viewer_and_toolkit_tabs(self):
        with temp_cwd() as tmp:
            out_dir = tmp / "output"
            out_dir.mkdir()
            jf = out_dir / "r.json"
            jf.write_text('{"findings": [{"severity": "CRITICAL"}, {"severity": "HIGH"}, {"severity": "MEDIUM"}, {"status": "OK"}]}', encoding="utf-8")
            cf = out_dir / "r.csv"
            cf.write_text("ip,status\n1.1.1.1,ONLINE\n", encoding="utf-8")

            stats, rows, _raw = report_viewer.parse_report_file(str(jf))
            self.assertEqual(stats["critical"], 1)
            self.assertEqual(len(rows), 4)
            stats_c, rows_c, _ = report_viewer.parse_report_file(str(cf))
            self.assertEqual(stats_c["ok"], 1)
            self.assertEqual(len(rows_c), 1)
            pf = out_dir / "r.pdf"
            pf.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n%%EOF\n")
            stats_p, rows_p, raw_p = report_viewer.parse_report_file(str(pf))
            self.assertEqual(stats_p["ok"], 1)
            self.assertIn("PDF Document Summary", raw_p)
            self.assertGreaterEqual(len(rows_p), 4)

            with mock.patch.object(workers.ne_paths, "OUTPUT_DIR", str(out_dir)), \
                 mock.patch.object(report_viewer, "generate_html_report_task", return_value={"ok": True, "file": "r.html"}):
                rv = report_viewer.NativeReportViewerWidget()
                self.assertEqual(rv.refresh_files(), 3)
                rv.apply_theme("light")
                rv.apply_theme("dark")
                rv.file_list.setCurrentRow(0)
                self.assertIsNotNone(rv.export_selected_html())
                rv.file_list.setCurrentRow(0)
                self.assertTrue(rv.delete_selected_file())
                with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                    self.assertGreaterEqual(rv.clear_all_files(confirm=False), 1)
                rv.close()

        pool = mock.MagicMock()
        pool.start.side_effect = _sync_pool_start
        for builder in (
            toolkit_tabs.build_diagnostics_tab,
            toolkit_tabs.build_snmp_tab,
            toolkit_tabs.build_dns_ipam_tab,
            toolkit_tabs.build_netops_tab,
        ):
            w = builder(pool)
            fake_out = {"summary": "done", "rows": [{"k": "v"}], "gauges": [{"label": "CPU", "value": 10}], "series": [{"label": "S", "points": [{"x": "0", "y": 1}]}], "warnings": ["w"]}
            with mock.patch.object(toolkit_tabs, "run_toolkit_action", return_value=fake_out):
                for idx in range(w.action_combo.count()):
                    w.action_combo.setCurrentIndex(idx)
                    w.execute_current()
            with mock.patch.object(toolkit_tabs, "run_toolkit_action", side_effect=RuntimeError("err")):
                w.execute_current()
            w.close()

    def test_main_window_lifecycle_and_actions(self):
        fake_status = {
            "app_name": "NE_Scan",
            "app_version": "2.7.0",
            "is_beta": True,
            "app_channel": "beta",
            "update_channel": "stable",
            "db_updated": "2026-12",
            "os": "macOS 15",
            "hostname": "host",
            "python": "3.14",
            "local_ip": "127.0.0.1",
            "ip_scope": "Loopback",
            "default_subnet": "127.0.0.0/8",
            "output_dir": "/tmp/out",
            "data_dir": "/tmp/data",
            "oui_builtin": 2040,
            "oui_cached": 0,
            "unique_vendors": 69,
            "special_ip_ranges": 30,
            "known_ip_services": 40,
        }
        with contextlib.ExitStack() as stack:
            for ctx in (
                mock.patch.object(theme, "load_ui_settings", return_value={"theme": "dark", "geometry": None}),
                mock.patch.object(theme, "save_ui_settings"),
                mock.patch.object(main_window, "get_system_status", return_value=fake_status),
                mock.patch.object(main_window.updater, "check_github_update", return_value={"ok": True, "update_available": False, "current_version": "2.7.0"}),
                mock.patch.object(main_window.updater, "save_update_channel"),
                mock.patch.object(main_window.updater, "apply_git_update", return_value={"ok": True, "message": "up to date"}),
                mock.patch.object(main_window, "open_in_terminal", return_value={"ok": True, "title": "CLI", "mode": "Terminal.app"}),
                mock.patch.object(main_window, "run_network_scan_task", return_value={"count": 1, "results": [{"ip": "127.0.0.1"}]}),
                mock.patch.object(main_window, "save_network_scan_csv", return_value={"ok": True, "file": "net.csv"}),
                mock.patch.object(main_window, "run_port_scan_task", return_value={"target": "127.0.0.1", "preset": "quick", "count": 1, "results": [{"port": 80, "state": "open", "service": "http"}]}),
                mock.patch.object(main_window, "export_port_scan_pdf_task", return_value={"ok": True, "file": "p.pdf", "path": "/tmp/p.pdf"}),
                mock.patch.object(main_window, "get_api_key_status_task", return_value={"ipinfo_configured": True, "ipinfo_masked": "abcd...efgh", "virustotal_configured": True, "virustotal_masked": "1234...5678", "keys_file": "/tmp/api_keys.json"}),
                mock.patch.object(main_window, "save_api_keys_task", return_value={"ok": True}),
                mock.patch.object(main_window, "update_ipinfo_db_task", return_value={"ok": True, "total_rows": 400}),
                mock.patch.object(main_window, "perform_lookup", return_value={"ok": True, "type": "ip", "data": {"ip": "127.0.0.1"}, "display": {"cards": [{"label": "IP", "value": "127.0.0.1", "sub": "IPv4"}], "detail_rows": [{"category": "Class", "field": "IP", "value": "127.0.0.1"}], "intel_rows": [{"source": "VT", "field": "Verdict", "value": "CLEAN", "status": "OK"}]}}),
                mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes),
                mock.patch.object(QMessageBox, "information"),
            ):
                stack.enter_context(ctx)
            win = main_window.NEScanMainWindow(_APP, initial_theme="dark")
            win.pool = mock.MagicMock()
            win.pool.start.side_effect = _sync_pool_start

            # Startup Infinity Overlay: shown once on initial show(), non-blocking, theme-aware, clean teardown
            win.show()
            _APP.processEvents()
            self.assertTrue(win.startup_overlay.isVisible())
            self.assertTrue(win.startup_overlay.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
            self.assertFalse(win.startup_overlay.grab().isNull())

            win.resize(1360, 880)
            _APP.processEvents()
            cw = win.centralWidget()
            self.assertEqual(win.startup_overlay.x(), cw.width() - win.startup_overlay.width() - 24)
            self.assertEqual(win.startup_overlay.y(), cw.height() - win.startup_overlay.height() - 24)

            self.assertEqual(win.set_theme_mode("light"), "light")
            self.assertFalse(win.startup_overlay.grab().isNull())
            self.assertEqual(win.set_theme_mode("dark"), "dark")

            win.startup_overlay._on_hold_timeout()
            for _ in range(12):
                win.startup_overlay._on_fade_tick()
            self.assertFalse(win.startup_overlay.isVisible())
            win.startup_overlay.paintEvent(QPaintEvent(win.startup_overlay.rect()))

            win.startup_overlay.start(duration_ms=2200)
            self.assertTrue(win.startup_overlay.isVisible())
            win.dismiss_startup_overlay(immediate=False)
            self.assertTrue(win.startup_overlay._fade_timer.isActive())
            win.dismiss_startup_overlay(immediate=True)
            self.assertFalse(win.startup_overlay.isVisible())
            self.assertFalse(win.startup_overlay._hold_timer.isActive())
            self.assertFalse(win.startup_overlay._fade_timer.isActive())

            # restore_window() must NOT replay the startup overlay
            win.hide()
            win.restore_window()
            _APP.processEvents()
            self.assertFalse(win.startup_overlay.isVisible())

            win._on_tab_changed(0)
            win._on_tab_changed(11)
            win.chan_combo.setCurrentText("beta")
            win._apply_channel_change()
            win._check_update()
            win._apply_update()
            win._run_net_scan()
            win._save_net_csv()
            win._run_port_scan()
            self.assertEqual(win._export_port_pdf("/tmp/p.pdf"), "/tmp/p.pdf")
            with mock.patch.object(main_window.QFileDialog, "getSaveFileName", return_value=("/tmp/p2.pdf", "PDF")):
                self.assertEqual(win._export_port_pdf(), "/tmp/p.pdf")
            win.lk_query.setText("127.0.0.1")
            win._run_lookup()
            with mock.patch.object(main_window.QDialog, "exec", return_value=main_window.QDialog.DialogCode.Accepted):
                self.assertTrue(win._open_api_keys_dialog())
            with mock.patch.object(main_window.QDialog, "exec", return_value=main_window.QDialog.DialogCode.Rejected):
                self.assertFalse(win._open_api_keys_dialog())
            # Cover workers wrapper tasks directly
            with temp_cwd() as tmp_w:
                with mock.patch.object(workers.ne_paths, "OUTPUT_DIR", str(tmp_w)), \
                     mock.patch.object(workers.ne_paths, "DATA_DIR", str(tmp_w)):
                    p_res = workers.export_port_scan_pdf_task("127.0.0.1", [{"port": 80, "state": "open", "service": "http"}])
                    self.assertTrue(os.path.isfile(p_res["path"]))
                    with mock.patch.object(workers.ne_intel, "download_ipinfo_databases", return_value={"ok": True, "total_rows": 4}):
                        self.assertEqual(workers.update_ipinfo_db_task()["total_rows"], 4)
                    sv = workers.save_api_keys_task(ipinfo_token="abcd1234", virustotal_api_key="xyz98765")
                    self.assertTrue(sv["ok"])
                    self.assertTrue(workers.get_api_key_status_task()["ipinfo_configured"])
            win._open_term("main")
            win._on_tray_activated(QSystemTrayIcon.ActivationReason.Trigger)
            win.restore_window()

            # Trigger worker error callback path
            with mock.patch.object(main_window, "run_port_scan_task", side_effect=RuntimeError("scan fail")):
                win._run_port_scan()

            # Close hides to tray when not force-quitting
            ev = QCloseEvent()
            with mock.patch.object(win.tray_icon, "isVisible", return_value=True):
                win.closeEvent(ev)
                self.assertFalse(ev.isAccepted())

            # Real quit stops consoles and exits
            with mock.patch.object(win.app, "quit") as m_quit:
                win.quit_application()
                m_quit.assert_called_once()
            win.close()


if __name__ == "__main__":
    unittest.main()
