"""Mocked unit tests for ne_scan_gui.py (100% function coverage)."""

import inspect
import json
import os
import stat
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import ne_paths
import ne_scan_gui as gui
from tests.helpers import FakeSocket, suppress_output, temp_cwd


class TestNeScanGui(unittest.TestCase):
    def _wait_job(self, jobs, jid, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            rec = jobs.get_job(jid)
            if rec and rec["status"] in ("done", "error"):
                return rec
            time.sleep(0.02)
        self.fail(f"Job {jid} did not finish in time")

    def test_helpers_status_lookup_files_and_terminal(self):
        port = gui.find_available_port("127.0.0.1", preferred=0)
        self.assertGreater(port, 0)
        with mock.patch("ne_scan_gui.socket.socket", side_effect=OSError("busy")):
            self.assertEqual(gui.find_available_port("127.0.0.1", preferred=9999), 9999)

        with mock.patch("ne_scan_gui.ne_main.get_local_subnet_hint", return_value=("192.168.1.50", "192.168.1.0/24", "Private (RFC 1918)")), \
             mock.patch("ne_scan_gui.updater.load_update_channel", return_value="stable"):
            st = gui.get_system_status(active_jobs=1)
            self.assertEqual(st["local_ip"], "192.168.1.50")
            self.assertEqual(st["active_jobs"], 1)
            self.assertEqual(st["update_channel"], "stable")

        with mock.patch("ne_scan_gui.updater.load_update_channel", return_value="stable"):
            html = gui.build_dashboard_html("tok123")
            self.assertIn("tok123", html)
            self.assertIn("NE_Scan", html)
            self.assertIn("betaConfirmBox", html)
            self.assertIn("mapNetworkName", html)
            self.assertIn("mapAutoSave", html)
            self.assertIn("clearAllReports", html)

        with mock.patch("ne_scan_gui.ne_version.__version__", "2.7.0-beta.2026123001"), \
             mock.patch("ne_scan_gui.updater.load_update_channel", return_value="beta"):
            html_beta = gui.build_dashboard_html("tokbeta")
            self.assertIn("NE_Scan BETA", html_beta)
            self.assertIn('class="badge-beta">BETA<', html_beta)

        self.assertFalse(gui.perform_lookup("")["ok"])
        self.assertEqual(gui.perform_lookup("192.168.1.0/24")["type"], "cidr")
        self.assertEqual(gui.perform_lookup("8.8.8.8")["type"], "ip")
        self.assertEqual(gui.perform_lookup("BC:24:11")["type"], "mac")
        self.assertEqual(gui.perform_lookup("0050.56ab.cdef")["type"], "mac")
        self.assertEqual(gui.perform_lookup("ubiquiti")["type"], "vendor")

        with temp_cwd() as tmp:
            (tmp / "sample.csv").write_text("ip\n1.2.3.4\n", encoding="utf-8")
            (tmp / "report.html").write_text("<h1>hi</h1>", encoding="utf-8")
            (tmp / "ignore.bin").write_bytes(b"\x00")
            saved = (ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR)
            ne_paths.OUTPUT_DIR = ne_paths.DATA_DIR = str(tmp)
            try:
                outs = gui.list_output_files()
                self.assertEqual(len(outs), 2)
                ins = gui.list_input_files()
                self.assertTrue(any(f["label"].endswith("sample.csv") for f in ins))
                self.assertIsNotNone(gui.safe_output_file("report.html"))
                self.assertIsNone(gui.safe_output_file("../secret"))
                self.assertIsNone(gui.safe_output_file("missing.html"))
            finally:
                ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR = saved

        # open_in_terminal across OS branches
        self.assertFalse(gui.open_in_terminal("nonexistent")["ok"])
        with mock.patch("ne_scan_gui.os.path.exists", return_value=False):
            self.assertFalse(gui.open_in_terminal("main")["ok"])
        with mock.patch("ne_scan_gui.platform.system", return_value="Darwin"), \
             mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
            self.assertTrue(gui.open_in_terminal("cisco")["ok"])
            m_pop.assert_called_once()
        with mock.patch("ne_scan_gui.platform.system", return_value="Windows"), \
             mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
            self.assertTrue(gui.open_in_terminal("main")["ok"])
            m_pop.assert_called_once()
        with mock.patch("ne_scan_gui.platform.system", return_value="Linux"), \
             mock.patch("ne_scan_gui.shutil.which", return_value="/usr/bin/xterm"), \
             mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
            self.assertTrue(gui.open_in_terminal("bcast")["ok"])
            m_pop.assert_called_once()
        with mock.patch("ne_scan_gui.platform.system", return_value="Linux"), \
             mock.patch("ne_scan_gui.shutil.which", return_value=None):
            self.assertFalse(gui.open_in_terminal("main")["ok"])
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch("ne_scan_gui.platform.system", return_value="Windows"), \
             mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
            self.assertTrue(gui.open_in_terminal("main")["ok"])
            self.assertIn("--run-module", m_pop.call_args[0][0])

    def test_job_manager_and_tasks(self):
        jm = gui.JobManager()
        jid_ok = jm.start_job("ok", lambda: {"v": 42})
        self.assertEqual(self._wait_job(jm, jid_ok)["result"], {"v": 42})

        def _boom():
            raise RuntimeError("kaboom")

        jid_err = jm.start_job("err", _boom)
        self.assertEqual(self._wait_job(jm, jid_err)["status"], "error")
        self.assertIsNone(jm.get_job("nope"))

        with temp_cwd() as tmp, suppress_output():
            saved = (ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR)
            ne_paths.OUTPUT_DIR = ne_paths.DATA_DIR = str(tmp)
            try:
                fake_hosts = [{"ip": "192.168.1.1", "mac": "BC:24:11:01:02:03", "vendor": "Proxmox", "os": "Linux", "device_type": "VM", "hostname": "pve", "status": "Online"}]
                with mock.patch("ne_scan_gui.network_scanner.run_scan", return_value=fake_hosts):
                    r = gui._run_network_scan_task("192.168.1.1", threads=4, save_csv=False, network_name="BranchA")
                    self.assertEqual(r["count"], 1)
                    self.assertFalse(r["saved"])
                    saved_net = gui._run_save_network_scan_task(r["scan_id"], network_name="BranchA")
                    self.assertTrue(saved_net["file"].startswith("BranchA_"))
                with self.assertRaises(ValueError):
                    gui._run_save_network_scan_task("missing-scan")
                with self.assertRaises(ValueError):
                    gui._run_network_scan_task("not_valid_target")

                # _run_port_scan_task unmocked against port_scanner.run_port_scan (QA-17)
                sig = inspect.signature(gui.port_scanner.run_port_scan)
                self.assertIn("max_threads", sig.parameters)
                with mock.patch("ne_scan_gui.port_scanner.scan_port", return_value={"port": 80, "state": "OPEN", "service": "HTTP", "banner": ""}), \
                     mock.patch("ne_scan_gui.port_scanner.export_results") as m_ps_exp:
                    rp_real = gui._run_port_scan_task("192.168.1.1", preset="custom", custom_ports="80")
                    self.assertEqual(rp_real["count"], 1)
                    m_ps_exp.assert_called_once()

                with mock.patch("ne_scan_gui.port_scanner.run_port_scan", return_value=[{"port": 80, "state": "open", "service": "HTTP", "banner": ""}]):
                    rp = gui._run_port_scan_task("192.168.1.1", preset="custom", custom_ports="80,443")
                    self.assertEqual(rp["count"], 1)
                with self.assertRaises(ValueError):
                    gui._run_port_scan_task("")
                with self.assertRaises(ValueError):
                    gui._run_port_scan_task("192.168.1.1", preset="custom", custom_ports="bad")

                with mock.patch("ne_scan_gui.vuln_scanner.run_full_scan", return_value=[{"severity": "HIGH", "module": "m", "title": "t", "description": "d", "recommendation": "r"}]):
                    rv = gui._run_vuln_scan_task("192.168.1.1")
                    self.assertEqual(rv["count"], 1)
                    rv_trav = gui._run_vuln_scan_task("..\\..\\evil/host")
                    self.assertNotIn("..", rv_trav["file"])
                    self.assertNotIn("\\", rv_trav["file"])
                    rv_dots = gui._run_vuln_scan_task("127.0.0.1..2")
                    self.assertNotIn("..", rv_dots["file"])
                    self.assertIsNotNone(gui.safe_output_file(rv_dots["file"]))
                with self.assertRaises(ValueError):
                    gui._run_vuln_scan_task("")

                sample_topo = {
                    "type": "topology",
                    "meta": {"network_name": "Office-LAN"},
                    "nodes": [
                        {"id": "wan_internet", "is_virtual": True},
                        {"id": "host_1", "ip": "192.168.1.10", "mac": "00:50:56:11:22:33", "vendor": "Unknown", "is_virtual": False},
                    ],
                    "edges": [],
                    "summary": {"total_devices": 1},
                }
                with mock.patch("ne_scan_gui.network_mapper.scan_targets_for_map", return_value=sample_topo), \
                     mock.patch("ne_scan_gui.network_mapper.save_outputs") as m_save:
                    rm_nosave = gui._run_map_task(target="192.168.1.0/30", network_name="Office-LAN", auto_save=False)
                    self.assertFalse(rm_nosave["saved"])
                    self.assertTrue(rm_nosave["html_url"].startswith("/preview/"))
                    m_save.assert_not_called()

                    saved_map = gui._run_save_map_task(rm_nosave["preview_id"], network_name="Office-Saved")
                    self.assertTrue(saved_map["saved"])
                    self.assertTrue(saved_map["html_file"].startswith("Office-Saved_"))
                    m_save.assert_called_once()

                    resolved = gui._run_resolve_map_macs_task(rm_nosave["preview_id"], online_oui=False)
                    self.assertEqual(resolved["devices"][0]["vendor"], "VMware")

                with self.assertRaises(ValueError):
                    gui._run_save_map_task("missing-preview")
                with self.assertRaises(ValueError):
                    gui._run_resolve_map_macs_task("missing-preview")

                # Cache eviction limit check & report delete / clear tasks
                for idx in range(gui._MAX_PREVIEWS + 2):
                    gui._cache_preview(gui._TOPO_PREVIEWS, f"p_{idx}", sample_topo)
                self.assertLessEqual(len(gui._TOPO_PREVIEWS), gui._MAX_PREVIEWS)

                (tmp / "del_me.html").write_text("x", encoding="utf-8")
                self.assertTrue(gui._run_delete_output_file_task("del_me.html")["ok"])
                self.assertFalse(gui._run_delete_output_file_task("del_me.html")["ok"])
                (tmp / "clear_me.json").write_text("{}", encoding="utf-8")
                self.assertGreaterEqual(gui._run_clear_output_task()["deleted_count"], 1)

                with mock.patch("ne_scan_gui.network_mapper.scan_targets_for_map", return_value={"nodes": [{}], "edges": []}), \
                     mock.patch("ne_scan_gui.network_mapper.save_outputs"):
                    rm = gui._run_map_task(target="192.168.1.0/30")
                    self.assertEqual(rm["node_count"], 1)

                with mock.patch("ne_scan_gui.network_mapper.scan_targets_for_map", return_value=None):
                    with self.assertRaises(ValueError):
                        gui._run_map_task(target="bad_target")

                with mock.patch("ne_scan_gui.network_mapper.load_hosts_from_file", return_value=(None, {}, {"nodes": [{}, {}], "edges": []})), \
                     mock.patch("ne_scan_gui.network_mapper.save_outputs"):
                    rm2 = gui._run_map_task(input_file="dummy.json")
                    self.assertEqual(rm2["node_count"], 2)

                with self.assertRaises(ValueError):
                    gui._run_map_task()

                with mock.patch("ne_scan_gui.mac_ip_db.update_oui_cache", return_value=(5, "/tmp/oui.json")):
                    self.assertEqual(gui._run_update_oui_task()["count"], 5)

                with mock.patch("ne_scan_gui.updater.check_github_update", return_value={"ok": True, "update_available": False}):
                    self.assertTrue(gui._run_update_check_task()["ok"])

                with mock.patch("ne_scan_gui.updater.apply_git_update", return_value={"ok": True, "message": "ok"}):
                    self.assertTrue(gui._run_update_apply_task()["ok"])

                with mock.patch("ne_scan_gui.updater.save_update_channel", return_value=("beta", "/tmp/cfg.json")):
                    self.assertEqual(gui._run_set_update_channel_task("beta")["update_channel"], "beta")
            finally:
                ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR = saved

    def test_http_server_endpoints_and_run_gui_main(self):
        with temp_cwd() as tmp:
            (tmp / "hello.html").write_text("<h1>OK</h1>", encoding="utf-8")
            saved = (ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR)
            ne_paths.OUTPUT_DIR = ne_paths.DATA_DIR = str(tmp)
            server = gui.create_server("127.0.0.1", port=0, token="secret-tok")
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def get_resp(url, headers=None):
                    req = urllib.request.Request(url, headers=headers or {})
                    with urllib.request.urlopen(req) as resp:
                        return resp.status, dict(resp.headers), resp.read()

                # GET endpoints + security headers + /files/*.html CSP
                _, hdrs_root, body_root = get_resp(f"{base}/")
                self.assertIn(b"secret-tok", body_root)
                self.assertEqual(hdrs_root.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(hdrs_root.get("X-Frame-Options"), "SAMEORIGIN")
                self.assertEqual(hdrs_root.get("Referrer-Policy"), "no-referrer")

                self.assertEqual(json.loads(get_resp(f"{base}/api/status")[2])["app_name"], "NE_Scan")
                self.assertEqual(json.loads(get_resp(f"{base}/api/lookup?q=8.8.8.8")[2])["type"], "ip")
                self.assertEqual(len(json.loads(get_resp(f"{base}/api/reports")[2])["files"]), 1)
                self.assertIn("files", json.loads(get_resp(f"{base}/api/inputs")[2]))
                with mock.patch("ne_scan_gui._run_update_check_task", return_value={"ok": True, "update_available": False}):
                    self.assertTrue(json.loads(get_resp(f"{base}/api/update/check")[2])["ok"])

                _, hdrs_html, body_html = get_resp(f"{base}/files/hello.html")
                self.assertEqual(body_html, b"<h1>OK</h1>")
                self.assertEqual(hdrs_html.get("Content-Security-Policy"), gui.REPORT_HTML_CSP)

                # Disallowed output file extensions (.svg, .xhtml) return 403
                for disallowed in ("evil.svg", "evil.xhtml"):
                    (tmp / disallowed).write_text("<svg/>", encoding="utf-8")
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        with urllib.request.urlopen(f"{base}/files/{disallowed}"):
                            pass
                    try:
                        self.assertEqual(cm.exception.code, 403)
                    finally:
                        cm.exception.close()

                gui._cache_preview(gui._TOPO_PREVIEWS, "prev123", {"type": "topology", "nodes": [], "edges": [], "meta": {}, "summary": {}})
                _, hdrs_prev, body_prev = get_resp(f"{base}/preview/prev123")
                self.assertIn(b"Network Topology Map", body_prev)
                self.assertEqual(hdrs_prev.get("Content-Security-Policy"), gui.REPORT_HTML_CSP)

                for missing_url in (f"{base}/api/jobs/none", f"{base}/files/nope.html", f"{base}/preview/nope", f"{base}/unknown"):
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        with urllib.request.urlopen(missing_url):
                            pass
                    try:
                        self.assertEqual(cm.exception.code, 404)
                    finally:
                        cm.exception.close()

                # DNS rebinding defense: spoofed Host header rejected with 403
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    get_resp(f"{base}/", headers={"Host": f"evil.attacker.com:{port}"})
                try:
                    self.assertEqual(cm.exception.code, 403)
                finally:
                    cm.exception.close()

                def post(path, body=None, token="secret-tok"):
                    req = urllib.request.Request(
                        f"{base}{path}",
                        data=json.dumps(body or {}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-NEScan-Token": token},
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as resp:
                        return json.loads(resp.read())

                # Spoofed Host on POST -> 403
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    bad_host_req = urllib.request.Request(
                        f"{base}/api/open-terminal",
                        data=b'{"tool":"main"}',
                        headers={"Content-Type": "application/json", "X-NEScan-Token": "secret-tok", "Host": f"rebind.evil:{port}"},
                        method="POST",
                    )
                    with urllib.request.urlopen(bad_host_req):
                        pass
                try:
                    self.assertEqual(cm.exception.code, 403)
                finally:
                    cm.exception.close()

                # Invalid & oversized Content-Length -> 400 / 413
                for bad_cl, expected_code in (("abc", 400), (str(gui.MAX_REQUEST_BODY_BYTES + 1), 413)):
                    with self.subTest(content_length=bad_cl):
                        req_cl = urllib.request.Request(
                            f"{base}/api/open-terminal",
                            data=b"{}",
                            headers={"Content-Type": "application/json", "X-NEScan-Token": "secret-tok", "Content-Length": bad_cl},
                            method="POST",
                        )
                        with self.assertRaises(urllib.error.HTTPError) as cm:
                            with urllib.request.urlopen(req_cl):
                                pass
                        try:
                            self.assertEqual(cm.exception.code, expected_code)
                        finally:
                            cm.exception.close()

                # CSRF rejection
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    post("/api/open-terminal", {"tool": "main"}, token="wrong")
                try:
                    self.assertEqual(cm.exception.code, 403)
                finally:
                    cm.exception.close()

                # Validation 400 checks (including out-of-bounds input_file on /api/map)
                for bad_path, bad_body in (
                    ("/api/scan/network", {}), ("/api/scan/network/save", {}),
                    ("/api/scan/port", {}), ("/api/scan/vuln", {}),
                    ("/api/map", {}), ("/api/map", {"input_file": "/etc/passwd"}),
                    ("/api/map/save", {}), ("/api/map/resolve-macs", {}),
                    ("/api/reports/delete", {}), ("/api/update/channel", {}),
                ):
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        post(bad_path, bad_body)
                    try:
                        self.assertEqual(cm.exception.code, 400)
                    finally:
                        cm.exception.close()

                # Mocked POST job triggers
                with mock.patch("ne_scan_gui._run_network_scan_task", return_value={"count": 0}), \
                     mock.patch("ne_scan_gui._run_save_network_scan_task", return_value={"ok": True, "file": "net.csv", "url": "/files/net.csv"}), \
                     mock.patch("ne_scan_gui._run_port_scan_task", return_value={"count": 0}), \
                     mock.patch("ne_scan_gui._run_vuln_scan_task", return_value={"count": 0}), \
                     mock.patch("ne_scan_gui._run_map_task", return_value={"node_count": 0}), \
                     mock.patch("ne_scan_gui._run_save_map_task", return_value={"ok": True, "saved": True, "html_file": "m.html", "html_url": "/files/m.html"}), \
                     mock.patch("ne_scan_gui._run_resolve_map_macs_task", return_value={"ok": True, "devices": [], "summary": {}}), \
                     mock.patch("ne_scan_gui._run_delete_output_file_task", return_value={"ok": True, "deleted": "hello.html"}), \
                     mock.patch("ne_scan_gui._run_clear_output_task", return_value={"ok": True, "deleted_count": 1}), \
                     mock.patch("ne_scan_gui._run_update_oui_task", return_value={"count": 0}), \
                     mock.patch("ne_scan_gui._run_update_apply_task", return_value={"ok": True, "message": "ok"}), \
                     mock.patch("ne_scan_gui._run_set_update_channel_task", return_value={"ok": True, "update_channel": "beta"}), \
                     mock.patch("ne_scan_gui.open_in_terminal", return_value={"ok": True}):
                    for p, b in (
                        ("/api/scan/network", {"target": "192.168.1.1"}),
                        ("/api/scan/port", {"target": "192.168.1.1"}),
                        ("/api/scan/vuln", {"target": "192.168.1.1"}),
                        ("/api/map", {"target": "192.168.1.0/30"}),
                        ("/api/update-oui", {}),
                        ("/api/update/apply", {}),
                    ):
                        r = post(p, b)
                        self.assertTrue(r["ok"])
                        self._wait_job(server.jobs, r["job_id"])
                        job_json = json.loads(get_resp(f"{base}/api/jobs/{r['job_id']}")[2])
                        self.assertEqual(job_json["status"], "done")

                    self.assertTrue(post("/api/open-terminal", {"tool": "main"})["ok"])
                    self.assertEqual(post("/api/update/channel", {"channel": "beta"})["update_channel"], "beta")
                    self.assertTrue(post("/api/scan/network/save", {"scan_id": "s1"})["ok"])
                    self.assertTrue(post("/api/map/save", {"preview_id": "p1"})["ok"])
                    self.assertTrue(post("/api/map/resolve-macs", {"preview_id": "p1"})["ok"])
                    self.assertTrue(post("/api/reports/delete", {"name": "hello.html"})["ok"])
                    self.assertTrue(post("/api/reports/clear", {})["ok"])

                with self.assertRaises(urllib.error.HTTPError) as cm:
                    post("/api/nope", {})
                try:
                    self.assertEqual(cm.exception.code, 404)
                finally:
                    cm.exception.close()

                self.assertTrue(post("/api/shutdown", {})["ok"])
                t.join(timeout=2.0)
            finally:
                server.server_close()
                ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR = saved

        # run_gui & main (including 0o600 gui_server.state & --allow-remote gate)
        with temp_cwd() as tmp_gui:
            fake_srv = mock.MagicMock()
            state_seen = {}

            def check_state_and_stop():
                st_file = tmp_gui / "gui_server.state"
                state_seen["exists"] = st_file.is_file()
                state_seen["data"] = json.loads(st_file.read_text(encoding="utf-8"))
                state_seen["mode"] = stat.S_IMODE(st_file.stat().st_mode)
                raise KeyboardInterrupt

            fake_srv.serve_forever.side_effect = check_state_and_stop
            saved_data = ne_paths.DATA_DIR
            ne_paths.DATA_DIR = str(tmp_gui)
            try:
                with mock.patch("ne_scan_gui.create_server", return_value=fake_srv), \
                     mock.patch("ne_scan_gui.webbrowser.open"), \
                     mock.patch("ne_scan_gui.threading.Timer") as m_timer, \
                     suppress_output():
                    gui.main(["--port", "0"])
                    m_timer.assert_called_once()
                    fake_srv.server_close.assert_called_once()
                self.assertTrue(state_seen.get("exists"))
                self.assertEqual(state_seen["data"]["pid"], os.getpid())
                if os.name == "posix":
                    self.assertEqual(state_seen["mode"], 0o600)
                self.assertFalse((tmp_gui / "gui_server.state").exists())
            finally:
                ne_paths.DATA_DIR = saved_data

        # Non-loopback host rejected unless --allow-remote / allow_remote=True
        self.assertTrue(gui.is_loopback_host("127.0.0.1"))
        self.assertTrue(gui.is_loopback_host("localhost"))
        self.assertTrue(gui.is_loopback_host("[::1]"))
        self.assertFalse(gui.is_loopback_host("0.0.0.0"))
        with self.assertRaises(ValueError):
            gui.run_gui(host="0.0.0.0", port=0, open_browser=False)
        with suppress_output(), self.assertRaises(SystemExit) as cm:
            gui.main(["--host", "0.0.0.0", "--no-open"])
        self.assertEqual(cm.exception.code, 2)

    def test_m2_security_job_pruning_symlink_and_shell_quoting(self):
        # JobManager evicts finished jobs above max_jobs while keeping running jobs
        jm = gui.JobManager(max_jobs=2)
        gate = threading.Event()
        jid_running = jm.start_job("run", lambda: gate.wait(timeout=2.0) and "ok")
        jid_done1 = jm.start_job("d1", lambda: 1)
        self._wait_job(jm, jid_done1)
        jid_done2 = jm.start_job("d2", lambda: 2)
        self._wait_job(jm, jid_done2)
        jid_done3 = jm.start_job("d3", lambda: 3)
        self._wait_job(jm, jid_done3)
        try:
            self.assertIsNotNone(jm.get_job(jid_running))
            self.assertLessEqual(len(jm._jobs), 2)
        finally:
            gate.set()
            self._wait_job(jm, jid_running)

        # Symlink escape blocked in safe_output_file and resolve_safe_input_file
        with temp_cwd() as tmp:
            out_dir = tmp / "output"
            data_dir = tmp / "data"
            outside_dir = tmp / "outside"
            out_dir.mkdir()
            data_dir.mkdir()
            outside_dir.mkdir()
            secret_file = outside_dir / "secret.html"
            secret_file.write_text("secret", encoding="utf-8")
            (data_dir / "ok.json").write_text("{}", encoding="utf-8")

            saved = (ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR)
            ne_paths.OUTPUT_DIR = str(out_dir)
            ne_paths.DATA_DIR = str(data_dir)
            try:
                self.assertEqual(
                    gui.resolve_safe_input_file(str(data_dir / "ok.json")),
                    os.path.realpath(str(data_dir / "ok.json")),
                )
                for bad_in in ("", "bad\x00.json", str(secret_file)):
                    with self.assertRaises(ValueError):
                        gui.resolve_safe_input_file(bad_in)

                if hasattr(os, "symlink"):
                    os.symlink(str(secret_file), str(out_dir / "escape.html"))
                    os.symlink(str(secret_file), str(data_dir / "escape.json"))
                    self.assertIsNone(gui.safe_output_file("escape.html"))
                    with self.assertRaises(ValueError):
                        gui.resolve_safe_input_file(str(data_dir / "escape.json"))
            finally:
                ne_paths.OUTPUT_DIR, ne_paths.DATA_DIR = saved

        # open_in_terminal uses shlex.quote for paths with shell metacharacters
        evil_base = "/tmp/dir with spaces $(id) `uname`"
        with mock.patch("ne_scan_gui.ne_paths.get_base_dir", return_value=evil_base), \
             mock.patch("ne_scan_gui.ne_paths.SCRIPT_DIR", evil_base), \
             mock.patch("ne_scan_gui.os.path.exists", return_value=True):
            with mock.patch("ne_scan_gui.platform.system", return_value="Darwin"), \
                 mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
                self.assertTrue(gui.open_in_terminal("main")["ok"])
                osa_script = m_pop.call_args[0][0][2]
                self.assertIn("'", osa_script)
            with mock.patch("ne_scan_gui.platform.system", return_value="Linux"), \
                 mock.patch("ne_scan_gui.shutil.which", return_value="/usr/bin/xterm"), \
                 mock.patch("ne_scan_gui.subprocess.Popen") as m_pop:
                self.assertTrue(gui.open_in_terminal("main")["ok"])
                cmd_str = m_pop.call_args[0][0][4]
                self.assertIn("'", cmd_str)

        # Unspecified bind address (0.0.0.0) rejects Host: 0.0.0.0:<port> and allows localhost:<port>
        srv_unspec = gui.create_server("0.0.0.0", port=0, token="tok-unspec", allow_remote=False)
        try:
            u_port = srv_unspec.server_address[1]
            t_u = threading.Thread(target=srv_unspec.serve_forever, daemon=True)
            t_u.start()
            with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{u_port}/api/status", headers={"Host": f"localhost:{u_port}"})) as resp:
                self.assertEqual(resp.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as cm:
                with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{u_port}/api/status", headers={"Host": f"0.0.0.0:{u_port}"})):
                    pass
            try:
                self.assertEqual(cm.exception.code, 403)
            finally:
                cm.exception.close()
        finally:
            srv_unspec.shutdown()
            srv_unspec.server_close()


if __name__ == "__main__":
    unittest.main()
