"""Unit tests for ne_desktop/e2e_probe.py (100.0% AST function coverage, zero ResourceWarnings)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from tests.helpers import ensure_repo_on_path, suppress_output, temp_cwd

ensure_repo_on_path()

import mac_ip_db  # noqa: E402
import monitor  # noqa: E402
import ne_paths  # noqa: E402
import ne_sources  # noqa: E402
from ne_desktop import e2e_probe, main_window, theme  # noqa: E402

_APP = QApplication.instance() or QApplication([])


def _find_openssl() -> str | None:
    exe = shutil.which("openssl")
    if exe:
        return exe
    for cand in (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    ):
        if os.path.isfile(cand):
            return cand
    return None


def _generate_ephemeral_certs(tmpdir) -> tuple[str, str, str] | None:
    openssl = _find_openssl()
    if not openssl:
        return None
    ca_key = tmpdir / "ca.key"
    ca_crt = tmpdir / "ca.crt"
    srv_key = tmpdir / "srv.key"
    srv_csr = tmpdir / "srv.csr"
    srv_crt = tmpdir / "srv.crt"
    ca_cfg = tmpdir / "ca.cnf"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=NE-Scan E2E Test CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always,issuer\n",
        encoding="utf-8",
    )
    ext_cfg = tmpdir / "ext.cnf"
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt),
            "-days", "2", "-config", str(ca_cfg), "-extensions", "v3_ca",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            openssl, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            openssl, "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_crt), "-days", "2", "-extfile", str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    return str(ca_crt), str(srv_crt), str(srv_key)


class _ProbeLoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):
        if self.path == "/releases":
            body = json.dumps(
                [
                    {
                        "tag_name": "v2.7.0",
                        "prerelease": False,
                        "draft": False,
                        "author": {"login": "themoon-789"},
                    }
                ]
            ).encode("utf-8")
            ctype = "application/json"
        elif self.path == "/commits/main":
            body = json.dumps({"sha": "deadbeef12345678"}).encode("utf-8")
            ctype = "application/json"
        elif self.path == "/oui.csv":
            body = (
                b"Registry,Assignment,Organization Name,Organization Address\n"
                b'MA-L,00000C,"Cisco Systems, Inc",San Jose\n'
                b"MA-L,BC2411,Proxmox Server Solutions GmbH,Vienna\n"
            )
            ctype = "text/csv"
        elif self.path == "/ipinfo.json":
            body = json.dumps({"ip": "203.0.113.10", "org": "AS64500 E2E"}).encode("utf-8")
            ctype = "application/json"
        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestE2EProbe(unittest.TestCase):
    def test_ensure_bundle_on_path_and_assert_in_dir(self):
        parent = os.path.dirname(os.path.dirname(os.path.abspath(e2e_probe.__file__)))
        with mock.patch.object(sys, "path", [p for p in sys.path if p != parent]):
            e2e_probe._ensure_bundle_on_path()
            self.assertIn(parent, sys.path)

        with temp_cwd() as tmp:
            out_dir = tmp / "output"
            out_dir.mkdir()
            valid = out_dir / "ok.txt"
            valid.write_text("hello", encoding="utf-8")
            self.assertEqual(e2e_probe._assert_in_dir(str(valid), str(out_dir), "ok"), os.path.realpath(valid))

            empty = out_dir / "empty.txt"
            empty.write_text("", encoding="utf-8")
            outside = tmp / "outside.txt"
            outside.write_text("nope", encoding="utf-8")

            with self.assertRaises(RuntimeError):
                e2e_probe._assert_in_dir("", str(out_dir), "empty_path")
            with self.assertRaises(RuntimeError):
                e2e_probe._assert_in_dir(str(outside), str(out_dir), "escaped")
            with self.assertRaises(RuntimeError):
                e2e_probe._assert_in_dir(str(empty), str(out_dir), "empty_file")
            with mock.patch("ne_desktop.e2e_probe.os.path.commonpath", side_effect=ValueError("cross-drive")):
                with self.assertRaises(RuntimeError):
                    e2e_probe._assert_in_dir(str(valid), str(out_dir), "cross")

    def test_probe_paths_branches(self):
        with temp_cwd() as tmp:
            base = tmp / "app_home"
            out_dir = base / "output"
            data_dir = base / "data"
            ca_file = tmp / "ca.pem"
            ca_file.write_text("CA", encoding="utf-8")

            with mock.patch.object(ne_paths, "get_base_dir", return_value=str(base)), \
                 mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)), \
                 mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch("ne_desktop.e2e_probe.ne_tls.resolve_ca_bundle", return_value=str(ca_file)):
                info = e2e_probe._probe_paths()
                self.assertEqual(info["base_dir"], str(base))
                self.assertEqual(info["ca_bundle"], str(ca_file))

                with mock.patch("ne_desktop.e2e_probe.ne_paths._is_writable_dir", side_effect=[False]):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_paths()
                with mock.patch("ne_desktop.e2e_probe.ne_paths._is_writable_dir", side_effect=[True, False]):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_paths()

                with mock.patch("ne_desktop.e2e_probe.os.getcwd", return_value=str(base)):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_paths()

                with mock.patch("ne_desktop.e2e_probe.ne_tls.resolve_ca_bundle", return_value=str(tmp / "missing.pem")):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_paths()

                orig_getcwd = os.getcwd

                def _getcwd_unlinked_in_probe():
                    frame = sys._getframe(1)
                    while frame:
                        if frame.f_code.co_name == "trace_fn":
                            return orig_getcwd()
                        if frame.f_code.co_filename.endswith("e2e_probe.py"):
                            raise OSError("no cwd")
                        frame = frame.f_back
                    return orig_getcwd()

                with mock.patch("ne_desktop.e2e_probe.os.getcwd", side_effect=_getcwd_unlinked_in_probe):
                    info_no_cwd = e2e_probe._probe_paths()
                    self.assertEqual(info_no_cwd["cwd"], "")

    def test_probe_ui_and_exporters(self):
        with temp_cwd() as tmp:
            base = tmp / "home_base"
            out_dir = base / "output"
            data_dir = base / "data"
            out_dir.mkdir(parents=True)
            data_dir.mkdir(parents=True)

            with mock.patch.object(ne_paths, "get_base_dir", return_value=str(base)), \
                 mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)), \
                 mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(monitor, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(monitor, "out_path", side_effect=ne_paths.out_path), \
                 mock.patch.object(theme, "load_ui_settings", return_value={"theme": "dark", "geometry": None}), \
                 mock.patch.object(theme, "save_ui_settings"), \
                 mock.patch.object(main_window, "get_system_status", return_value={
                     "app_name": "NE_Scan",
                     "app_version": "2.7.0",
                     "is_beta": False,
                     "app_channel": "stable",
                     "update_channel": "stable",
                     "db_updated": "2026-12",
                     "os": "TestOS",
                     "hostname": "e2e",
                     "python": "3.14",
                     "local_ip": "127.0.0.1",
                     "ip_scope": "Loopback",
                     "default_subnet": "127.0.0.0/8",
                     "output_dir": str(out_dir),
                     "data_dir": str(data_dir),
                     "oui_builtin": 2040,
                     "oui_cached": 0,
                     "unique_vendors": 69,
                     "special_ip_ranges": 23,
                     "known_ip_services": 40,
                 }), \
                 suppress_output():
                res = e2e_probe._probe_ui_and_exporters()

            self.assertEqual(res["tabs"], 12)
            self.assertEqual(res["themes_applied"], ["dark", "light", "dark"])
            self.assertTrue(res["startup_overlay_visible"])
            self.assertGreaterEqual(res["report_viewer_files"], 6)
            for key, artifact in res["artifacts"].items():
                self.assertTrue(os.path.isfile(artifact), msg=f"Missing artifact {key}: {artifact}")

            # Verify failure when startup_overlay fails to appear on initial show()
            fake_app = mock.MagicMock()
            fake_hidden_win = mock.MagicMock()
            fake_hidden_win.startup_overlay.isVisible.return_value = False
            with mock.patch("ne_desktop.e2e_probe.QApplication.instance", return_value=fake_app), \
                 mock.patch("ne_desktop.e2e_probe.main_window.NEScanMainWindow", return_value=fake_hidden_win):
                with self.assertRaises(RuntimeError):
                    e2e_probe._probe_ui_and_exporters()
            fake_hidden_win.quit_application.assert_called_once()

            # Verify created_app branch when QApplication.instance() is initially None
            fake_win = mock.MagicMock()
            fake_win.nav_list.count.return_value = 10
            fake_win.pages.count.return_value = 10
            with mock.patch("ne_desktop.e2e_probe.QApplication.instance", return_value=None), \
                 mock.patch("ne_desktop.e2e_probe.QApplication", return_value=fake_app), \
                 mock.patch("ne_desktop.e2e_probe.main_window.NEScanMainWindow", return_value=fake_win):
                with self.assertRaises(RuntimeError):
                    e2e_probe._probe_ui_and_exporters()
            fake_win.quit_application.assert_called_once()

    def test_https_positive_negative_run_probe_and_main(self):
        with temp_cwd() as tmp:
            certs = _generate_ephemeral_certs(tmp)
            if certs is None:
                self.skipTest("OpenSSL binary unavailable")
            ca_crt, srv_crt, srv_key = certs

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
            server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeLoopbackHandler)
            server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()

            try:
                base_url = f"https://127.0.0.1:{port}"
                base_dir = tmp / "probe_home"
                out_dir = base_dir / "output"
                data_dir = base_dir / "data"
                out_dir.mkdir(parents=True)
                data_dir.mkdir(parents=True)
                oui_cache = data_dir / "oui_cache.json"

                # Positive HTTPS probe with test CA
                with mock.patch.dict(os.environ, {"NE_SCAN_CA_FILE": ca_crt}, clear=False), \
                     mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                     mock.patch.object(mac_ip_db, "OUI_CACHE_PATH", str(oui_cache)), \
                     suppress_output():
                    pos = e2e_probe._probe_https_positive(base_url)
                self.assertEqual(pos["latest_tag"], "v2.7.0")
                self.assertEqual(pos["commit_sha"], "deadbeef12345678")
                self.assertEqual(pos["oui_count"], 2)
                self.assertEqual(pos["endpoints_passed"], 4)
                self.assertTrue(oui_cache.is_file())

                # Negative TLS probe WITHOUT test CA (uses default/certifi CA -> rejects test CA)
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("NE_SCAN_CA_FILE", None)
                    os.environ.pop("REQUESTS_CA_BUNDLE", None)
                    os.environ.pop("SSL_CERT_FILE", None)
                    neg = e2e_probe._probe_https_negative(base_url)
                    self.assertTrue(neg["rejected"])
                    self.assertIn("CERTIFICATE_VERIFY_FAILED", neg["error"])

                # run_probe & main in negative TLS mode writing report file
                rep_neg = tmp / "reports" / "neg.json"
                with mock.patch.dict(os.environ, {}, clear=False), \
                     mock.patch.object(ne_paths, "get_base_dir", return_value=str(base_dir)), \
                     mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)), \
                     mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                     suppress_output() as (out_s, _):
                    os.environ.pop("NE_SCAN_CA_FILE", None)
                    os.environ.pop("REQUESTS_CA_BUNDLE", None)
                    os.environ.pop("SSL_CERT_FILE", None)
                    rc = e2e_probe.main(["--negative-tls", "--https-base", base_url, "--report", str(rep_neg)])
                self.assertEqual(rc, 0)
                self.assertTrue(rep_neg.is_file())
                parsed_neg = json.loads(rep_neg.read_text(encoding="utf-8"))
                self.assertTrue(parsed_neg["ok"])
                self.assertEqual(parsed_neg["mode"], "negative_tls")
                self.assertIn("negative_tls", out_s.getvalue())

                # run_probe & main in full mode
                rep_full = tmp / "reports" / "full.json"
                with mock.patch.dict(os.environ, {"NE_SCAN_CA_FILE": ca_crt}, clear=False), \
                     mock.patch.object(ne_paths, "get_base_dir", return_value=str(base_dir)), \
                     mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)), \
                     mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                     mock.patch.object(mac_ip_db, "OUI_CACHE_PATH", str(oui_cache)), \
                     mock.patch.object(monitor, "DATA_DIR", str(data_dir)), \
                     mock.patch.object(monitor, "out_path", side_effect=ne_paths.out_path), \
                     mock.patch.object(theme, "load_ui_settings", return_value={"theme": "dark", "geometry": None}), \
                     mock.patch.object(theme, "save_ui_settings"), \
                     suppress_output():
                    rc_full = e2e_probe.main(["--https-base", base_url, "--report", str(rep_full)])
                self.assertEqual(rc_full, 0)
                parsed_full = json.loads(rep_full.read_text(encoding="utf-8"))
                self.assertTrue(parsed_full["ok"])
                self.assertEqual(parsed_full["mode"], "full")
                self.assertIn("https_positive", parsed_full)

                # Error branches in run_probe and main
                with mock.patch.object(ne_paths, "get_base_dir", return_value=str(base_dir)), \
                     mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)), \
                     mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)):
                    with self.assertRaises(RuntimeError):
                        e2e_probe.run_probe(negative_tls=True, https_base="")

                    rep_err = tmp / "reports" / "err.json"
                    with suppress_output() as (_, err_s):
                        rc_err = e2e_probe.main(["--negative-tls", "--https-base", "", "--report", str(rep_err)])
                    self.assertEqual(rc_err, 1)
                    self.assertIn("NE_SCAN_E2E_HTTPS_BASE is required", err_s.getvalue())
                    self.assertFalse(json.loads(rep_err.read_text(encoding="utf-8"))["ok"])

                # _configure_utf8_stdio handles reconfigurable and failing streams safely
                good_stream = mock.MagicMock()
                bad_stream = mock.MagicMock()
                bad_stream.reconfigure.side_effect = ValueError("non-text")
                with mock.patch.object(e2e_probe.sys, "stdout", good_stream), \
                     mock.patch.object(e2e_probe.sys, "stderr", bad_stream):
                    e2e_probe._configure_utf8_stdio()
                good_stream.reconfigure.assert_called_once_with(encoding="utf-8", errors="replace")
                bad_stream.reconfigure.assert_called_once_with(encoding="utf-8", errors="replace")

                # Negative TLS error branch when untrusted endpoint unexpectedly succeeds
                fake_resp = mock.MagicMock()
                fake_resp.__enter__.return_value = fake_resp
                fake_resp.read.return_value = b"[]"
                with mock.patch("ne_desktop.e2e_probe.urllib.request.urlopen", return_value=fake_resp):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_https_negative(base_url)

                # Negative TLS error branch when non-cert URLError occurs
                with mock.patch(
                    "ne_desktop.e2e_probe.urllib.request.urlopen",
                    side_effect=urllib.error.URLError("Connection refused"),
                ):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_https_negative(base_url)

                # Negative TLS error branch when verify_endpoints unexpectedly succeeds
                with mock.patch(
                    "ne_desktop.e2e_probe.urllib.request.urlopen",
                    side_effect=ssl.SSLCertVerificationError(1, "CERTIFICATE_VERIFY_FAILED"),
                ), mock.patch.object(ne_sources, "verify_endpoints", return_value={"ok": True, "results": [{}]}):
                    with self.assertRaises(RuntimeError):
                        e2e_probe._probe_https_negative(base_url)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
