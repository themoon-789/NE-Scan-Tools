"""Mocked unit tests for packaging/windows/build_win_exe.py (100% function coverage)."""

import os
from pathlib import Path
import sys
import unittest
from unittest import mock

from tests.helpers import FakeCompletedProcess, REPO_ROOT, suppress_output, temp_cwd

WIN_BUILDER_DIR = str(REPO_ROOT.parent / "packaging" / "windows")
if WIN_BUILDER_DIR not in sys.path:
    sys.path.insert(0, WIN_BUILDER_DIR)

import build_win_exe as bwe  # noqa: E402


class TestBuildWinExe(unittest.TestCase):
    def test_icon_version_info_staging_and_command(self):
        with temp_cwd() as tmp:
            png = str(tmp / "icon.png")
            out_png = bwe._generate_png_icon(png, size=16)
            self.assertTrue(os.path.isfile(out_png))

            ico = str(tmp / "sub" / "app.ico")
            bwe.png_to_ico(png, ico, size=16)
            ico_bytes = Path(ico).read_bytes()
            self.assertEqual(ico_bytes[:4], b"\x00\x00\x01\x00")

            ver_beta = str(tmp / "meta" / "ver_beta.txt")
            bwe.create_version_info_file(ver_beta, version="2.7.0-beta.2026123001")
            beta_txt = Path(ver_beta).read_text(encoding="utf-8")
            self.assertIn("NE_Scan BETA", beta_txt)
            self.assertIn("filevers=(2, 7, 0, 0)", beta_txt)
            self.assertIn("NE_Scan_v2.7.0-beta.2026123001.exe", beta_txt)

            ver_stable = str(tmp / "ver_stable.txt")
            bwe.create_version_info_file(ver_stable, version="2.7.0")
            stable_txt = Path(ver_stable).read_text(encoding="utf-8")
            self.assertIn("'NE_Scan'", stable_txt)
            self.assertNotIn("NE_Scan BETA", stable_txt)

            src = tmp / "core"
            src.mkdir()
            (src / "app_launcher.py").write_text("# launcher\n", encoding="utf-8")
            (src / "README.md").write_text("# readme\n", encoding="utf-8")
            ext = src / "extras" / "CiscoIOS_v0.6" / "information"
            ext.mkdir(parents=True)
            (ext / "ok.txt").write_text("ok", encoding="utf-8")
            for secret_name in ("credential.json", "remoteServer.json", "devices_ip.txt", "deploy_commands.txt", "scan.csv", "gui_server.state", "host.key", "oui_cache.json", "ne_scan.sqlite", "tmp.db"):
                (ext / secret_name).write_text("secret", encoding="utf-8")

            stage = str(tmp / "stage")
            bwe.stage_clean_payload(str(src), stage)
            bwe.stage_clean_payload(str(src), stage)
            self.assertTrue(os.path.isfile(os.path.join(stage, "app_launcher.py")))
            for excluded in ("credential.json", "remoteServer.json", "devices_ip.txt", "deploy_commands.txt", "scan.csv", "gui_server.state", "host.key", "oui_cache.json", "ne_scan.sqlite", "tmp.db"):
                self.assertFalse(
                    os.path.exists(os.path.join(stage, "extras", "CiscoIOS_v0.6", "information", excluded)),
                    msg=f"Sensitive file leaked into Windows staging: {excluded}",
                )

            cmd = bwe.build_pyinstaller_command(
                stage,
                str(tmp / "dist"),
                str(tmp / "work"),
                str(tmp / "spec"),
                version="2.7.0-beta.2026123001",
                icon_path=ico,
                version_file=ver_beta,
            )
            self.assertIn("NE_Scan_v2.7.0-beta.2026123001", cmd)
            self.assertIn("--onefile", cmd)
            self.assertIn("--windowed", cmd)
            self.assertIn("--version-file", cmd)
            self.assertIn("ne_scan_desktop", cmd)
            self.assertIn("ne_desktop.main_window", cmd)
            self.assertIn("PySide6.QtWebEngineCore", cmd)
            self.assertIn("ne_tls", cmd)
            self.assertIn("ne_sources", cmd)

    def test_build_windows_exe_and_main(self):
        with temp_cwd() as tmp:
            with mock.patch("build_win_exe.importlib.util.find_spec", return_value=None):
                with self.assertRaises(RuntimeError):
                    bwe.build_windows_exe(core_dir=str(REPO_ROOT), dist_dir=str(tmp))

            def fake_write_png(p, size=256):
                Path(p).write_bytes(b"png")
                return p

            with mock.patch("build_win_exe.importlib.util.find_spec", return_value=object()), \
                 mock.patch("build_win_exe._generate_png_icon", side_effect=fake_write_png), \
                 mock.patch("build_win_exe.subprocess.run", return_value=FakeCompletedProcess(0)) as m_run, \
                 mock.patch("build_win_exe.pkg_common.verify_bundled_certifi", return_value="certifi/cacert.pem") as m_cert:
                res = bwe.build_windows_exe(
                    core_dir=str(REPO_ROOT),
                    dist_dir=str(tmp / "out"),
                    include_icon=True,
                    version="2.7.0-beta.2026123001",
                )
                self.assertEqual(res["app_name"], "NE_Scan BETA")
                self.assertTrue(res["exe_path"].endswith("NE_Scan_v2.7.0-beta.2026123001.exe"))
                self.assertEqual(res["certifi_ca"], "certifi/cacert.pem")
                m_run.assert_called_once()
                m_cert.assert_called_once_with(res["exe_path"])

            with mock.patch("build_win_exe.build_windows_exe", return_value={
                "exe_path": str(tmp / "NE_Scan_v2.7.0.exe"),
                "app_name": "NE_Scan",
                "version": "2.7.0",
            }), suppress_output() as (out, _):
                bwe.main(["--dist", str(tmp), "--no-icon"])
                self.assertIn("NE_Scan_v2.7.0.exe", out.getvalue())

            with mock.patch("build_win_exe.build_windows_exe", side_effect=RuntimeError("boom")), \
                 suppress_output():
                with self.assertRaises(SystemExit) as cm:
                    bwe.main([])
                self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
