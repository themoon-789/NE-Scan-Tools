"""Mocked unit tests for packaging/macos/build_mac_app.py (100% function coverage)."""

import os
from pathlib import Path
import plistlib
import stat
import sys
import unittest
from unittest import mock

from tests.helpers import FakeCompletedProcess, REPO_ROOT, temp_cwd

MAC_BUILDER_DIR = str(REPO_ROOT.parent / "packaging" / "macos")
if MAC_BUILDER_DIR not in sys.path:
    sys.path.insert(0, MAC_BUILDER_DIR)

import build_mac_app as bma  # noqa: E402


class TestBuildMacApp(unittest.TestCase):
    def test_generate_infinity_icon_and_build_icns(self):
        with temp_cwd() as tmp:
            png = str(tmp / "sub" / "icon.png")
            out = bma.generate_icon_png(png, size=64)
            self.assertEqual(out, png)
            data = Path(png).read_bytes()
            self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(int.from_bytes(data[16:20], "big"), 64)
            self.assertEqual(int.from_bytes(data[20:24], "big"), 64)

            png_sm = str(tmp / "sub" / "icon16.png")
            bma.generate_icon_png(png_sm, size=16)
            data_sm = Path(png_sm).read_bytes()
            self.assertTrue(data_sm.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(int.from_bytes(data_sm[16:20], "big"), 16)

            icns = str(tmp / "AppIcon.icns")
            with mock.patch("build_mac_app.shutil.which", return_value=None):
                self.assertFalse(bma.build_icns(png, icns))

            def fake_run(cmd, **kw):
                if cmd[0] == "iconutil":
                    Path(icns).write_bytes(b"icns")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/tool"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_run):
                self.assertTrue(bma.build_icns(png, icns))

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/tool"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=OSError("fail")):
                self.assertFalse(bma.build_icns(png, icns))

    def test_plist_launcher_payload_pyinstaller_wrapper_dmg_and_main(self):
        with temp_cwd() as tmp:
            plist_path = str(tmp / "Info.plist")
            bma.create_info_plist(plist_path, version="9.9.9")
            with open(plist_path, "rb") as fh:
                loaded = plistlib.load(fh)
            self.assertEqual(loaded["CFBundleName"], "NE_Scan")
            self.assertEqual(loaded["CFBundleDisplayName"], "NE_Scan")
            self.assertEqual(loaded["CFBundleShortVersionString"], "9.9.9")

            beta_plist = str(tmp / "InfoBeta.plist")
            bma.create_info_plist(beta_plist, version="2.7.0-beta.2026123001")
            with open(beta_plist, "rb") as fh:
                loaded_beta = plistlib.load(fh)
            self.assertEqual(loaded_beta["CFBundleName"], "NE_Scan BETA")
            self.assertEqual(loaded_beta["CFBundleDisplayName"], "NE_Scan BETA")
            self.assertEqual(loaded_beta["CFBundleShortVersionString"], "2.7.0")
            self.assertEqual(loaded_beta["CFBundleVersion"], "2.7.0")

            launcher = str(tmp / "MacOS" / "NE_Scan")
            bma.create_launcher_script(launcher)
            if os.name != "nt":
                self.assertTrue(os.stat(launcher).st_mode & stat.S_IXUSR)
            launcher_txt = Path(launcher).read_text(encoding="utf-8")
            self.assertIn(".venv/bin/python", launcher_txt)
            self.assertIn('exec "$PYTHON" "$APP_DIR/app_launcher.py" "$@"', launcher_txt)
            self.assertNotIn("gui_server.state", launcher_txt)
            self.assertNotIn("8765", launcher_txt)

            src = tmp / "src"
            src.mkdir()
            (src / "app_launcher.py").write_text("# launcher\n", encoding="utf-8")
            (src / "ne_scan_desktop.py").write_text("# desktop\n", encoding="utf-8")
            (src / "README.md").write_text("# readme\n", encoding="utf-8")
            (src / "ne_desktop").mkdir()
            (src / "ne_desktop" / "__init__.py").write_text("", encoding="utf-8")
            ext_info = src / "extras" / "CiscoIOS_v0.6" / "information"
            ext_info.mkdir(parents=True)
            (ext_info / "headers.txt").write_text("ok", encoding="utf-8")
            for secret_name in (
                "credential.json", "remoteServer.json", "devices_ip.txt",
                "deploy_commands.txt", "scan.csv", "gui_server.state",
                "host.key", "oui_cache.json", "ne_scan.sqlite", "tmp.db",
            ):
                (ext_info / secret_name).write_text("sensitive", encoding="utf-8")

            # Wrapper mode build
            app_out = str(tmp / "NE_Scan.app")
            orig_gen = bma.generate_icon_png
            with mock.patch("build_mac_app.build_icns", return_value=False), \
                 mock.patch("build_mac_app.generate_icon_png", side_effect=lambda p, size=512: orig_gen(p, size=16)):
                info = bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=True, mode="wrapper")
            self.assertEqual(info["mode"], "wrapper")
            self.assertTrue(os.path.isfile(os.path.join(app_out, "Contents", "Resources", "app", "ne_scan_desktop.py")))
            self.assertTrue(os.path.isdir(os.path.join(app_out, "Contents", "Resources", "app", "ne_desktop")))
            for excluded in (
                "credential.json", "remoteServer.json", "devices_ip.txt",
                "deploy_commands.txt", "scan.csv", "gui_server.state",
                "host.key", "oui_cache.json", "ne_scan.sqlite", "tmp.db",
            ):
                self.assertFalse(
                    os.path.exists(
                        os.path.join(app_out, "Contents", "Resources", "app", "extras", "CiscoIOS_v0.6", "information", excluded)
                    ),
                    msg=f"Sensitive file leaked into macOS bundle: {excluded}",
                )

            # Invalid mode
            with self.assertRaises(ValueError):
                bma.build_app_bundle(str(src), output_app_path=app_out, mode="invalid")

            # PyInstaller command check
            stage = tmp / "stage_cmd"
            bma.copy_app_payload(str(src), str(stage))
            bma.copy_app_payload(str(src), str(stage))
            cmd = bma.build_pyinstaller_mac_command(
                str(stage), str(tmp / "dist"), str(tmp / "work"), str(tmp / "spec"), icon_path=str(tmp / "AppIcon.icns")
            )
            self.assertIn("--onedir", cmd)
            self.assertIn("--windowed", cmd)
            self.assertIn("--osx-bundle-identifier", cmd)
            self.assertIn("PySide6.QtWebEngineCore", cmd)
            self.assertIn("ne_desktop.main_window", cmd)
            self.assertIn("ne_tls", cmd)
            self.assertIn("ne_sources", cmd)

            # PyInstaller missing error
            with mock.patch("build_mac_app.importlib.util.find_spec", return_value=None):
                with self.assertRaises(RuntimeError):
                    bma.build_pyinstaller_mac_app(str(src), output_app_path=app_out, include_icon=False)

            # PyInstaller mocked success + missing certifi failure + codesign
            def fake_pyinstaller_no_cert(cmd_arg, **kw):
                if "-m" in cmd_arg and "PyInstaller" in cmd_arg:
                    dist_idx = cmd_arg.index("--distpath") + 1
                    built = Path(cmd_arg[dist_idx]) / "NE_Scan.app" / "Contents" / "MacOS"
                    built.mkdir(parents=True, exist_ok=True)
                    (built / "NE_Scan").write_bytes(b"bin")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.importlib.util.find_spec", return_value=object()), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_pyinstaller_no_cert):
                with self.assertRaises(RuntimeError):
                    bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=False, mode="pyinstaller")

            def fake_pyinstaller_run(cmd_arg, **kw):
                if "-m" in cmd_arg and "PyInstaller" in cmd_arg:
                    dist_idx = cmd_arg.index("--distpath") + 1
                    app_built = Path(cmd_arg[dist_idx]) / "NE_Scan.app"
                    built = app_built / "Contents" / "MacOS"
                    built.mkdir(parents=True, exist_ok=True)
                    (built / "NE_Scan").write_bytes(b"bin")
                    cert_dir = app_built / "Contents" / "Frameworks" / "certifi"
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "cacert.pem").write_text("DUMMY PEM", encoding="utf-8")
                return FakeCompletedProcess(0)

            def fake_icns(_png, icns_dest):
                Path(icns_dest).write_bytes(b"icns")
                return True

            with mock.patch("build_mac_app.importlib.util.find_spec", return_value=object()), \
                 mock.patch("build_mac_app.generate_icon_png", side_effect=lambda p, size=512: orig_gen(p, size=16)), \
                 mock.patch("build_mac_app.build_icns", side_effect=fake_icns), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_pyinstaller_run), \
                 mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/codesign"):
                pyi_info = bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=True, mode="pyinstaller")
            self.assertEqual(pyi_info["mode"], "pyinstaller")
            self.assertTrue(pyi_info["icon_built"])
            self.assertTrue(pyi_info["certifi_ca"].endswith("cacert.pem"))
            self.assertTrue(os.path.isfile(os.path.join(app_out, "Contents", "Resources", "AppIcon.icns")))

            # DMG builder
            dmg = str(tmp / "test.dmg")
            with mock.patch("build_mac_app.shutil.which", return_value=None):
                self.assertFalse(bma.build_dmg(app_out, dmg))

            seen_cmds = []

            def fake_hdiutil(cmd_arg, **kw):
                seen_cmds.append(cmd_arg)
                Path(dmg).write_bytes(b"dmg")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/hdiutil"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_hdiutil), \
                 mock.patch("build_mac_app.ne_version.__version__", "2.7.0-beta.2026123001"):
                self.assertTrue(bma.build_dmg(app_out, dmg))
                self.assertIn("NE_Scan BETA", seen_cmds[0])

            # main()
            with mock.patch("build_mac_app.build_app_bundle", return_value={"app_path": app_out, "icon_built": True, "mode": "pyinstaller"}), \
                 mock.patch("build_mac_app.build_dmg", return_value=True):
                bma.main(["--output", app_out, "--dmg", "--no-icon", "--mode", "pyinstaller"])

            with mock.patch("build_mac_app.build_app_bundle", return_value={"app_path": app_out, "icon_built": True, "mode": "wrapper"}), \
                 mock.patch("build_mac_app.build_dmg", return_value=False):
                with self.assertRaises(SystemExit) as cm:
                    bma.main(["--output", app_out, "--dmg"])
                self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
