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
    def test_generate_icon_and_build_icns(self):
        with temp_cwd() as tmp:
            png = str(tmp / "sub" / "icon.png")
            out = bma.generate_icon_png(png, size=32)
            self.assertEqual(out, png)
            data = Path(png).read_bytes()
            self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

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

    def test_plist_launcher_payload_bundle_dmg_and_main(self):
        with temp_cwd() as tmp:
            plist_path = str(tmp / "Info.plist")
            bma.create_info_plist(plist_path, version="9.9.9")
            with open(plist_path, "rb") as fh:
                loaded = plistlib.load(fh)
            self.assertEqual(loaded["CFBundleName"], "NE_Scan")
            self.assertEqual(loaded["CFBundleDisplayName"], "NE_Scan")
            self.assertEqual(loaded["CFBundleShortVersionString"], "9.9.9")
            self.assertNotIn("LSUIElement", loaded)

            # Beta Info.plist: numeric CFBundle*Version, BETA in bundle display name + LSUIElement fallback
            beta_plist = str(tmp / "InfoBeta.plist")
            bma.create_info_plist(beta_plist, version="2.7.0-beta.2026123001", ui_element=True)
            with open(beta_plist, "rb") as fh:
                loaded_beta = plistlib.load(fh)
            self.assertEqual(loaded_beta["CFBundleName"], "NE_Scan BETA")
            self.assertEqual(loaded_beta["CFBundleDisplayName"], "NE_Scan BETA")
            self.assertEqual(loaded_beta["CFBundleShortVersionString"], "2.7.0")
            self.assertEqual(loaded_beta["CFBundleVersion"], "2.7.0")
            self.assertTrue(loaded_beta["LSUIElement"])

            launcher = str(tmp / "MacOS" / "NE_Scan")
            bma.create_launcher_script(launcher)
            if os.name != "nt":
                self.assertTrue(os.stat(launcher).st_mode & stat.S_IXUSR)
            launcher_txt = Path(launcher).read_text(encoding="utf-8")
            self.assertIn("gui_server.state", launcher_txt)
            self.assertIn("--gui-child", launcher_txt)
            self.assertIn("start_new_session=True", launcher_txt)
            self.assertIn('exec "$PYTHON" "$APP_DIR/app_launcher.py" "$@"', launcher_txt)

            # Test compile_cocoa_launcher on non-darwin / missing clang / mocked clang / failed clang
            cocoa_bin = str(tmp / "NE_Scan_cocoa")
            with mock.patch("build_mac_app.sys.platform", "linux"):
                self.assertFalse(bma.compile_cocoa_launcher(cocoa_bin))

            def fake_clang(cmd, **kw):
                if cmd[0] == "clang":
                    out_idx = cmd.index("-o") + 1
                    Path(cmd[out_idx]).write_bytes(b"\xcf\xfa\xed\xfe")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.sys.platform", "darwin"), \
                 mock.patch("build_mac_app.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_clang):
                self.assertTrue(bma.compile_cocoa_launcher(cocoa_bin))

            with mock.patch("build_mac_app.sys.platform", "darwin"), \
                 mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/clang"), \
                 mock.patch("build_mac_app.subprocess.run", return_value=FakeCompletedProcess(1)):
                self.assertFalse(bma.compile_cocoa_launcher(str(tmp / "NE_Scan_fail1")))

            with mock.patch("build_mac_app.sys.platform", "darwin"), \
                 mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/clang"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=OSError("no clang")):
                self.assertFalse(bma.compile_cocoa_launcher(str(tmp / "NE_Scan_fail2")))

            # Test build_app_bundle both with mocked Cocoa launcher True and False
            src = tmp / "src"
            src.mkdir()
            (src / "main.py").write_text("# main\n", encoding="utf-8")
            (src / "ne_version.py").write_text('__version__ = "2.6.0"\n', encoding="utf-8")
            ext_info = src / "extras" / "CiscoIOS_v0.6" / "information"
            ext_info.mkdir(parents=True)
            (ext_info / "headers.txt").write_text("ok", encoding="utf-8")
            for secret_name in ("credential.json", "remoteServer.json", "devices_ip.txt", "deploy_commands.txt", "scan.csv", "gui_server.state", "host.key", "oui_cache.json"):
                (ext_info / secret_name).write_text("sensitive", encoding="utf-8")

            app_out = str(tmp / "NE_Scan.app")
            with mock.patch("build_mac_app.build_icns", return_value=False), \
                 mock.patch("build_mac_app.compile_cocoa_launcher", return_value=False):
                orig_gen = bma.generate_icon_png
                with mock.patch("build_mac_app.generate_icon_png", side_effect=lambda p, size=512: orig_gen(p, size=16)):
                    info = bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=True)
            self.assertEqual(info["app_path"], os.path.abspath(app_out))
            self.assertFalse(info["cocoa_launcher"])
            self.assertTrue(os.path.isfile(os.path.join(app_out, "Contents", "Resources", "app", "main.py")))
            for excluded in ("credential.json", "remoteServer.json", "devices_ip.txt", "deploy_commands.txt", "scan.csv", "gui_server.state", "host.key", "oui_cache.json"):
                self.assertFalse(
                    os.path.exists(
                        os.path.join(app_out, "Contents", "Resources", "app", "extras", "CiscoIOS_v0.6", "information", excluded)
                    ),
                    msg=f"Sensitive file leaked into macOS bundle: {excluded}",
                )

            with mock.patch("build_mac_app.compile_cocoa_launcher", return_value=True):
                info_cocoa = bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=False)
            self.assertTrue(info_cocoa["cocoa_launcher"])
            self.assertTrue(os.path.isfile(os.path.join(app_out, "Contents", "MacOS", "NE_Scan_cli")))

            dmg = str(tmp / "test.dmg")
            with mock.patch("build_mac_app.shutil.which", return_value=None):
                self.assertFalse(bma.build_dmg(app_out, dmg))

            seen_cmds = []

            def fake_hdiutil(cmd, **kw):
                seen_cmds.append(cmd)
                Path(dmg).write_bytes(b"dmg")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/hdiutil"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_hdiutil), \
                 mock.patch("build_mac_app.ne_version.__version__", "2.7.0-beta.2026123001"):
                self.assertTrue(bma.build_dmg(app_out, dmg))
                self.assertIn("NE_Scan BETA", seen_cmds[0])

            with mock.patch("build_mac_app.build_app_bundle", return_value={"app_path": app_out, "icon_built": True}), \
                 mock.patch("build_mac_app.build_dmg", return_value=True):
                bma.main(["--output", app_out, "--dmg", "--no-icon"])

            with mock.patch("build_mac_app.build_app_bundle", return_value={"app_path": app_out, "icon_built": True}), \
                 mock.patch("build_mac_app.build_dmg", return_value=False):
                with self.assertRaises(SystemExit) as cm:
                    bma.main(["--output", app_out, "--dmg"])
                self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
