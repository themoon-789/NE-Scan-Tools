"""Mocked unit tests for build_mac_app.py (100% function coverage)."""

import os
import plistlib
import stat
import sys
import unittest
from unittest import mock

from tests.helpers import FakeCompletedProcess, REPO_ROOT, temp_cwd

MAC_OS_DIR = str(REPO_ROOT.parent / "mac-os")
if MAC_OS_DIR not in sys.path:
    sys.path.insert(0, MAC_OS_DIR)

import build_mac_app as bma  # noqa: E402


class TestBuildMacApp(unittest.TestCase):
    def test_generate_icon_and_build_icns(self):
        with temp_cwd() as tmp:
            png = str(tmp / "sub" / "icon.png")
            out = bma.generate_icon_png(png, size=32)
            self.assertEqual(out, png)
            data = open(png, "rb").read()
            self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

            icns = str(tmp / "AppIcon.icns")
            # Missing tools -> False
            with mock.patch("build_mac_app.shutil.which", return_value=None):
                self.assertFalse(bma.build_icns(png, icns))

            # Mocked success
            def fake_run(cmd, **kw):
                if cmd[0] == "iconutil":
                    open(icns, "wb").write(b"icns")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/tool"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_run):
                self.assertTrue(bma.build_icns(png, icns))

            # Mocked failure
            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/tool"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=OSError("fail")):
                self.assertFalse(bma.build_icns(png, icns))

    def test_plist_launcher_payload_bundle_dmg_and_main(self):
        with temp_cwd() as tmp:
            plist_path = str(tmp / "Info.plist")
            bma.create_info_plist(plist_path, version="9.9.9")
            loaded = plistlib.load(open(plist_path, "rb"))
            self.assertEqual(loaded["CFBundleName"], "NE_Scan")
            self.assertEqual(loaded["CFBundleShortVersionString"], "9.9.9")

            launcher = str(tmp / "MacOS" / "NE_Scan")
            bma.create_launcher_script(launcher)
            if os.name != "nt":
                self.assertTrue(os.stat(launcher).st_mode & stat.S_IXUSR)

            # Build fake source root with a sensitive file to confirm exclusion
            src = tmp / "src"
            src.mkdir()
            (src / "main.py").write_text("# main\n", encoding="utf-8")
            ext_info = src / "extras" / "CiscoIOS_v0.6" / "information"
            ext_info.mkdir(parents=True)
            (ext_info / "headers.txt").write_text("ok", encoding="utf-8")
            (ext_info / "credential.json").write_text("{}", encoding="utf-8")

            app_out = str(tmp / "NE_Scan.app")
            with mock.patch("build_mac_app.build_icns", return_value=False):
                # Also patch icon size down for fast test
                orig_gen = bma.generate_icon_png
                with mock.patch("build_mac_app.generate_icon_png", side_effect=lambda p, size=512: orig_gen(p, size=16)):
                    info = bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=True)
            self.assertEqual(info["app_path"], os.path.abspath(app_out))
            self.assertTrue(os.path.isfile(os.path.join(app_out, "Contents", "Resources", "app", "main.py")))
            self.assertFalse(
                os.path.exists(
                    os.path.join(app_out, "Contents", "Resources", "app", "extras", "CiscoIOS_v0.6", "information", "credential.json")
                )
            )

            # Rebuilding overwrites cleanly
            bma.build_app_bundle(str(src), output_app_path=app_out, include_icon=False)

            # build_dmg
            dmg = str(tmp / "test.dmg")
            with mock.patch("build_mac_app.shutil.which", return_value=None):
                self.assertFalse(bma.build_dmg(app_out, dmg))

            def fake_hdiutil(cmd, **kw):
                open(dmg, "wb").write(b"dmg")
                return FakeCompletedProcess(0)

            with mock.patch("build_mac_app.shutil.which", return_value="/usr/bin/hdiutil"), \
                 mock.patch("build_mac_app.subprocess.run", side_effect=fake_hdiutil):
                self.assertTrue(bma.build_dmg(app_out, dmg))

            # main CLI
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
