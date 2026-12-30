"""Mocked unit tests for app_launcher.py (100% function coverage)."""

import os
import unittest
from unittest import mock

import app_launcher
from tests.helpers import suppress_output, temp_cwd


class TestAppLauncher(unittest.TestCase):
    def test_version_cli_desktop_and_run_module_modes(self):
        with suppress_output() as (out, _):
            app_launcher.main(["--version"])
            self.assertIn("All-OS Edition", out.getvalue())

        with mock.patch("app_launcher.ne_version.__version__", "2.7.0-beta.2026123001"), \
             suppress_output() as (out, _):
            app_launcher.main(["--version"])
            self.assertIn("[BETA]", out.getvalue())

        with mock.patch("app_launcher.ne_main.main") as m_cli:
            app_launcher.main(["--cli"])
            m_cli.assert_called_once_with([])

        with mock.patch("app_launcher.ne_scan_desktop.run_desktop_app") as m_gui:
            app_launcher.main(["--theme", "dark"])
            m_gui.assert_called_once_with(theme="dark")

        with temp_cwd() as tmp:
            sub = tmp / "extras" / "tool.py"
            sub.parent.mkdir(parents=True)
            sub.write_text("import sys; RAN = sys.argv[1:]\n", encoding="utf-8")
            with mock.patch("app_launcher.ne_paths.get_bundle_dir", return_value=str(tmp)), \
                 mock.patch("app_launcher.runpy.run_path") as m_run:
                app_launcher.main(["--run-module", "extras/tool.py", "--port", "2222"])
                m_run.assert_called_once()
            with mock.patch("app_launcher.ne_paths.get_bundle_dir", return_value=str(tmp)):
                for unsafe in ("../escape.py", "", "bad\x00.py", "/etc/passwd", "\\windows\\win.ini", "."):
                    with self.subTest(unsafe=unsafe):
                        with self.assertRaises(ValueError):
                            app_launcher._run_bundled_module(unsafe)
                if hasattr(os, "symlink"):
                    outside = tmp.parent / f"outside_{tmp.name}.py"
                    outside.write_text("print('outside')\n", encoding="utf-8")
                    link = tmp / "sym_escape.py"
                    try:
                        os.symlink(str(outside), str(link))
                        with self.assertRaises(ValueError):
                            app_launcher._run_bundled_module("sym_escape.py")
                    except OSError:
                        pass
                    finally:
                        outside.unlink(missing_ok=True)
                with self.assertRaises(FileNotFoundError):
                    app_launcher._run_bundled_module("missing.py")

                # macOS PyInstaller .app layout: Contents/Frameworks/<mod> symlinks to ../Resources/<mod>
                contents = tmp / "NE_Scan.app" / "Contents"
                fw_dir = contents / "Frameworks"
                res_dir = contents / "Resources" / "ne_desktop"
                fw_dir.mkdir(parents=True)
                res_dir.mkdir(parents=True)
                probe = res_dir / "e2e_probe.py"
                probe.write_text("OK = True\n", encoding="utf-8")
                if hasattr(os, "symlink"):
                    sym_created = False
                    try:
                        os.symlink(
                            os.path.join("..", "Resources", "ne_desktop"),
                            str(fw_dir / "ne_desktop"),
                            target_is_directory=True,
                        )
                        sym_created = True
                    except OSError:
                        pass
                    if sym_created:
                        with mock.patch("app_launcher.ne_paths.get_bundle_dir", return_value=str(fw_dir)), \
                             mock.patch("app_launcher.runpy.run_path") as m_run2:
                            app_launcher._run_bundled_module("ne_desktop/e2e_probe.py")
                            m_run2.assert_called_once()
                        with mock.patch("app_launcher.ne_paths.get_bundle_dir", return_value=str(fw_dir)), \
                             mock.patch("app_launcher.os.path.commonpath", side_effect=[str(fw_dir), ValueError("drv"), ValueError("drv")]):
                            with self.assertRaises(ValueError):
                                app_launcher._run_bundled_module("ne_desktop/e2e_probe.py")

    def test_configure_utf8_stdio(self):
        good_stream = mock.MagicMock()
        bad_stream = mock.MagicMock()
        bad_stream.reconfigure.side_effect = OSError("unsupported")
        with mock.patch.object(app_launcher.sys, "stdout", good_stream), \
             mock.patch.object(app_launcher.sys, "stderr", bad_stream):
            app_launcher._configure_utf8_stdio()
        good_stream.reconfigure.assert_called_once_with(encoding="utf-8", errors="replace")
        bad_stream.reconfigure.assert_called_once_with(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    unittest.main()
