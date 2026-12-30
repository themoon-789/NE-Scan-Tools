"""Mocked unit tests for app_launcher.py (100% function coverage)."""

import os
import unittest
from unittest import mock

import app_launcher
from tests.helpers import suppress_output, temp_cwd


class TestAppLauncher(unittest.TestCase):
    def test_version_cli_gui_and_run_module_modes(self):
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

        with mock.patch("app_launcher.ne_scan_gui.run_gui") as m_gui:
            app_launcher.main(["--port", "9099", "--no-open"])
            m_gui.assert_called_once_with(port=9099, open_browser=False)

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
                    finally:
                        outside.unlink(missing_ok=True)
                with self.assertRaises(FileNotFoundError):
                    app_launcher._run_bundled_module("missing.py")


if __name__ == "__main__":
    unittest.main()
