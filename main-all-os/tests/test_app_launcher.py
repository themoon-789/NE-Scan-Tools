"""Mocked unit tests for app_launcher.py (100% function coverage)."""

import unittest
from unittest import mock

import app_launcher
from tests.helpers import suppress_output


class TestAppLauncher(unittest.TestCase):
    def test_version_cli_and_gui_modes(self):
        with suppress_output() as (out, _):
            app_launcher.main(["--version"])
            self.assertIn("All-OS Edition", out.getvalue())

        with mock.patch("app_launcher.ne_main.main") as m_cli:
            app_launcher.main(["--cli"])
            m_cli.assert_called_once_with([])

        with mock.patch("app_launcher.ne_scan_gui.run_gui") as m_gui:
            app_launcher.main(["--port", "9099", "--no-open"])
            m_gui.assert_called_once_with(port=9099, open_browser=False)


if __name__ == "__main__":
    unittest.main()
