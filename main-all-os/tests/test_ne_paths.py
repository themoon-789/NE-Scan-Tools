import os
import sys
import unittest
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()
import ne_paths  # noqa: E402


class TestNePaths(unittest.TestCase):
    def test_get_bundle_and_base_dir(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NE_SCAN_HOME", None)
            self.assertEqual(ne_paths.get_bundle_dir(), ne_paths.SCRIPT_DIR)
            self.assertEqual(ne_paths.get_base_dir(), ne_paths.SCRIPT_DIR)

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(sys, "_MEIPASS", "/tmp/mei_bundle", create=True), \
                 mock.patch.object(sys, "executable", "/tmp/dist/NE_Scan.exe"):
                self.assertEqual(ne_paths.get_bundle_dir(), os.path.abspath("/tmp/mei_bundle"))
                with mock.patch("ne_paths.os.access", return_value=True):
                    self.assertEqual(ne_paths.get_base_dir(), os.path.abspath("/tmp/dist"))
                with mock.patch("ne_paths.os.access", return_value=False):
                    self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(sys, "executable", "/Applications/NE_Scan.app/Contents/MacOS/NE_Scan"):
                with mock.patch("ne_paths.os.path.isdir", return_value=False):
                    self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))
                with mock.patch("ne_paths.os.path.isdir", return_value=True):
                    self.assertEqual(ne_paths.get_base_dir(), os.path.abspath("/main-all-os"))

        with mock.patch.dict(os.environ, {"NE_SCAN_HOME": "/tmp/custom_ne_scan"}):
            self.assertEqual(ne_paths.get_base_dir(), os.path.abspath("/tmp/custom_ne_scan"))

    def test_out_path(self):
        with temp_cwd() as tmp:
            p = ne_paths.out_path("a.json")
            self.assertEqual(os.path.dirname(p), ne_paths.OUTPUT_DIR)
            self.assertEqual(ne_paths.out_path("sub/a.json"), "sub/a.json")
            self.assertEqual(ne_paths.out_path("/x/a.json"), "/x/a.json")
            self.assertEqual(ne_paths.out_path(""), "")

    def test_find_inputs(self):
        with temp_cwd() as tmp:
            (tmp / "b.csv").write_text("x")
            (tmp / "a.json").write_text("{}")
            found = ne_paths.find_inputs("*.json", "*.csv")
            self.assertEqual(sorted(os.path.basename(f) for f in found), ["a.json", "b.csv"])

            # Cross-drive relpath ValueError falls back gracefully to realpath
            with mock.patch("ne_paths.os.path.relpath", side_effect=ValueError("path is on mount 'D:'")):
                found_cross = ne_paths.find_inputs("*.json", "*.csv")
                self.assertEqual(sorted(os.path.basename(f) for f in found_cross), ["a.json", "b.csv"])
                self.assertTrue(all(os.path.isabs(f) for f in found_cross))


if __name__ == "__main__":
    unittest.main()
