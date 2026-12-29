import os
import unittest
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()
import ne_paths  # noqa: E402


class TestNePaths(unittest.TestCase):
    def test_get_base_dir(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NE_SCAN_HOME", None)
            self.assertEqual(ne_paths.get_base_dir(), ne_paths.SCRIPT_DIR)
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


if __name__ == "__main__":
    unittest.main()
