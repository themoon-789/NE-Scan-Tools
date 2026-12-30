import os
import sys
import unittest
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()
import ne_paths  # noqa: E402


class TestNePaths(unittest.TestCase):
    def test_is_writable_dir_and_user_fallbacks(self):
        with temp_cwd() as tmp:
            self.assertFalse(ne_paths._is_writable_dir(""))
            f = tmp / "file.txt"
            f.write_text("x", encoding="utf-8")
            self.assertFalse(ne_paths._is_writable_dir(str(f)))
            self.assertTrue(ne_paths._is_writable_dir(str(tmp)))
            self.assertTrue(ne_paths._is_writable_dir(str(tmp / "new_sub" / "nested")))

            with mock.patch("ne_paths.os.path.dirname", return_value=str(tmp / "loop")):
                self.assertFalse(ne_paths._is_writable_dir(str(tmp / "loop")))

            with mock.patch("ne_paths.os.access", return_value=False):
                self.assertFalse(ne_paths._is_writable_dir(str(tmp)))

            with mock.patch("builtins.open", side_effect=OSError("EROFS")):
                self.assertFalse(ne_paths._is_writable_dir(str(tmp)))

            # _writable_user_dir platform branches & fallback when Documents fails
            home_dir = tmp / "home"
            home_dir.mkdir()
            with mock.patch.dict(os.environ, {"HOME": str(home_dir), "USERPROFILE": str(home_dir), "LOCALAPPDATA": str(home_dir / "Local")}, clear=False), \
                 mock.patch("ne_paths.os.path.expanduser", return_value=str(home_dir)):
                for plat in ("darwin", "linux", "win32"):
                    with mock.patch.object(sys, "platform", plat):
                        chosen = ne_paths._writable_user_dir()
                        self.assertTrue(chosen.endswith(os.path.join("Documents", "NE_Scan")))

                # Simulate Documents blocked by OSError -> falls back to platform dir
                orig_ensure = ne_paths.ensure_dir

                def block_docs(path):
                    if os.path.basename(os.path.dirname(path)) == "Documents":
                        raise PermissionError("TCC blocked")
                    return orig_ensure(path)

                with mock.patch.object(sys, "platform", "darwin"), \
                     mock.patch("ne_paths.ensure_dir", side_effect=block_docs):
                    fb = ne_paths._writable_user_dir()
                    self.assertTrue(fb.endswith(os.path.join("Application Support", "NE_Scan")))

                with mock.patch("ne_paths.ensure_dir", side_effect=OSError("all blocked")):
                    last = ne_paths._writable_user_dir()
                    self.assertTrue(last.endswith("NE_Scan"))

    def test_get_bundle_and_base_dir(self):
        with temp_cwd() as tmp:
            home_dir = tmp / "home"
            home_dir.mkdir()
            with mock.patch.dict(os.environ, {"HOME": str(home_dir), "USERPROFILE": str(home_dir)}, clear=False), \
                 mock.patch("ne_paths.os.path.expanduser", return_value=str(home_dir)):
                os.environ.pop("NE_SCAN_HOME", None)
                self.assertEqual(ne_paths.get_bundle_dir(), ne_paths.SCRIPT_DIR)
                self.assertEqual(ne_paths.get_base_dir(), ne_paths.SCRIPT_DIR)
                self.assertEqual(ne_paths.get_output_dir(), ne_paths.OUTPUT_DIR)
                self.assertEqual(ne_paths.get_data_dir(), ne_paths.DATA_DIR)

                # Non-frozen read-only SCRIPT_DIR falls back to writable user dir
                with mock.patch("ne_paths._is_writable_dir", side_effect=lambda p: p != ne_paths.SCRIPT_DIR):
                    self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))

                # Frozen exe writable vs read-only
                with mock.patch.object(sys, "frozen", True, create=True), \
                     mock.patch.object(sys, "_MEIPASS", "/tmp/mei_bundle", create=True), \
                     mock.patch.object(sys, "executable", "/tmp/dist/NE_Scan.exe"):
                    self.assertEqual(ne_paths.get_bundle_dir(), os.path.abspath("/tmp/mei_bundle"))
                    with mock.patch("ne_paths._is_writable_dir", side_effect=lambda p: p == os.path.abspath("/tmp/dist")):
                        self.assertEqual(ne_paths.get_base_dir(), os.path.abspath("/tmp/dist"))
                    with mock.patch("ne_paths._is_writable_dir", side_effect=lambda p: p != os.path.abspath("/tmp/dist")):
                        self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))

                # Frozen macOS .app with dev_core present/writable vs absent/read-only
                with mock.patch.object(sys, "frozen", True, create=True), \
                     mock.patch.object(sys, "executable", "/Applications/NE_Scan.app/Contents/MacOS/NE_Scan"):
                    with mock.patch("ne_paths.os.path.isdir", side_effect=lambda p: not str(p).endswith("main-all-os")):
                        self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))
                    with mock.patch("ne_paths.os.path.isdir", return_value=True), \
                         mock.patch("ne_paths._is_writable_dir", return_value=True):
                        self.assertEqual(ne_paths.get_base_dir(), os.path.abspath("/main-all-os"))
                    with mock.patch("ne_paths.os.path.isdir", return_value=True), \
                         mock.patch("ne_paths._is_writable_dir", side_effect=lambda p: p != os.path.abspath("/main-all-os")):
                        self.assertTrue(ne_paths.get_base_dir().endswith(os.path.join("Documents", "NE_Scan")))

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
            data_dir = tmp / "data_sub"
            data_dir.mkdir()
            (data_dir / "c.csv").write_text("y")
            with mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)):
                found = ne_paths.find_inputs("*.json", "*.csv")
                self.assertEqual(sorted(os.path.basename(f) for f in found), ["a.json", "b.csv", "c.csv"])
                # DATA_DIR items stay absolute (not broken cross-root relpath)
                c_match = [f for f in found if os.path.basename(f) == "c.csv"][0]
                self.assertTrue(os.path.isabs(c_match))

            # Cross-drive relpath ValueError falls back gracefully to realpath
            with mock.patch("ne_paths.os.path.relpath", side_effect=ValueError("path is on mount 'D:'")):
                found_cross = ne_paths.find_inputs("*.json", "*.csv")
                self.assertEqual(sorted(os.path.basename(f) for f in found_cross), ["a.json", "b.csv"])
                self.assertTrue(all(os.path.isabs(f) for f in found_cross))

            # Unlinked / inaccessible cwd OSError does not crash find_inputs
            out_dir = tmp / "out_sub"
            out_dir.mkdir()
            orig_getcwd = os.getcwd

            def _getcwd_unlinked_in_ne_paths():
                frame = sys._getframe(1)
                while frame:
                    if frame.f_code.co_name == "trace_fn":
                        return orig_getcwd()
                    if frame.f_code.co_filename.endswith("ne_paths.py"):
                        raise OSError("unlinked")
                    frame = frame.f_back
                return orig_getcwd()

            with mock.patch("ne_paths.os.getcwd", side_effect=_getcwd_unlinked_in_ne_paths), \
                 mock.patch.object(ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(ne_paths, "OUTPUT_DIR", str(out_dir)):
                found_no_cwd = ne_paths.find_inputs("*.csv")
                self.assertEqual([os.path.basename(f) for f in found_no_cwd], ["c.csv"])


if __name__ == "__main__":
    unittest.main()
