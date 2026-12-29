"""Mocked unit tests for updater.py (100% function coverage)."""

import os
import unittest
from unittest import mock

import updater
from tests.helpers import FakeCompletedProcess, FakeHTTPResponse, suppress_output, temp_cwd


class TestUpdater(unittest.TestCase):
    def test_parse_version_and_repo_root(self):
        self.assertEqual(updater.parse_version("v2.5.0"), (2, 5, 0))
        self.assertEqual(updater.parse_version("3.1"), (3, 1))
        self.assertEqual(updater.parse_version(""), (0,))
        self.assertEqual(updater.parse_version("invalid"), (0,))
        self.assertTrue(updater.parse_version("v2.6.0") > updater.parse_version("2.5.0"))

        with temp_cwd() as tmp:
            (tmp / ".git").mkdir()
            with mock.patch.dict(os.environ, {"NE_SCAN_HOME": str(tmp)}):
                self.assertEqual(updater.get_repo_root(), os.path.abspath(str(tmp)))

        with mock.patch.dict(os.environ, {}, clear=False), \
             mock.patch("updater.os.path.exists", return_value=False):
            os.environ.pop("NE_SCAN_HOME", None)
            self.assertIsNone(updater.get_repo_root())

    def test_local_git_info(self):
        with temp_cwd() as tmp:
            self.assertFalse(updater.get_local_git_info(repo_dir=str(tmp))["is_git_repo"])
            (tmp / ".git").mkdir()
            responses = [
                FakeCompletedProcess(0, stdout="main\n"),
                FakeCompletedProcess(0, stdout="abc1234\n"),
                FakeCompletedProcess(0, stdout="2026-12-30 00:00:00 +0700\n"),
                FakeCompletedProcess(0, stdout=""),
                FakeCompletedProcess(0, stdout="https://github.com/themoon-789/NE-Scan-Tools.git\n"),
            ]
            with mock.patch("updater.subprocess.run", side_effect=responses):
                info = updater.get_local_git_info(repo_dir=str(tmp))
                self.assertTrue(info["is_git_repo"])
                self.assertEqual(info["branch"], "main")
                self.assertEqual(info["commit"], "abc1234")
                self.assertFalse(info["dirty"])

            with mock.patch("updater.subprocess.run", side_effect=OSError("no git")):
                self.assertFalse(updater.get_local_git_info(repo_dir=str(tmp))["is_git_repo"])

    def test_fetch_json_and_check_github_update(self):
        with mock.patch("updater.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {}, b'{"ok": true}')):
            self.assertEqual(updater._fetch_json("https://api.github.com/test"), {"ok": True})

        self.assertTrue(updater.is_trusted_remote("https://github.com/themoon-789/NE-Scan-Tools.git"))
        self.assertTrue(updater.is_trusted_remote("https://themoon-789@github.com/themoon-789/NE-Scan-Tools.git"))
        self.assertTrue(updater.is_trusted_remote("git@github.com:themoon-789/NE-Scan-Tools.git"))
        self.assertFalse(updater.is_trusted_remote("https://github.com/evil-fork/NE-Scan-Tools.git"))
        self.assertFalse(updater.is_trusted_remote(""))
        self.assertFalse(updater.is_trusted_remote(None))

        local_ok = {
            "is_git_repo": True, "repo_dir": "/repo", "branch": "main",
            "commit": "aaa1111", "commit_date": "2026-12-30", "dirty": False,
            "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git",
        }
        # Untrusted repo owner rejected
        with mock.patch("updater.get_local_git_info", return_value=local_ok):
            res = updater.check_github_update(repo="attacker/NE-Scan-Tools")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted repository owner", res["error"])

        # Untrusted release author rejected
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", return_value={
                 "tag_name": "v9.9.9", "author": {"login": "intruder"},
             }):
            res = updater.check_github_update()
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted release author", res["error"])

        # Newer release available (trusted author)
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v9.9.9", "html_url": "https://example/rel", "body": "notes", "author": {"login": "themoon-789"}},
                 {"sha": "bbb2222999999"},
             ]):
            res = updater.check_github_update()
            self.assertTrue(res["ok"])
            self.assertTrue(res["update_available"])
            self.assertEqual(res["remote_commit"], "bbb2222")

        # Newer release available (GitHub Actions bot on owner-locked repo)
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v9.9.9", "html_url": "https://example/rel", "body": "ci notes", "author": {"login": "github-actions[bot]"}},
                 {"sha": "ccc3333999999"},
             ]):
            res = updater.check_github_update()
            self.assertTrue(res["ok"])
            self.assertEqual(res["author"], "github-actions[bot]")
            self.assertTrue(res["update_available"])
            self.assertEqual(res["remote_commit"], "ccc3333")

        # Release fails -> fallback to tag; up to date
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 OSError("no release"),
                 [{"name": f"v{updater.mac_ip_db.APP_VERSION}"}],
                 {"sha": "aaa1111999999"},
             ]):
            res = updater.check_github_update()
            self.assertTrue(res["ok"])
            self.assertFalse(res["update_available"])

        # Complete offline failure
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=OSError("offline")):
            res = updater.check_github_update()
            self.assertFalse(res["ok"])
            self.assertIn("offline", res["error"])

    def test_apply_git_update(self):
        # Not a git repo
        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": False}):
            self.assertFalse(updater.apply_git_update(repo_dir="/none")["ok"])

        trusted_clean = {"is_git_repo": True, "dirty": False, "commit": "a", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"}

        # Untrusted git remote refused
        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": True, "dirty": False, "commit": "a", "remote_url": "https://github.com/other/repo.git"}):
            res = updater.apply_git_update(repo_dir="/repo")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted git remote", res["error"])

        # Dirty tree refused
        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": True, "dirty": True, "commit": "a", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"}):
            res = updater.apply_git_update(repo_dir="/repo")
            self.assertFalse(res["ok"])
            self.assertIn("uncommitted", res["error"])

        # Fetch fails
        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", return_value=FakeCompletedProcess(1, stderr="net err")):
            self.assertIn("fetch failed", updater.apply_git_update(repo_dir="/repo")["error"])

        # Pull fails
        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", side_effect=[
                 FakeCompletedProcess(0),
                 FakeCompletedProcess(1, stderr="diverged"),
             ]):
            self.assertIn("pull --ff-only failed", updater.apply_git_update(repo_dir="/repo")["error"])

        # Exception during git call
        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", side_effect=OSError("git crash")):
            self.assertIn("git crash", updater.apply_git_update(repo_dir="/repo")["error"])

        # Clean update + macOS app rebuild
        with temp_cwd() as tmp:
            builder = tmp / "mac-os" / "build_mac_app.py"
            builder.parent.mkdir(parents=True)
            builder.write_text("# stub\n", encoding="utf-8")
            with mock.patch("updater.get_local_git_info", side_effect=[
                {"is_git_repo": True, "dirty": False, "commit": "old1111", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"},
                {"is_git_repo": True, "dirty": False, "commit": "new2222", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"},
            ]), \
                 mock.patch("updater._run_git", return_value=FakeCompletedProcess(0)), \
                 mock.patch("updater.platform.system", return_value="Darwin"), \
                 mock.patch("updater.subprocess.run", return_value=FakeCompletedProcess(0)):
                res = updater.apply_git_update(repo_dir=str(tmp), rebuild_mac_app=True)
                self.assertTrue(res["ok"])
                self.assertTrue(res["updated"])
                self.assertTrue(res["app_rebuilt"])

    def test_print_status_and_main(self):
        with mock.patch("updater.get_local_git_info", return_value={
            "is_git_repo": True, "repo_dir": "/r", "branch": "main",
            "commit": "abc1234", "commit_date": "2026-12-30", "dirty": False, "remote_url": "u",
        }), suppress_output() as (out, _):
            updater.print_status()
            self.assertIn("abc1234", out.getvalue())

        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": False}), \
             suppress_output() as (out, _):
            updater.main(["--status"])
            self.assertIn("non-git", out.getvalue())

        with mock.patch("updater.check_github_update", return_value={
            "ok": True, "current_version": "v2.5.0", "latest_version": "v2.6.0",
            "local_commit": "aaa", "remote_commit": "bbb", "update_available": True, "release_url": "https://x",
        }), suppress_output() as (out, _):
            updater.main(["--check"])
            self.assertIn("v2.6.0", out.getvalue())

        with mock.patch("updater.check_github_update", return_value={
            "ok": True, "current_version": "v2.5.0", "latest_version": "v2.5.0",
            "local_commit": "aaa", "remote_commit": "aaa", "update_available": False, "release_url": "https://x",
        }), suppress_output() as (out, _):
            updater.main([])
            self.assertIn("ล่าสุดแล้ว", out.getvalue())

        with mock.patch("updater.check_github_update", return_value={"ok": False, "error": "boom"}), \
             suppress_output():
            with self.assertRaises(SystemExit):
                updater.main(["--check"])

        with mock.patch("updater.apply_git_update", return_value={"ok": True, "message": "done"}), \
             suppress_output():
            updater.main(["--apply"])

        with mock.patch("updater.apply_git_update", return_value={"ok": False, "error": "fail"}), \
             suppress_output():
            with self.assertRaises(SystemExit):
                updater.main(["--apply"])


if __name__ == "__main__":
    unittest.main()
