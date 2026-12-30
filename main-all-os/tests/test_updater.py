"""Mocked unit tests for updater.py (100% function coverage)."""

import os
import ssl
import unittest
from unittest import mock

import ne_sources
import updater
from tests.helpers import FakeCompletedProcess, FakeHTTPResponse, suppress_output, temp_cwd


class TestUpdater(unittest.TestCase):
    def test_parse_version_and_user_config_and_repo_root(self):
        # Ordering & boundary cases: invalid < alpha < beta.01 < beta.02 < rc < stable
        self.assertTrue(updater.parse_version("v2.6.0") > updater.parse_version("2.5.0"))
        ordered = [
            "invalid",
            "",
            "20261230",
            "v2.7.0-beta.xyz",
            "0.0.0",
            "2.5.0",
            "v2.6.0",
            "2.7.0-alpha.1",
            "2.7.0-beta.2026123001",
            "v2.7.0-beta.2026123002",
            "2.7.0-rc.1",
            "v2.7.0",
            "3.1",
        ]
        # Verify invalid forms map to the lowest key
        lowest = updater.parse_version(None)
        for bad in ("", None, "invalid", "20261230", "v2.7.0-beta.xyz"):
            self.assertEqual(updater.parse_version(bad), lowest)
            self.assertTrue(updater.parse_version("0.0.0") > updater.parse_version(bad))

        # Strictly increasing across semantic versions
        sem = ordered[4:]
        for a, b in zip(sem, sem[1:]):
            self.assertLess(
                updater.parse_version(a),
                updater.parse_version(b),
                msg=f"Expected {a} < {b}",
            )

        # Equivalence cases
        self.assertEqual(
            updater.parse_version("2.7.0b2026123001"),
            updater.parse_version("v2.7.0-beta.2026123001"),
        )
        self.assertEqual(
            updater.parse_version("v2.7.0-beta.2026123001+build7"),
            updater.parse_version("2.7.0-beta.2026123001"),
        )
        self.assertEqual(updater.parse_version("v3.1"), updater.parse_version("3.1.0"))
        self.assertTrue(updater.is_beta_tag("v2.7.0-beta.2026123001"))
        self.assertFalse(updater.is_beta_tag("v2.7.0"))

        # User config path & persistence strictly outside repo
        with temp_cwd() as tmp:
            cfg_dir = tmp / "user_cfg"
            with mock.patch.dict(os.environ, {"NE_SCAN_CONFIG_DIR": str(cfg_dir)}):
                cfg_path = updater.get_user_config_path()
                self.assertEqual(updater.load_update_channel(), "stable")
                updater.save_update_channel("beta")
                self.assertEqual(updater.load_update_channel(), "beta")
                # Corrupt file safely falls back to stable & gets overwritten
                with open(cfg_path, "w", encoding="utf-8") as fh:
                    fh.write("{bad json")
                self.assertEqual(updater.load_update_channel(), "stable")
                updater.save_update_channel("stable")
                self.assertEqual(updater.load_update_channel(), "stable")
                with self.assertRaises(ValueError):
                    updater.save_update_channel("nightly")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NE_SCAN_CONFIG_DIR", None)
            for plat in ("Windows", "Darwin", "Linux"):
                with mock.patch("updater.platform.system", return_value=plat):
                    self.assertTrue(updater.get_user_config_path().endswith("config.json"))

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

    def test_fetch_json_and_check_github_update_channels(self):
        self.assertEqual(updater.GITHUB_API_RELEASES, ne_sources.GITHUB_API_RELEASES)
        self.assertEqual(updater.GITHUB_API_COMMITS, ne_sources.GITHUB_API_COMMITS)
        self.assertEqual(updater.GITHUB_RELEASES_WEB, ne_sources.GITHUB_RELEASES_WEB)

        with mock.patch("updater.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {}, b'{"ok": true}')) as m_open:
            self.assertEqual(updater._fetch_json("https://api.github.com/test"), {"ok": True})
            ctx = m_open.call_args.kwargs.get("context")
            self.assertIsInstance(ctx, ssl.SSLContext)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)

        self.assertTrue(updater.is_trusted_remote("https://github.com/themoon-789/NE-Scan-Tools.git"))
        self.assertTrue(updater.is_trusted_remote("https://themoon-789@github.com/themoon-789/NE-Scan-Tools.git"))
        self.assertTrue(updater.is_trusted_remote("ssh://git@github.com/themoon-789/NE-Scan-Tools.git"))
        self.assertTrue(updater.is_trusted_remote("git@github.com:themoon-789/NE-Scan-Tools.git"))
        for bad_remote in (
            "https://github.com/evil-fork/NE-Scan-Tools.git",
            "http://github.com/themoon-789/NE-Scan-Tools.git",
            "https://github.com/themoon-789/NE-Scan-Tools.git extra",
            "",
        ):
            with self.subTest(bad_remote=bad_remote):
                self.assertFalse(updater.is_trusted_remote(bad_remote))

        for bad_repo in ("../evil", "themoon-789/../other", "onlyowner", "themoon-789/repo?x=1"):
            with self.subTest(bad_repo=bad_repo):
                self.assertFalse(updater._is_valid_repo(bad_repo))
                res_bad = updater.check_github_update(repo=bad_repo)
                self.assertFalse(res_bad["ok"])
                self.assertIn("Invalid repository", res_bad["error"])

        for bad_branch in ("-evil", "../main", "main/", "/main", "main;id", ""):
            with self.subTest(bad_branch=bad_branch):
                self.assertFalse(updater._is_valid_branch(bad_branch))
                res_chk = updater.check_github_update(branch=bad_branch)
                self.assertFalse(res_chk["ok"])
                res_app = updater.apply_git_update(branch=bad_branch)
                self.assertFalse(res_app["ok"])
        self.assertFalse(updater.is_trusted_remote(None))

        local_ok = {
            "is_git_repo": True, "repo_dir": "/repo", "branch": "main",
            "commit": "aaa1111", "commit_date": "2026-12-30", "dirty": False,
            "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git",
        }
        with self.assertRaises(ValueError):
            updater.check_github_update(channel="invalid")

        # Untrusted repo owner rejected
        with mock.patch("updater.get_local_git_info", return_value=local_ok):
            res = updater.check_github_update(repo="attacker/NE-Scan-Tools", channel="stable")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted repository owner", res["error"])

        # Untrusted release author rejected on stable & beta
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", return_value={
                 "tag_name": "v9.9.9", "author": {"login": "intruder"},
             }):
            res = updater.check_github_update(channel="stable")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted release author", res["error"])

        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", return_value=[
                 {"tag_name": "v2.7.0-beta.2026123001", "prerelease": True, "author": {"login": "intruder"}},
             ]):
            res = updater.check_github_update(channel="beta")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted release author", res["error"])

        # Newer stable release available (trusted author)
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v9.9.9", "html_url": "https://example/rel", "body": "notes", "author": {"login": "themoon-789"}},
                 {"sha": "bbb2222999999"},
             ]):
            res = updater.check_github_update(channel="stable")
            self.assertTrue(res["ok"])
            self.assertTrue(res["update_available"])
            self.assertEqual(res["remote_commit"], "bbb2222")

        # Newer release available (GitHub Actions bot on owner-locked repo)
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v9.9.9", "html_url": "https://example/rel", "body": "ci notes", "author": {"login": "github-actions[bot]"}},
                 {"sha": "ccc3333999999"},
             ]):
            res = updater.check_github_update(channel="stable")
            self.assertTrue(res["ok"])
            self.assertEqual(res["author"], "github-actions[bot]")
            self.assertTrue(res["update_available"])
            self.assertEqual(res["remote_commit"], "ccc3333")

        # Stable channel skips beta even if /releases/latest returned a beta/prerelease
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater.ne_version.__version__", "2.6.0"), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v2.7.0-beta.2026123001", "prerelease": True, "author": {"login": "github-actions[bot]"}},
                 [
                     {"tag_name": "v2.7.0-beta.2026123001", "prerelease": True, "author": {"login": "github-actions[bot]"}},
                     {"tag_name": "v2.6.0", "prerelease": False, "author": {"login": "themoon-789"}},
                 ],
                 {"sha": "ddd4444999999"},
             ]):
            res = updater.check_github_update(channel="stable")
            self.assertTrue(res["ok"])
            self.assertEqual(res["latest_version"], "v2.6.0")
            self.assertFalse(res["update_available"])

        # Beta channel selects highest beta release (2026123002 > 2026123001 > 2.6.0)
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater.ne_version.__version__", "2.6.0"), \
             mock.patch("updater._fetch_json", side_effect=[
                 [
                     {"tag_name": "v2.7.0-beta.2026123001", "prerelease": True, "author": {"login": "github-actions[bot]"}},
                     {"tag_name": "v2.7.0-beta.2026123002", "prerelease": True, "author": {"login": "github-actions[bot]"}},
                     {"tag_name": "v2.6.0", "prerelease": False, "author": {"login": "themoon-789"}},
                     {"tag_name": "v2.8.0-draft", "draft": True, "author": {"login": "themoon-789"}},
                 ],
                 {"sha": "eee5555999999"},
             ]):
            res = updater.check_github_update(channel="beta")
            self.assertTrue(res["ok"])
            self.assertEqual(res["latest_version"], "v2.7.0-beta.2026123002")
            self.assertTrue(res["update_available"])
            self.assertTrue(res["is_prerelease"])

        # Stable fallback to tags skips beta tags
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater.ne_version.__version__", "2.6.0"), \
             mock.patch("updater._fetch_json", side_effect=[
                 OSError("no release"),
                 [{"name": "v2.7.0-beta.2026123001"}, {"name": "v2.6.0"}],
                 {"sha": "bbb2222999999"},
             ]):
            res = updater.check_github_update(channel="stable")
            self.assertTrue(res["ok"])
            self.assertEqual(res["latest_version"], "v2.6.0")
            self.assertFalse(res["update_available"])

        # Untrusted author inside /releases list on stable fallback
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=[
                 {"tag_name": "v2.7.0-beta.2026123001", "prerelease": True, "author": {"login": "themoon-789"}},
                 [{"tag_name": "v2.6.0", "author": {"login": "evil"}}],
             ]):
            res = updater.check_github_update(channel="stable")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted release author", res["error"])

        # Helper edge cases
        self.assertIsNone(updater._pick_tag_from_list(["not-dict", {"name": ""}], include_beta=False))
        self.assertEqual(
            updater._pick_release_from_list([{"tag_name": ""}], include_beta=True, trusted_authors={"themoon-789"}),
            (None, None),
        )

        # Complete offline failure
        with mock.patch("updater.get_local_git_info", return_value=local_ok), \
             mock.patch("updater._fetch_json", side_effect=OSError("offline")):
            res = updater.check_github_update(channel="stable")
            self.assertFalse(res["ok"])
            self.assertIn("offline", res["error"])

    def test_apply_git_update(self):
        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": False}):
            self.assertFalse(updater.apply_git_update(repo_dir="/none")["ok"])

        trusted_clean = {"is_git_repo": True, "dirty": False, "commit": "a", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"}

        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": True, "dirty": False, "commit": "a", "remote_url": "https://github.com/other/repo.git"}):
            res = updater.apply_git_update(repo_dir="/repo")
            self.assertFalse(res["ok"])
            self.assertIn("Untrusted git remote", res["error"])

        with mock.patch("updater.get_local_git_info", return_value={"is_git_repo": True, "dirty": True, "commit": "a", "remote_url": "https://github.com/themoon-789/NE-Scan-Tools.git"}):
            res = updater.apply_git_update(repo_dir="/repo")
            self.assertFalse(res["ok"])
            self.assertIn("uncommitted", res["error"])

        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", return_value=FakeCompletedProcess(1, stderr="net err")):
            self.assertIn("fetch failed", updater.apply_git_update(repo_dir="/repo")["error"])

        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", side_effect=[
                 FakeCompletedProcess(0),
                 FakeCompletedProcess(1, stderr="diverged"),
             ]):
            self.assertIn("pull --ff-only failed", updater.apply_git_update(repo_dir="/repo")["error"])

        with mock.patch("updater.get_local_git_info", return_value=trusted_clean), \
             mock.patch("updater._run_git", side_effect=OSError("git crash")):
            self.assertIn("git crash", updater.apply_git_update(repo_dir="/repo")["error"])

        with temp_cwd() as tmp:
            builder = tmp / "packaging" / "macos" / "build_mac_app.py"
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
        }), mock.patch("updater.ne_version.__version__", "2.7.0-beta.2026123001"), \
           mock.patch("updater.load_update_channel", return_value="beta"), \
           suppress_output() as (out, _):
            updater.print_status()
            txt = out.getvalue()
            self.assertIn("abc1234", txt)
            self.assertIn("[BETA]", txt)
            self.assertIn("beta", txt)

        with temp_cwd() as tmp, \
             mock.patch.dict(os.environ, {"NE_SCAN_CONFIG_DIR": str(tmp)}), \
             mock.patch("updater.get_local_git_info", return_value={"is_git_repo": False}), \
             suppress_output() as (out, _):
            updater.main(["--channel", "beta", "--status"])
            self.assertIn("non-git", out.getvalue())
            self.assertEqual(updater.load_update_channel(), "beta")

        with mock.patch("updater.load_update_channel", return_value="stable"), \
             mock.patch("updater.check_github_update", return_value={
                 "ok": True, "channel": "stable", "is_prerelease": False,
                 "current_version": "v2.5.0", "latest_version": "v2.6.0",
                 "local_commit": "aaa", "remote_commit": "bbb",
                 "update_available": True, "release_url": "https://x",
             }), suppress_output() as (out, _):
            updater.main(["--check"])
            self.assertIn("v2.6.0", out.getvalue())

        with mock.patch("updater.load_update_channel", return_value="stable"), \
             mock.patch("updater.check_github_update", return_value={
                 "ok": True, "channel": "stable", "is_prerelease": False,
                 "current_version": "v2.5.0", "latest_version": "v2.5.0",
                 "local_commit": "aaa", "remote_commit": "aaa",
                 "update_available": False, "release_url": "https://x",
             }), suppress_output() as (out, _):
            updater.main([])
            self.assertIn("ล่าสุดแล้ว", out.getvalue())

        with mock.patch("updater.load_update_channel", return_value="stable"), \
             mock.patch("updater.check_github_update", return_value={"ok": False, "error": "boom"}), \
             suppress_output():
            with self.assertRaises(SystemExit):
                updater.main(["--check"])

        with mock.patch("updater.load_update_channel", return_value="stable"), \
             mock.patch("updater.apply_git_update", return_value={"ok": True, "message": "done"}), \
             suppress_output():
            updater.main(["--apply"])

        with mock.patch("updater.load_update_channel", return_value="stable"), \
             mock.patch("updater.apply_git_update", return_value={"ok": False, "error": "fail"}), \
             suppress_output():
            with self.assertRaises(SystemExit):
                updater.main(["--apply"])


if __name__ == "__main__":
    unittest.main()
