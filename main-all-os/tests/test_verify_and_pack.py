"""Mocked unit tests for scripts/verify_and_pack.py (100% function coverage)."""

import os
from pathlib import Path
import sys
import unittest
from unittest import mock

from tests.helpers import FakeCompletedProcess, REPO_ROOT, suppress_output, temp_cwd

SCRIPTS_DIR = str(REPO_ROOT.parent / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import verify_and_pack as vap  # noqa: E402


class TestVerifyAndPack(unittest.TestCase):
    def test_collect_and_bundle_leak_scan(self):
        with temp_cwd() as tmp:
            (tmp / "main-all-os" / "tests").mkdir(parents=True)
            (tmp / "main-all-os" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (tmp / "main-all-os" / "tests" / "test_a.py").write_text("x = 2\n", encoding="utf-8")
            (tmp / "scripts").mkdir()
            (tmp / "scripts" / "s.py").write_text("x = 3\n", encoding="utf-8")
            found = vap.collect_source_py_files(tmp)
            names = [p.name for p in found]
            self.assertEqual(sorted(names), ["a.py", "s.py"])

            app = tmp / "NE_Scan.app"
            res = app / "Contents" / "Resources"
            res.mkdir(parents=True)
            (res / "ok.txt").write_text("ok", encoding="utf-8")
            self.assertEqual(vap.find_sensitive_files_in_bundle(app), [])
            (res / "credential.json").write_text("{}", encoding="utf-8")
            (res / "ne_scan.sqlite").write_text("db", encoding="utf-8")
            leaks = vap.find_sensitive_files_in_bundle(app)
            self.assertEqual(len(leaks), 2)

    def test_checks_and_main(self):
        with temp_cwd() as tmp:
            (tmp / "pyproject.toml").write_text('[project]\nname = "ne-scan-tools"\n', encoding="utf-8")
            (tmp / "scripts").mkdir()
            (tmp / "main-all-os" / "tests").mkdir(parents=True)
            (tmp / "main-all-os" / "mod.py").write_text("x = 1\n", encoding="utf-8")

            with mock.patch("verify_and_pack.subprocess.run", return_value=FakeCompletedProcess(0, "ok", "")) as m_run:
                vap.check_version(tmp)
                meta = vap.check_pyproject(tmp)
                self.assertEqual(meta["project"]["name"], "ne-scan-tools")
                self.assertEqual(vap.check_py_compile(tmp), 1)
                vap.check_tests_and_coverage(tmp)
                self.assertTrue(m_run.called)

            with mock.patch("verify_and_pack.subprocess.run", return_value=FakeCompletedProcess(1, "out", "err")):
                with self.assertRaises(RuntimeError):
                    vap._run(["false"], cwd=tmp, label="boom")

            # _resolve_tool checks venv sibling then shutil.which
            venv_tool = Path(sys.executable).parent / "ruff_fake"
            with mock.patch("verify_and_pack.Path.is_file", return_value=True), \
                 mock.patch("verify_and_pack.os.access", return_value=True):
                self.assertEqual(vap._resolve_tool("ruff_fake"), str(venv_tool))
            with mock.patch("verify_and_pack.Path.is_file", return_value=False), \
                 mock.patch("verify_and_pack.shutil.which", return_value="/usr/bin/ruff"):
                self.assertEqual(vap._resolve_tool("ruff"), "/usr/bin/ruff")

            # check_git_secrets clean, ls-files fail, sensitive file, private key hit
            def fake_git_ok(cmd, **kw):
                if cmd[:2] == ["git", "ls-files"]:
                    return FakeCompletedProcess(0, "README.md\nmain-all-os/main.py\n", "")
                return FakeCompletedProcess(1, "", "")

            with mock.patch("verify_and_pack.subprocess.run", side_effect=fake_git_ok):
                vap.check_git_secrets(tmp)

            with mock.patch("verify_and_pack.subprocess.run", return_value=FakeCompletedProcess(1, "", "git err")):
                with self.assertRaises(RuntimeError):
                    vap.check_git_secrets(tmp)

            def fake_git_secret(cmd, **kw):
                if cmd[:2] == ["git", "ls-files"]:
                    return FakeCompletedProcess(0, "data/ne_scan.sqlite\n", "")
                return FakeCompletedProcess(1, "", "")

            with mock.patch("verify_and_pack.subprocess.run", side_effect=fake_git_secret):
                with self.assertRaises(RuntimeError):
                    vap.check_git_secrets(tmp)

            def fake_git_key(cmd, **kw):
                if cmd[:2] == ["git", "ls-files"]:
                    return FakeCompletedProcess(0, "README.md\n", "")
                return FakeCompletedProcess(0, "secret.txt:1:-----BEGIN " + "PRIVATE KEY-----\n", "")

            with mock.patch("verify_and_pack.subprocess.run", side_effect=fake_git_key):
                with self.assertRaises(RuntimeError):
                    vap.check_git_secrets(tmp)

            # check_static_tools with both present and absent
            with mock.patch("verify_and_pack._resolve_tool", side_effect=lambda n: f"/bin/{n}"), \
                 mock.patch("verify_and_pack._run"):
                self.assertEqual(vap.check_static_tools(tmp), {"ruff": True, "bandit": True})
            with mock.patch("verify_and_pack._resolve_tool", return_value=None):
                self.assertEqual(vap.check_static_tools(tmp), {"ruff": False, "bandit": False})

            # check_servers
            with mock.patch("verify_and_pack._run") as m_srv:
                vap.check_servers(tmp, allow_rate_limit=True)
                self.assertIn("--allow-rate-limit", m_srv.call_args[0][0])
                vap.check_servers(tmp, allow_rate_limit=False)
                self.assertNotIn("--allow-rate-limit", m_srv.call_args[0][0])

            # pack_and_verify_mac_app success, missing icon, missing certifi in Frameworks, leak detected
            app = tmp / "mac-os" / "NE_Scan.app"
            res_dir = app / "Contents" / "Resources"
            res_dir.mkdir(parents=True)
            with mock.patch("verify_and_pack._run"):
                with self.assertRaises(RuntimeError):
                    vap.pack_and_verify_mac_app(tmp, pack_mode="wrapper")
                (res_dir / "AppIcon.icns").write_bytes(b"icns")
                self.assertEqual(vap.pack_and_verify_mac_app(tmp, pack_mode="wrapper"), app)

                fw_dir = app / "Contents" / "Frameworks"
                fw_dir.mkdir(parents=True)
                with self.assertRaises(RuntimeError):
                    vap.pack_and_verify_mac_app(tmp, pack_mode="pyinstaller")
                (fw_dir / "certifi").mkdir()
                (fw_dir / "certifi" / "cacert.pem").write_text("PEMDATA", encoding="utf-8")
                self.assertEqual(vap.pack_and_verify_mac_app(tmp, pack_mode="pyinstaller"), app)

                (res_dir / "secret.pem").write_text("key", encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    vap.pack_and_verify_mac_app(tmp, pack_mode="wrapper")

            # run_e2e_packaged_app absent vs present
            self.assertFalse(vap.run_e2e_packaged_app(tmp, app_path=app))
            e2e_file = tmp / "main-all-os" / "tests" / "e2e_packaged_app.py"
            e2e_file.parent.mkdir(parents=True, exist_ok=True)
            e2e_file.write_text("# e2e\n", encoding="utf-8")
            with mock.patch("verify_and_pack._run") as m_e2e:
                self.assertTrue(vap.run_e2e_packaged_app(tmp, app_path=app))
                self.assertIn("--app", m_e2e.call_args[0][0])

            # run_all & main
            with mock.patch("verify_and_pack.check_version"), \
                 mock.patch("verify_and_pack.check_pyproject"), \
                 mock.patch("verify_and_pack.check_py_compile", return_value=42), \
                 mock.patch("verify_and_pack.check_tests_and_coverage"), \
                 mock.patch("verify_and_pack.check_git_secrets"), \
                 mock.patch("verify_and_pack.check_static_tools", return_value={"ruff": True, "bandit": True}), \
                 mock.patch("verify_and_pack.check_servers") as m_cs, \
                 mock.patch("verify_and_pack.pack_and_verify_mac_app", return_value=app), \
                 mock.patch("verify_and_pack.run_e2e_packaged_app", return_value=True) as m_re2e, \
                 mock.patch("verify_and_pack.sys.platform", "darwin"):
                out_info = vap.run_all(tmp, skip_pack=False, pack_mode="pyinstaller")
                self.assertEqual(out_info["compiled"], 42)
                self.assertEqual(out_info["packed_app"], str(app))
                self.assertTrue(out_info["servers_checked"])
                self.assertTrue(out_info["e2e_ran"])
                m_cs.assert_called_once()
                m_re2e.assert_called_once()

            with mock.patch("verify_and_pack.run_all", return_value={
                "compiled": 10,
                "tools": {"ruff": True, "bandit": True},
                "servers_checked": True,
                "packed_app": None,
                "e2e_ran": False,
            }), suppress_output() as (out, _):
                self.assertEqual(vap.main(["--skip-pack", "--skip-server-check", "--skip-e2e"]), 0)
                self.assertIn("ALL GATES PASSED", out.getvalue())

            with mock.patch("verify_and_pack.run_all", side_effect=RuntimeError("nope")), \
                 suppress_output() as (_, err):
                self.assertEqual(vap.main(["--skip-pack"]), 1)
                self.assertIn("VERIFY & PACK FAILED", err.getvalue())


if __name__ == "__main__":
    unittest.main()
