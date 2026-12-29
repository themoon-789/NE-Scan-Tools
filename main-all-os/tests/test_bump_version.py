"""Mocked unit tests for scripts/bump_version.py (100% function coverage)."""

import sys
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import REPO_ROOT, suppress_output, temp_cwd

SCRIPTS_DIR = str(REPO_ROOT.parent / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import bump_version as bv  # noqa: E402


def _seed_fake_repo(root: Path, version="2.6.0", rb_tag="v2.6.0"):
    (root / "main-all-os" / "docs").mkdir(parents=True, exist_ok=True)
    (root / "mac-os").mkdir(parents=True, exist_ok=True)
    (root / "windows").mkdir(parents=True, exist_ok=True)
    (root / "packaging" / "homebrew").mkdir(parents=True, exist_ok=True)

    (root / "main-all-os" / "ne_version.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8"
    )
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "ne-scan-tools"\nversion = "{version}"\n\n[tool.mypy]\npython_version = "3.11"\n',
        encoding="utf-8",
    )
    (root / "main-all-os" / "network_mapper.py").write_text(
        f'try:\n    from ne_version import APP_VERSION\nexcept Exception:\n    APP_VERSION = "{version}"\n',
        encoding="utf-8",
    )
    (root / "windows" / "launch_windows.bat").write_text(
        f"echo   NE_Scan v{version} — All-OS Edition (Windows)\n", encoding="utf-8"
    )
    (root / "README.md").write_text(
        f"# NE_Scan — All-OS Network Security Toolkit (v{version})\n", encoding="utf-8"
    )
    (root / "main-all-os" / "README.md").write_text(
        f"# NE_Scan – All-OS Network Security Toolkit (v{version})\n", encoding="utf-8"
    )
    (root / "mac-os" / "README.md").write_text(
        f"# 🍎 NE_Scan สำหรับ macOS (v{version})\n", encoding="utf-8"
    )
    (root / "windows" / "README.md").write_text(
        f"# 🪟 NE_Scan สำหรับ Windows 10 / 11 (v{version})\n", encoding="utf-8"
    )
    (root / "main-all-os" / "docs" / "USER_GUIDE.md").write_text(
        f"# 📘 คู่มือการใช้งาน NE_Scan — All-OS Edition (v{version})\n", encoding="utf-8"
    )
    (root / "packaging" / "homebrew" / "ne-scan-tools.rb").write_text(
        f'  url "https://github.com/themoon-789/NE-Scan-Tools/archive/refs/tags/{rb_tag}.tar.gz"\n',
        encoding="utf-8",
    )


class TestBumpVersion(unittest.TestCase):
    def test_bump_and_check_beta_and_stable(self):
        with temp_cwd() as tmp:
            _seed_fake_repo(tmp, version="2.6.0", rb_tag="v2.6.0")
            self.assertEqual(bv.read_current_version(repo_root=str(tmp)), "2.6.0")
            self.assertTrue(bv.check_versions(repo_root=str(tmp))["ok"])

            # Bump to beta: pyproject gets PEP 440, Homebrew stays at v2.6.0
            res_beta = bv.bump_versions("v2.7.0-beta.2026123001", repo_root=str(tmp))
            self.assertEqual(res_beta["version"], "2.7.0-beta.2026123001")
            self.assertEqual(res_beta["pep440"], "2.7.0b2026123001")
            self.assertTrue(res_beta["is_beta"])
            self.assertIn('version = "2.7.0b2026123001"', (tmp / "pyproject.toml").read_text(encoding="utf-8"))
            self.assertIn("[BETA]", (tmp / "windows" / "launch_windows.bat").read_text(encoding="utf-8"))
            self.assertIn("tags/v2.6.0.tar.gz", (tmp / "packaging" / "homebrew" / "ne-scan-tools.rb").read_text(encoding="utf-8"))

            self.assertTrue(bv.check_versions("v2.7.0-beta.2026123001", repo_root=str(tmp))["ok"])
            fail_res = bv.check_versions("v2.7.0", repo_root=str(tmp))
            self.assertFalse(fail_res["ok"])
            self.assertGreaterEqual(len(fail_res["mismatches"]), 8)

            # Bump to stable: Homebrew gets updated to v2.7.0
            res_stable = bv.bump_versions("2.7.0", repo_root=str(tmp))
            self.assertFalse(res_stable["is_beta"])
            self.assertIn("tags/v2.7.0.tar.gz", (tmp / "packaging" / "homebrew" / "ne-scan-tools.rb").read_text(encoding="utf-8"))
            self.assertNotIn("[BETA]", (tmp / "windows" / "launch_windows.bat").read_text(encoding="utf-8"))
            self.assertTrue(bv.check_versions("2.7.0", repo_root=str(tmp))["ok"])

    def test_error_paths_and_cli_main(self):
        with temp_cwd() as tmp:
            with self.assertRaises(ValueError):
                bv.bump_versions("bad-ver", repo_root=str(tmp))
            with self.assertRaises(FileNotFoundError):
                bv.bump_versions("2.7.0", repo_root=str(tmp))

            _seed_fake_repo(tmp)
            # Corrupt ne_version.py for read_current_version & missing pattern checks
            (tmp / "main-all-os" / "ne_version.py").write_text("no version here\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bv.read_current_version(repo_root=str(tmp))
            with self.assertRaises(ValueError):
                bv.bump_versions("2.7.0", repo_root=str(tmp))

            _seed_fake_repo(tmp)
            # Beta formula mismatch check
            (tmp / "packaging" / "homebrew" / "ne-scan-tools.rb").write_text(
                '  url "https://github.com/themoon-789/NE-Scan-Tools/archive/refs/tags/v2.7.0-beta.2026123001.tar.gz"\n',
                encoding="utf-8",
            )
            chk = bv.check_versions("2.7.0-beta.2026123001", repo_root=str(tmp))
            self.assertFalse(chk["ok"])
            self.assertTrue(any("ne-scan-tools.rb" in m[0] for m in chk["mismatches"]))

            # Missing target file & missing marker during check
            (tmp / "packaging" / "homebrew" / "ne-scan-tools.rb").write_text("invalid\n", encoding="utf-8")
            (tmp / "README.md").unlink()
            (tmp / "windows" / "README.md").write_text("no header\n", encoding="utf-8")
            chk2 = bv.check_versions("2.6.0", repo_root=str(tmp))
            self.assertFalse(chk2["ok"])

            # Bad homebrew marker on stable bump
            _seed_fake_repo(tmp)
            (tmp / "packaging" / "homebrew" / "ne-scan-tools.rb").write_text("invalid\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                bv.bump_versions("2.7.0", repo_root=str(tmp))

        # CLI main against real REPO_ROOT (read-only checks) & mocked bump
        with suppress_output():
            self.assertEqual(bv.main(["--check"]), 0)
            self.assertEqual(bv.main(["--check", "v9.9.9"]), 1)
            self.assertEqual(bv.main(["--check", "invalid-tag"]), 1)
            with self.assertRaises(SystemExit):
                bv.main([])

        with mock.patch("bump_version.bump_versions", return_value={
            "version": "2.7.0-beta.2026123001",
            "pep440": "2.7.0b2026123001",
            "is_beta": True,
            "updated": ["a"],
            "skipped": ["b"],
        }), suppress_output():
            self.assertEqual(bv.main(["2.7.0-beta.2026123001"]), 0)

        with mock.patch("bump_version.bump_versions", side_effect=ValueError("bad")), suppress_output():
            self.assertEqual(bv.main(["bad"]), 1)


if __name__ == "__main__":
    unittest.main()
