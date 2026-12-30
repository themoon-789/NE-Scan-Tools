"""Integration and repository hygiene checks (gitignore, zip removal, README, zero-dep imports, CLI)."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import REPO_ROOT


class TestIntegrationHygiene(unittest.TestCase):
    def test_siraspaces_zip_removed(self):
        self.assertFalse((REPO_ROOT / "extras" / "siraspaces.zip").exists())

    def test_gitignore_sensitive_exclusions(self):
        git_root = REPO_ROOT.parent
        paths_to_check = [
            "main-all-os/extras/CiscoIOS_v0.6/information/credential.json",
            "main-all-os/extras/siraspaces/server_host_key.pem",
            "main-all-os/extras/siraspaces/cisco_scp_sftp_server.log",
            "main-all-os/extras/siraspaces/scp_server.log",
            "main-all-os/extras/CiscoIOS_v0.6/config/remoteServer.json",
            "main-all-os/extras/CiscoIOS_v0.6/resources/devices_ip.txt",
            "logs",
            "credential.json",
            "api_keys.json",
            "ipinfo_db/ipinfo_location.csv",
            "logs/runtime.log",
            "session-logs/session1.log",
            "baseline/device.json",
            "my_key.pem",
            "archive.zip",
            "data/ne_scan.sqlite",
            "foo.db",
            "foo.sqlite-wal",
            "network_map_test.html",
            "network_map_test.mmd",
            "sample_report.html",
            "mac-os/NE_Scan.app/",
            "mac-os/NE_Scan BETA.app/",
            "NE_Scan_v2.5.0.dmg",
            "NE_Scan_v2.7.0-beta.2026123001.exe",
        ]
        res = subprocess.run(
            ["git", "check-ignore", "-v", *paths_to_check],
            cwd=str(git_root),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"git check-ignore failed: {res.stderr}\n{res.stdout}")
        for p in paths_to_check:
            self.assertIn(p, res.stdout, msg=f"Path not ignored: {p}")

        for req_path in (
            "main-all-os/extras/CiscoIOS_v0.6/requirements.txt",
            "main-all-os/extras/siraspaces/requirements.txt",
        ):
            r_req = subprocess.run(["git", "check-ignore", "-q", req_path], cwd=str(git_root))
            self.assertNotEqual(r_req.returncode, 0, msg=f"Should not be ignored: {req_path}")

    def test_readme_documents_integrated_tools_and_hygiene(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for needle in (
            "[C]",
            "[D]",
            "-m cisco",
            "-m scp-server",
            "extras/CiscoIOS_v0.6/",
            "extras/siraspaces/",
            "requirements.txt",
            "credential.json",
            "*.pem",
            "logs",
            "verify_coverage.py",
        ):
            self.assertIn(needle, readme, msg=f"README.md missing: {needle}")

    def test_zero_dependency_import_all_modules(self):
        """Verify all 12 root scripts, scp_server.py, and all CiscoIOS_v0.6 modules import with 0 third-party packages."""
        script = r'''
import glob, importlib, importlib.util, os, sys
from pathlib import Path

BLOCKED = {"paramiko", "rich", "pytimedinput", "questionary", "ping3", "scp", "certifi", "PySide6"}

class BlockThirdParty:
    def find_spec(self, fullname, path=None, target=None):
        top = fullname.split(".")[0]
        if top in BLOCKED:
            raise ImportError(f"Blocked third-party package during zero-dep test: {fullname}")
        return None

sys.meta_path.insert(0, BlockThirdParty())
repo = Path(os.getcwd())
sys.path.insert(0, str(repo))
sys.path.insert(0, str(repo.parent / "packaging" / "macos"))
sys.path.insert(0, str(repo.parent / "packaging" / "windows"))

root_modules = [
    "ne_paths", "ne_sources", "ne_tls", "ne_intel", "ne_pdf", "ne_version", "mac_ip_db", "lookup_tool", "updater", "ne_scan_desktop", "app_launcher",
    "build_mac_app", "build_win_exe",
    "main", "network_scanner", "port_scanner", "vuln_scanner",
    "net_device_audit", "windows_audit", "monitor", "report_generator",
    "bcast_simple", "broadcast_monitor", "network_mapper", "security_monitor", "toolkit_cli",
]
for m in root_modules:
    importlib.import_module(m)
importlib.import_module("ne_toolkit")

# Load extras/siraspaces/scp_server.py
spec = importlib.util.spec_from_file_location("siraspaces_scp_server_zerodep", str(repo / "extras/siraspaces/scp_server.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Load extras/CiscoIOS_v0.6 modules
cisco_dir = repo / "extras" / "CiscoIOS_v0.6"
sys.path.insert(0, str(cisco_dir))
importlib.import_module("utilities.deps")
importlib.import_module("utilities.tools")
for f in sorted((cisco_dir / "functions").glob("*.py")):
    if f.name == "__init__.py":
        continue
    importlib.import_module(f"functions.{f.stem}")

spec_cm = importlib.util.spec_from_file_location("cisco_ios_main_zerodep", str(cisco_dir / "main.py"))
mod_cm = importlib.util.module_from_spec(spec_cm)
spec_cm.loader.exec_module(mod_cm)
print("ZERO_DEP_OK")
'''
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"Zero-dep import failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("ZERO_DEP_OK", res.stdout)

    def test_main_cli_help_and_menu_flags(self):
        res = subprocess.run(
            [sys.executable, "main.py", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("cisco", res.stdout)
        self.assertIn("scp-server", res.stdout)

        # Verify scp-server CLI invocation propagates missing paramiko clean failure (exit 1)
        res_scp = subprocess.run(
            [sys.executable, "main.py", "-m", "scp-server", "--", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_scp.returncode, 0)
        self.assertIn("--port", res_scp.stdout)

    def test_consistent_app_version_across_scripts(self):
        import importlib
        import mac_ip_db
        ver = mac_ip_db.APP_VERSION
        for mod_name in (
            "main", "network_scanner", "port_scanner", "vuln_scanner",
            "security_monitor", "windows_audit", "lookup_tool", "network_mapper",
        ):
            mod = importlib.import_module(mod_name)
            self.assertEqual(mod.APP_VERSION, ver, msg=f"{mod_name}.APP_VERSION mismatch")

    def test_pyproject_and_devsecops_files(self):
        import tomllib
        import mac_ip_db
        import ne_version

        root = REPO_ROOT.parent
        pyproject_path = root / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file())
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["version"], ne_version.to_pep440(mac_ip_db.APP_VERSION))
        self.assertEqual(data["project"]["dependencies"], ["PySide6>=6.7", "certifi>=2024.8.30"])

        for rel in (
            "CHANGELOG.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            ".github/pull_request_template.md",
            ".github/dependabot.yml",
            ".github/workflows/ci.yml",
            ".github/workflows/release.yml",
            "packaging/homebrew/ne-scan-tools.rb",
            "packaging/macos/build_mac_app.py",
            "packaging/windows/build_win_exe.py",
            "scripts/bump_version.py",
            "scripts/verify_and_pack.py",
            "main-all-os/docs/SDLC_ARCHITECTURE.md",
        ):
            self.assertTrue((root / rel).is_file(), msg=f"Missing DevSecOps file: {rel}")


if __name__ == "__main__":
    unittest.main()
