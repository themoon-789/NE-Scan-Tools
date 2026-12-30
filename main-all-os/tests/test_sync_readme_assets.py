"""Unit tests for scripts/sync_readme_assets.py (100% AST function coverage)."""

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from tests.helpers import REPO_ROOT, suppress_output, temp_cwd  # noqa: E402

PROJECT_ROOT = REPO_ROOT.parent
SCRIPTS_DIR = str(PROJECT_ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import sync_readme_assets as sra  # noqa: E402


def _make_png(path: Path, width: int, height: int) -> None:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    path.write_bytes(sra.PNG_MAGIC + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\x00\x00\x00\x00")


class TestSyncReadmeAssets(unittest.TestCase):
    def test_zero_dep_import_without_pyside6(self):
        script = r'''
import sys
class BlockPySide6:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] == "PySide6":
            raise ImportError("PySide6 blocked")
        return None
sys.meta_path.insert(0, BlockPySide6())
sys.path.insert(0, "scripts")
import sync_readme_assets as sra
m = sra.extract_live_metrics()
assert m["oui_count"] > 0 and m["test_count"] > 0
print("NO_PYSIDE6_OK")
'''
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("NO_PYSIDE6_OK", res.stdout)

    def test_extract_metrics_and_svg_builders(self):
        metrics = sra.extract_live_metrics(PROJECT_ROOT)
        self.assertEqual(metrics["core_deps"], 0)
        self.assertGreaterEqual(metrics["oui_count"], 2070)
        self.assertGreaterEqual(metrics["ports_count"], 415)
        self.assertGreaterEqual(metrics["cve_count"], 31)
        self.assertGreaterEqual(metrics["mib_oids"], 318)
        self.assertGreaterEqual(metrics["source_endpoints"], 17)
        self.assertGreaterEqual(metrics["test_count"], 185)

        with temp_cwd() as tmp:
            self.assertEqual(sra._count_ast_tests(tmp / "missing_tests"), 0)

        for theme in ("dark", "light"):
            svg_desktop = sra.build_numbers_svg(metrics, theme=theme, phone=False)
            svg_phone = sra.build_numbers_svg(metrics, theme=theme, phone=True)
            svg_sec = sra.build_security_svg(theme)
            self.assertIn('viewBox="0 0 1280 310"', svg_desktop)
            self.assertIn('viewBox="0 0 680 560"', svg_phone)
            self.assertIn(f"{metrics['oui_count']:,}", svg_desktop)
            self.assertIn(f"{metrics['test_count']} tests", svg_phone)
            self.assertIn("In-Process &amp; Strict TLS", svg_sec)
            self.assertIn("Zero open HTTP ports", svg_sec)
            self.assertNotIn("Loopback &amp; CSRF", svg_sec)

        with self.assertRaises(ValueError):
            sra.build_numbers_svg(metrics, theme="sepia")

    def test_render_readme_idempotent_and_demo_datasets(self):
        metrics = sra.extract_live_metrics(PROJECT_ROOT)
        sample = (
            "# NE_Scan — All-OS Network Security Toolkit (v2.7.2)\n"
            '<img src="docs/pictures/numbers-light.svg" width="100%" alt="old">\n'
            '<img src="docs/pictures/security-light.svg" width="100%" alt="old">\n'
            "<!-- NE_SCAN_METRICS:START -->\nold\n<!-- NE_SCAN_METRICS:END -->\n"
            "OUI: <!-- metric:oui_count -->0<!-- /metric:oui_count --> "
            "Unknown: <!-- metric:unknown_key -->stay<!-- /metric:unknown_key -->\n"
        )
        once = sra.render_readme_content(sample, metrics)
        twice = sra.render_readme_content(once, metrics)
        self.assertEqual(once, twice)
        self.assertIn(f"{metrics['oui_count']:,} OUI prefixes", once)
        self.assertIn("In-Process and Strict TLS", once)
        self.assertIn(f"<!-- metric:oui_count -->{metrics['oui_count']:,}<!-- /metric:oui_count -->", once)
        self.assertIn("<!-- metric:unknown_key -->stay<!-- /metric:unknown_key -->", once)
        self.assertEqual(sra._format_metric_token("missing_key", metrics), "")

        demo = sra.build_demo_datasets(metrics)
        self.assertEqual(demo["system_status"]["local_ip"], "192.0.2.10")
        self.assertEqual(demo["lookup_result"]["data"]["ip"], "203.0.113.42")
        self.assertEqual(demo["topology_payload"]["topo"]["meta"]["network_name"], "Demo-Core-LAN")
        self.assertEqual(len(demo["port_scan"]["results"]), 6)

    def test_capture_screenshots_and_sync_assets_modes(self):
        metrics = sra.extract_live_metrics(PROJECT_ROOT)
        with temp_cwd() as tmp:
            pics = tmp / "docs" / "pictures"
            pics.mkdir(parents=True)
            shutil.copy2(PROJECT_ROOT / "README.md", tmp / "README.md")

            # Capture dark theme into isolated temp directory & verify scaling fallback branch too
            real_capture = sra.capture_desktop_screenshots(pics, metrics, themes=("dark",))
            self.assertEqual(len(real_capture), 4)
            for p in real_capture:
                self.assertEqual(sra._read_png_dimensions(p), sra.EXPECTED_PNG_SIZE)

            # Exercise non-1280x820 resize branch by mocking expected size temporarily
            with mock.patch.object(sra, "EXPECTED_PNG_SIZE", (640, 410)):
                scaled = sra.capture_desktop_screenshots(tmp / "scaled", metrics, themes=("light",))
                self.assertEqual(len(scaled), 4)
                self.assertEqual(sra._read_png_dimensions(scaled[0]), (640, 410))

            # Seed light PNGs so sync_assets(..., check_only=True) passes after sync
            for screen in sra.DESKTOP_SCREENS:
                _make_png(pics / f"desktop-{screen}-light.png", *sra.EXPECTED_PNG_SIZE)

            res_sync = sra.sync_assets(tmp, check_only=False, skip_screenshots=True)
            self.assertTrue(res_sync["ok"])
            res_chk = sra.sync_assets(tmp, check_only=True, skip_screenshots=False)
            self.assertEqual(res_chk["screenshots_checked"], 8)

            # Cover all error branches in check_only mode
            bad_png = pics / "desktop-dashboard-light.png"
            _make_png(bad_png, 800, 600)
            with self.assertRaises(RuntimeError):
                sra.sync_assets(tmp, check_only=True, skip_screenshots=False)

            bad_png.write_bytes(b"not-a-png")
            with self.assertRaises(RuntimeError):
                sra.sync_assets(tmp, check_only=True, skip_screenshots=False)

            bad_png.unlink()
            (pics / "numbers-dark.svg").unlink()
            (pics / "numbers-light.svg").write_text("bad 192.168.1.50", encoding="utf-8")
            (tmp / "README.md").write_text(
                "drifted /Users/someone/secret <!-- metric:oui_count -->0<!-- /metric:oui_count -->",
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as ctx:
                sra.sync_assets(tmp, check_only=True, skip_screenshots=False)
            err_txt = str(ctx.exception)
            self.assertIn("Missing SVG", err_txt)
            self.assertIn("Out-of-date SVG", err_txt)
            self.assertIn("README.md is out of sync", err_txt)
            self.assertIn("forbidden pattern", err_txt)
            self.assertIn("Missing screenshot", err_txt)

    def test_cli_main_entrypoint(self):
        with suppress_output():
            self.assertEqual(sra.main(["--check", "--skip-screenshots"]), 0)
            with temp_cwd() as tmp:
                with mock.patch.object(
                    sra,
                    "capture_desktop_screenshots",
                    return_value=[tmp / "desktop-dashboard-dark.png"],
                ) as m_cap:
                    self.assertEqual(sra.main(["--out-dir", str(tmp)]), 0)
                    m_cap.assert_called_once()
            with mock.patch.object(
                sra,
                "sync_assets",
                return_value={"ok": True, "mode": "sync", "metrics": sra.extract_live_metrics(PROJECT_ROOT), "written_files": ["a"], "screenshots": []},
            ):
                self.assertEqual(sra.main(["--skip-screenshots"]), 0)
            with mock.patch.object(sra, "sync_assets", side_effect=RuntimeError("boom")):
                self.assertEqual(sra.main(["--check"]), 1)


if __name__ == "__main__":
    unittest.main()
