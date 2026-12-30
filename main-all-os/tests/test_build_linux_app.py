"""Mocked unit tests for packaging/common.py and packaging/linux/build_linux_app.py (100% AST coverage)."""

import importlib.util
import os
from pathlib import Path
import sys
import tarfile
import types
import unittest
from unittest import mock

from tests.helpers import FakeCompletedProcess, REPO_ROOT, suppress_output, temp_cwd

LINUX_BUILDER_DIR = str(REPO_ROOT.parent / "packaging" / "linux")
if LINUX_BUILDER_DIR not in sys.path:
    sys.path.insert(0, LINUX_BUILDER_DIR)

import build_linux_app as bla  # noqa: E402

pkg_common = bla.pkg_common


class TestPackagingCommonAndLinux(unittest.TestCase):
    def test_packaging_common_discovery_staging_flags_and_certifi(self):
        with temp_cwd() as tmp:
            # Dynamic discovery of ne_desktop/*.py (including e.g. e2e_probe.py)
            desk = tmp / "core" / "ne_desktop"
            desk.mkdir(parents=True)
            (desk / "__init__.py").write_text("", encoding="utf-8")
            (desk / "_private.py").write_text("", encoding="utf-8")
            (desk / "e2e_probe.py").write_text("", encoding="utf-8")
            mods = pkg_common.discover_desktop_submodules(str(tmp / "core"))
            self.assertIn("ne_desktop.main_window", mods)
            self.assertIn("ne_desktop.e2e_probe", mods)
            self.assertNotIn("ne_desktop._private", mods)

            # Staging payload filters secrets
            src = tmp / "src"
            src.mkdir()
            for fn in ("app_launcher.py", "ne_tls.py", "ne_sources.py", "README.md", "LICENSE"):
                (src / fn).write_text("ok\n", encoding="utf-8")
            (src / "data").mkdir()
            (src / "data" / "credential.json").write_text("secret", encoding="utf-8")
            (src / "data" / "ok.txt").write_text("ok", encoding="utf-8")
            stage = str(tmp / "stage")
            pkg_common.stage_clean_payload(str(src), stage)
            pkg_common.stage_clean_payload(str(src), stage)
            self.assertTrue(os.path.isfile(os.path.join(stage, "ne_tls.py")))
            self.assertTrue(os.path.isfile(os.path.join(stage, "ne_sources.py")))
            self.assertFalse(os.path.exists(os.path.join(stage, "data", "credential.json")))

            # pyinstaller_common_flags with and without certifi
            with mock.patch("ne_packaging_common.importlib.util.find_spec", return_value=object()):
                flags_with = pkg_common.pyinstaller_common_flags(stage, main_dir=str(tmp / "core"))
                self.assertIn("certifi", flags_with)
                self.assertIn("--collect-data", flags_with)
                self.assertIn("ne_desktop.e2e_probe", flags_with)
            with mock.patch("ne_packaging_common.importlib.util.find_spec", return_value=None):
                flags_without = pkg_common.pyinstaller_common_flags(stage)
                self.assertNotIn("--collect-data", flags_without)

            # find_bundled_certifi & verify_bundled_certifi: empty/missing/dir/file
            self.assertIsNone(pkg_common.find_bundled_certifi(""))
            self.assertIsNone(pkg_common.find_bundled_certifi(str(tmp / "missing")))
            bundle = tmp / "bundle"
            bundle.mkdir()
            with self.assertRaises(RuntimeError):
                pkg_common.verify_bundled_certifi(str(bundle))
            cert_dir = bundle / "_internal" / "certifi"
            cert_dir.mkdir(parents=True)
            (cert_dir / "cacert.pem").write_text("", encoding="utf-8")
            self.assertIsNone(pkg_common.find_bundled_certifi(str(bundle)))
            (cert_dir / "cacert.pem").write_text("PEMDATA", encoding="utf-8")
            found = pkg_common.verify_bundled_certifi(str(bundle))
            self.assertTrue(found.endswith("cacert.pem"))

            # Onefile CArchiveReader path
            fake_exe = tmp / "NE_Scan.exe"
            fake_exe.write_bytes(b"MZ")

            class FakeReader:
                def __init__(self, _path):
                    self.toc = {"certifi\\cacert.pem": (0, 10, 10, 0, "x")}

            fake_readers = types.ModuleType("PyInstaller.archive.readers")
            fake_readers.CArchiveReader = FakeReader
            fake_arch = types.ModuleType("PyInstaller.archive")
            fake_arch.readers = fake_readers
            fake_pyi = types.ModuleType("PyInstaller")
            fake_pyi.archive = fake_arch
            with mock.patch.dict(
                sys.modules,
                {
                    "PyInstaller": fake_pyi,
                    "PyInstaller.archive": fake_arch,
                    "PyInstaller.archive.readers": fake_readers,
                },
            ):
                self.assertEqual(pkg_common.find_bundled_certifi(str(fake_exe)), "certifi/cacert.pem")

            class BoomReader:
                def __init__(self, _path):
                    raise OSError("bad archive")

            fake_readers.CArchiveReader = BoomReader
            with mock.patch.dict(
                sys.modules,
                {
                    "PyInstaller": fake_pyi,
                    "PyInstaller.archive": fake_arch,
                    "PyInstaller.archive.readers": fake_readers,
                },
            ):
                self.assertIsNone(pkg_common.find_bundled_certifi(str(fake_exe)))

    def test_build_linux_app_helpers_and_main(self):
        with temp_cwd() as tmp:
            png = str(tmp / "icon.png")
            self.assertEqual(bla._generate_png_icon(png, size=16), png)
            self.assertTrue(os.path.isfile(png))

            desktop = str(tmp / "sub" / "ne-scan.desktop")
            bla.create_desktop_entry(desktop, version="2.7.0-beta.2026123002")
            txt = Path(desktop).read_text(encoding="utf-8")
            self.assertIn("Name=NE_Scan BETA", txt)
            self.assertIn("Exec=NE_Scan", txt)

            cmd = bla.build_pyinstaller_linux_command(
                str(tmp), str(tmp / "dist"), str(tmp / "work"), str(tmp / "spec"), icon_path=png
            )
            self.assertIn("--onedir", cmd)
            self.assertIn("--windowed", cmd)
            self.assertIn("--icon", cmd)
            self.assertIn("ne_tls", cmd)
            self.assertIn("ne_sources", cmd)

            # verify_linux_binary checks
            with self.assertRaises(RuntimeError):
                bla.verify_linux_binary(str(tmp / "missing_bin"))
            fake_bin = tmp / "NE_Scan"
            fake_bin.write_bytes(b"elf")
            with mock.patch("build_linux_app.subprocess.run", return_value=FakeCompletedProcess(0, "NE_Scan 2.7.0", "")):
                self.assertEqual(bla.verify_linux_binary(str(fake_bin)), "NE_Scan 2.7.0")
            with mock.patch("build_linux_app.subprocess.run", return_value=FakeCompletedProcess(1, "", "err")):
                with self.assertRaises(RuntimeError):
                    bla.verify_linux_binary(str(fake_bin))

            # create_linux_tarball
            bdir = tmp / "NE_Scan-linux"
            bdir.mkdir()
            (bdir / "NE_Scan").write_bytes(b"bin")
            tar_path = str(tmp / "out" / "NE_Scan.tar.gz")
            bla.create_linux_tarball(str(bdir), tar_path)
            bla.create_linux_tarball(str(bdir), tar_path)
            with tarfile.open(tar_path, "r:gz") as tf:
                self.assertIn("NE_Scan-linux/NE_Scan", tf.getnames())

            # build_linux_app missing PyInstaller
            with mock.patch("build_linux_app.importlib.util.find_spec", return_value=None):
                with self.assertRaises(RuntimeError):
                    bla.build_linux_app(core_dir=str(REPO_ROOT), dist_dir=str(tmp))

            # Full mocked build_linux_app (including pre-existing target dir + version check)
            out_dist = tmp / "dist_out"
            pre_dir = out_dist / "NE_Scan-linux"
            pre_dir.mkdir(parents=True)

            def fake_pyi_run(cmd_arg, **kw):
                if "-m" in cmd_arg and "PyInstaller" in cmd_arg:
                    d_idx = cmd_arg.index("--distpath") + 1
                    built = Path(cmd_arg[d_idx]) / "NE_Scan"
                    (built / "_internal" / "certifi").mkdir(parents=True, exist_ok=True)
                    (built / "NE_Scan").write_bytes(b"elf")
                    (built / "_internal" / "certifi" / "cacert.pem").write_text("PEM", encoding="utf-8")
                    return FakeCompletedProcess(0)
                return FakeCompletedProcess(0, "NE_Scan 2.7.0", "")

            def fake_png(p, size=256):
                Path(p).write_bytes(b"png")
                return p

            with mock.patch("build_linux_app.importlib.util.find_spec", return_value=object()), \
                 mock.patch("build_linux_app._generate_png_icon", side_effect=fake_png), \
                 mock.patch("build_linux_app.subprocess.run", side_effect=fake_pyi_run):
                info = bla.build_linux_app(
                    core_dir=str(REPO_ROOT),
                    dist_dir=str(out_dist),
                    include_icon=True,
                    version="2.7.0",
                    create_archive=True,
                    run_version_check=True,
                )
                self.assertTrue(os.path.isfile(info["tar_path"]))
                self.assertTrue(info["certifi_ca"].endswith("cacert.pem"))

            # main() success and failure
            with mock.patch("build_linux_app.build_linux_app", return_value={
                "bundle_dir": str(bdir),
                "tar_path": tar_path,
                "app_name": "NE_Scan",
                "version": "2.7.0",
            }), suppress_output() as (out, _):
                self.assertEqual(bla.main(["--dist", str(tmp), "--no-icon", "--no-tar"]), 0)
                self.assertIn("Built Linux app", out.getvalue())

            with mock.patch("build_linux_app.build_linux_app", side_effect=RuntimeError("boom")), \
                 suppress_output() as (_, err):
                self.assertEqual(bla.main([]), 1)
                self.assertIn("Linux app build failed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
