#!/usr/bin/env python3
"""
NE_Scan — Linux Standalone Bundle Builder (PyInstaller --onedir --windowed)
===========================================================================
Creates `dist/NE_Scan-linux/` containing:
  - `NE_Scan` executable + `_internal/` (including bundled `certifi/cacert.pem`)
  - `ne-scan.desktop` desktop entry
  - `AppIcon.png` Infinity (∞) icon
and archives `dist/NE_Scan_v<version>-linux-x86_64.tar.gz`.

Usage:
    python3 packaging/linux/build_linux_app.py
    python3 packaging/linux/build_linux_app.py --dist dist
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(THIS_DIR, "..", ".."))
DEFAULT_CORE_DIR = os.path.join(REPO_ROOT, "main-all-os")
DEFAULT_DIST_DIR = os.path.join(REPO_ROOT, "dist")
MAC_BUILDER_PATH = os.path.join(REPO_ROOT, "packaging", "macos", "build_mac_app.py")

if DEFAULT_CORE_DIR not in sys.path:
    sys.path.insert(0, DEFAULT_CORE_DIR)

import ne_version  # noqa: E402

pkg_common = sys.modules.get("ne_packaging_common")
if pkg_common is None:
    _common_spec = importlib.util.spec_from_file_location(
        "ne_packaging_common", os.path.join(REPO_ROOT, "packaging", "common.py")
    )
    pkg_common = importlib.util.module_from_spec(_common_spec)
    sys.modules["ne_packaging_common"] = pkg_common
    _common_spec.loader.exec_module(pkg_common)


def _generate_png_icon(png_path: str, size: int = 256) -> str:
    """Reuse the pure-Python Infinity icon generator from build_mac_app.py."""
    spec = importlib.util.spec_from_file_location("ne_mac_builder_icon", MAC_BUILDER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_icon_png(png_path, size=size)


def create_desktop_entry(desktop_path: str, version: str | None = None) -> str:
    """Write a standard XDG `ne-scan.desktop` launcher file."""
    semver = ne_version.normalize_version(version or ne_version.__version__)
    app_name = ne_version.display_app_name(semver)
    content = (
        "[Desktop Entry]\n"
        f"Name={app_name}\n"
        "Comment=All-OS Network Security Toolkit\n"
        "Exec=NE_Scan\n"
        "Icon=AppIcon.png\n"
        "Terminal=false\n"
        "Type=Application\n"
        "Categories=Network;Security;Utility;\n"
    )
    parent = os.path.dirname(desktop_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(desktop_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return desktop_path


def build_pyinstaller_linux_command(
    stage_dir: str,
    dist_dir: str,
    work_dir: str,
    spec_dir: str,
    icon_path: str | None = None,
) -> list[str]:
    """Construct the PyInstaller CLI invocation for a Linux --onedir --windowed bundle."""
    entrypoint = os.path.join(stage_dir, "app_launcher.py")
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name",
        "NE_Scan",
        "--distpath",
        dist_dir,
        "--workpath",
        work_dir,
        "--specpath",
        spec_dir,
    ]
    if icon_path:
        cmd.extend(["--icon", icon_path])

    cmd.extend(pkg_common.pyinstaller_common_flags(stage_dir))
    cmd.append(entrypoint)
    return cmd


def create_linux_tarball(bundle_dir: str, tar_path: str) -> str:
    """Archive `bundle_dir` (`NE_Scan-linux`) into a `.tar.gz` release tarball."""
    parent = os.path.dirname(tar_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.exists(tar_path):
        os.remove(tar_path)
    arc_root = os.path.basename(os.path.abspath(bundle_dir))
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(bundle_dir, arcname=arc_root)
    return tar_path


def verify_linux_binary(exe_path: str) -> str:
    """Verify the built Linux `NE_Scan` executable responds cleanly to `--version`."""
    if not os.path.isfile(exe_path):
        raise RuntimeError(f"Missing Linux executable: {exe_path}")
    res = subprocess.run([exe_path, "--version"], capture_output=True, text=True)
    if res.returncode != 0:
        detail = (res.stdout + "\n" + res.stderr).strip()
        raise RuntimeError(f"NE_Scan --version failed (exit {res.returncode}): {detail}")
    return res.stdout.strip()


def build_linux_app(
    core_dir: str | None = None,
    dist_dir: str | None = None,
    include_icon: bool = True,
    version: str | None = None,
    create_archive: bool = True,
    run_version_check: bool | None = None,
) -> dict[str, str | None]:
    """Build standalone Linux `NE_Scan-linux` bundle and `.tar.gz` archive."""
    if importlib.util.find_spec("PyInstaller") is None:
        raise RuntimeError(
            "PyInstaller is not installed. Run: python3 -m pip install pyinstaller"
        )

    src_root = os.path.abspath(core_dir or DEFAULT_CORE_DIR)
    out_dist = os.path.abspath(dist_dir or DEFAULT_DIST_DIR)
    os.makedirs(out_dist, exist_ok=True)
    semver = ne_version.normalize_version(version or ne_version.__version__)

    linux_dir = os.path.join(out_dist, "NE_Scan-linux")
    if os.path.exists(linux_dir):
        shutil.rmtree(linux_dir)

    with tempfile.TemporaryDirectory() as tmp:
        stage_dir = os.path.join(tmp, "stage")
        tmp_dist = os.path.join(tmp, "dist")
        work_dir = os.path.join(tmp, "work")
        spec_dir = os.path.join(tmp, "spec")
        pkg_common.stage_clean_payload(src_root, stage_dir)

        png_tmp = None
        if include_icon:
            png_tmp = _generate_png_icon(os.path.join(tmp, "AppIcon.png"), size=256)

        cmd = build_pyinstaller_linux_command(
            stage_dir=stage_dir,
            dist_dir=tmp_dist,
            work_dir=work_dir,
            spec_dir=spec_dir,
            icon_path=png_tmp,
        )
        subprocess.run(cmd, check=True)

        built_dir = os.path.join(tmp_dist, "NE_Scan")
        shutil.copytree(built_dir, linux_dir, symlinks=True)

        icon_dest = None
        if png_tmp and os.path.isfile(png_tmp):
            icon_dest = os.path.join(linux_dir, "AppIcon.png")
            shutil.copy2(png_tmp, icon_dest)

    desktop_path = create_desktop_entry(
        os.path.join(linux_dir, "ne-scan.desktop"),
        version=semver,
    )
    certifi_ca = pkg_common.verify_bundled_certifi(linux_dir)
    exe_path = os.path.join(linux_dir, "NE_Scan")

    should_check = sys.platform.startswith("linux") if run_version_check is None else run_version_check
    if should_check:
        verify_linux_binary(exe_path)

    tar_path = None
    if create_archive:
        tar_path = create_linux_tarball(
            linux_dir,
            os.path.join(out_dist, f"NE_Scan_v{semver}-linux-x86_64.tar.gz"),
        )

    return {
        "bundle_dir": linux_dir,
        "exe_path": exe_path,
        "tar_path": tar_path,
        "desktop_file": desktop_path,
        "icon_path": icon_dest,
        "certifi_ca": certifi_ca,
        "app_name": ne_version.display_app_name(semver),
        "version": semver,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build standalone Linux NE_Scan bundle (--onedir --windowed) via PyInstaller"
    )
    parser.add_argument(
        "--dist",
        default=DEFAULT_DIST_DIR,
        help="Output directory for NE_Scan-linux and .tar.gz (default: dist/)",
    )
    parser.add_argument("--no-icon", action="store_true", help="Skip generating AppIcon.png")
    parser.add_argument("--no-tar", action="store_true", help="Skip creating .tar.gz archive")
    args = parser.parse_args(argv)

    try:
        info = build_linux_app(
            core_dir=DEFAULT_CORE_DIR,
            dist_dir=args.dist,
            include_icon=not args.no_icon,
            create_archive=not args.no_tar,
        )
    except Exception as exc:
        print(f"❌ Linux app build failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"Built Linux app: {info['bundle_dir']} "
        f"(tar={info['tar_path'] or 'skipped'}, {info['app_name']} v{info['version']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
