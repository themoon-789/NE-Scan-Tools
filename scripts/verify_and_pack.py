#!/usr/bin/env python3
"""
NE_Scan — Canonical SE Verification & Repack Gate
===================================================
รันตรวจสอบครบทุกด่านและ repack macOS NE_Scan.app ในคำสั่งเดียว:
  1. bump_version.py --check
  2. pyproject.toml validation (tomllib)
  3. py_compile (-W error::SyntaxWarning) across main-all-os/, packaging/, scripts/
  4. Full unittest suite (QT_QPA_PLATFORM=offscreen, -W error::ResourceWarning)
  5. AST function coverage gate (verify_coverage.py — 100.0%)
  6. Git secret & sensitive-file guard
  7. ruff & bandit (when installed in current Python / PATH)
  8. Live DB & update server reachability check (ne_sources.py --check)
  9. Repack mac-os/NE_Scan.app + plutil -lint + --version + certifi CA + leak scan (macOS)
 10. Packaged app E2E suite (tests/e2e_packaged_app.py, when present and not skipped)

Usage:
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py --pack-mode pyinstaller
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py --skip-pack --skip-server-check --skip-e2e
"""

from __future__ import annotations

import argparse
import fnmatch
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "main-all-os"

pkg_common = sys.modules.get("ne_packaging_common")
if pkg_common is None:
    _common_spec = importlib.util.spec_from_file_location(
        "ne_packaging_common", str(REPO_ROOT / "packaging" / "common.py")
    )
    pkg_common = importlib.util.module_from_spec(_common_spec)
    sys.modules["ne_packaging_common"] = pkg_common
    _common_spec.loader.exec_module(pkg_common)

EXCLUDED_DIRS = {"tests", ".git", "__pycache__", ".venv", "venv", "NE_Scan.app", "build", "dist"}

SENSITIVE_FILE_RE = re.compile(
    r"(^|/)credential\.json$|(^|/)remoteServer\.json$|(^|/)devices_ip\.txt$|"
    r"(^|/)api_keys\.json$|"
    r"(^|/)deploy_commands\.txt$|(^|/)id_rsa$|(^|/)id_ed25519$|"
    r"\.(pem|log|key|state|p12|pfx|db|sqlite|sqlite-[a-z]+)$"
)
PRIVATE_KEY_RE = r"BEGIN (RSA|EC|OPENSSH|DSA|PRIVATE) KEY"

LEAK_EXACT_NAMES = {
    "credential.json",
    "remoteServer.json",
    "devices_ip.txt",
    "deploy_commands.txt",
    "oui_cache.json",
    "api_keys.json",
    "gui_server.state",
    "gui_launch.log",
    "monitor_baseline.json",
}
LEAK_GLOBS = ("*.pem", "*.key", "*.p12", "*.pfx", "*.db", "*.sqlite", "*.sqlite-*")


def collect_source_py_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """รวบรวมไฟล์ .py ทั้งหมดใน main-all-os/, packaging/, scripts/ (ยกเว้น tests/venv/build)"""
    found: list[Path] = []
    for sub in ("main-all-os", "packaging", "scripts"):
        base = repo_root / sub
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            for fname in sorted(filenames):
                if fname.endswith(".py"):
                    found.append(Path(dirpath) / fname)
    return found


def find_sensitive_files_in_bundle(app_path: Path) -> list[str]:
    """สแกนหาไฟล์อ่อนไหวที่อาจหลุดเข้าไปใน .app bundle (ยกเว้น certifi/cacert.pem)"""
    leaks: list[str] = []
    for dirpath, dirnames, filenames in os.walk(app_path):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fname in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, fname), app_path)
            norm_rel = rel.replace("\\", "/")
            if norm_rel == "certifi/cacert.pem" or norm_rel.endswith("/certifi/cacert.pem"):
                continue
            is_leak = fname in LEAK_EXACT_NAMES or any(fnmatch.fnmatch(fname, pat) for pat in LEAK_GLOBS)
            if is_leak:
                leaks.append(rel)
    return leaks


def _run(cmd: list[str], cwd: Path = REPO_ROOT, env: dict[str, str] | None = None, label: str = "") -> None:
    if label:
        print(f"▶ {label}")
    res = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        detail = (res.stdout + "\n" + res.stderr).strip()
        raise RuntimeError(f"{label or ' '.join(cmd)} failed (exit {res.returncode}):\n{detail}")


def _resolve_tool(name: str) -> str | None:
    venv_cand = Path(sys.executable).parent / name
    if venv_cand.is_file() and os.access(venv_cand, os.X_OK):
        return str(venv_cand)
    return shutil.which(name)


def check_version(repo_root: Path = REPO_ROOT) -> None:
    _run(
        [sys.executable, str(repo_root / "scripts" / "bump_version.py"), "--check"],
        cwd=repo_root,
        label="Version consistency (bump_version.py --check)",
    )


def check_pyproject(repo_root: Path = REPO_ROOT) -> dict:
    print("▶ Validate pyproject.toml")
    with open(repo_root / "pyproject.toml", "rb") as fh:
        return tomllib.load(fh)


def check_py_compile(repo_root: Path = REPO_ROOT) -> int:
    files = collect_source_py_files(repo_root)
    _run(
        [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *(str(p) for p in files)],
        cwd=repo_root,
        label=f"py_compile -W error::SyntaxWarning ({len(files)} files)",
    )
    return len(files)


def check_tests_and_coverage(repo_root: Path = REPO_ROOT) -> None:
    env = os.environ.copy()
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    core_dir = repo_root / "main-all-os"
    _run(
        [
            sys.executable,
            "-W",
            "error::ResourceWarning",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_*.py",
        ],
        cwd=core_dir,
        env=env,
        label="Unit tests (-W error::ResourceWarning)",
    )
    _run(
        [sys.executable, str(core_dir / "tests" / "verify_coverage.py")],
        cwd=core_dir,
        env=env,
        label="AST function coverage gate (100.0%)",
    )


def check_git_secrets(repo_root: Path = REPO_ROOT) -> None:
    print("▶ Git secret & sensitive-file guard")
    ls_res = subprocess.run(["git", "ls-files"], cwd=str(repo_root), capture_output=True, text=True)
    if ls_res.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {ls_res.stderr}")
    bad_files = [ln.strip() for ln in ls_res.stdout.splitlines() if SENSITIVE_FILE_RE.search(ln.strip())]
    if bad_files:
        raise RuntimeError(f"Sensitive files tracked in Git: {bad_files}")

    grep_res = subprocess.run(
        ["git", "grep", "-nE", PRIVATE_KEY_RE, "--", ":!.github/workflows/ci.yml", ":!scripts/verify_and_pack.py"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if grep_res.returncode == 0 and grep_res.stdout.strip():
        raise RuntimeError(f"Private key material detected:\n{grep_res.stdout.strip()}")


def check_static_tools(repo_root: Path = REPO_ROOT) -> dict[str, bool]:
    ran: dict[str, bool] = {"ruff": False, "bandit": False}
    ruff_bin = _resolve_tool("ruff")
    if ruff_bin:
        _run(
            [ruff_bin, "check", "main-all-os", "packaging", "scripts"],
            cwd=repo_root,
            label="Ruff static check",
        )
        ran["ruff"] = True
    bandit_bin = _resolve_tool("bandit")
    if bandit_bin:
        _run(
            [bandit_bin, "-c", "pyproject.toml", "-r", "main-all-os", "packaging", "scripts", "-ll", "-ii"],
            cwd=repo_root,
            label="Bandit SAST (-ll -ii)",
        )
        ran["bandit"] = True
    return ran


def check_servers(repo_root: Path = REPO_ROOT, allow_rate_limit: bool = True) -> None:
    cmd = [sys.executable, str(repo_root / "main-all-os" / "ne_sources.py"), "--check"]
    if allow_rate_limit:
        cmd.append("--allow-rate-limit")
    env = os.environ.copy()
    _run(cmd, cwd=repo_root, env=env, label="Live DB & update server check (ne_sources.py --check)")


def pack_and_verify_mac_app(repo_root: Path = REPO_ROOT, pack_mode: str = "auto") -> Path:
    stale_state = repo_root / "main-all-os" / "data" / "gui_server.state"
    if stale_state.is_file():
        stale_state.unlink()
    app_path = repo_root / "mac-os" / "NE_Scan.app"
    _run(
        [
            sys.executable,
            str(repo_root / "packaging" / "macos" / "build_mac_app.py"),
            "--mode",
            pack_mode,
        ],
        cwd=repo_root,
        label=f"Repack mac-os/NE_Scan.app (mode={pack_mode})",
    )
    plist_path = app_path / "Contents" / "Info.plist"
    _run(["plutil", "-lint", str(plist_path)], cwd=repo_root, label="Verify Info.plist (plutil -lint)")
    icon_path = app_path / "Contents" / "Resources" / "AppIcon.icns"
    if not icon_path.is_file():
        raise RuntimeError(f"Missing AppIcon.icns in {app_path}")
    if (app_path / "Contents" / "Frameworks").is_dir():
        certifi_ca = pkg_common.verify_bundled_certifi(str(app_path))
        print(f"   ✅ Bundled CA verified: {os.path.relpath(certifi_ca, app_path)}")
    exe_path = app_path / "Contents" / "MacOS" / "NE_Scan"
    _run([str(exe_path), "--version"], cwd=repo_root, label="Smoke test NE_Scan.app --version")
    leaks = find_sensitive_files_in_bundle(app_path)
    if leaks:
        raise RuntimeError(f"Sensitive files leaked into {app_path}: {leaks}")
    print(f"   ✅ Bundle clean: 0 leaked files ({app_path})")
    return app_path


def run_e2e_packaged_app(repo_root: Path = REPO_ROOT, app_path: Path | None = None) -> bool:
    e2e_script = repo_root / "main-all-os" / "tests" / "e2e_packaged_app.py"
    if not e2e_script.is_file():
        print(f"▶ E2E packaged app check skipped (not found: {e2e_script.name})")
        return False
    target_app = app_path or (repo_root / "mac-os" / "NE_Scan.app")
    env = os.environ.copy()
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    env["NE_SCAN_E2E_APP"] = str(target_app)
    _run(
        [sys.executable, str(e2e_script), "--app", str(target_app)],
        cwd=repo_root,
        env=env,
        label=f"E2E packaged app check ({target_app.name})",
    )
    return True


def run_all(
    repo_root: Path = REPO_ROOT,
    skip_pack: bool = False,
    pack_mode: str = "auto",
    skip_server_check: bool = False,
    skip_e2e: bool = False,
) -> dict:
    """รัน verification pipeline ทั้งหมดและคืนสรุปผล"""
    check_version(repo_root)
    check_pyproject(repo_root)
    compiled = check_py_compile(repo_root)
    check_tests_and_coverage(repo_root)
    check_git_secrets(repo_root)
    tools = check_static_tools(repo_root)
    servers_checked = False
    if not skip_server_check:
        check_servers(repo_root)
        servers_checked = True
    packed = None
    e2e_ran = False
    if not skip_pack and sys.platform == "darwin":
        app_path = pack_and_verify_mac_app(repo_root, pack_mode=pack_mode)
        packed = str(app_path)
        if not skip_e2e:
            e2e_ran = run_e2e_packaged_app(repo_root, app_path=app_path)
    return {
        "compiled": compiled,
        "tools": tools,
        "servers_checked": servers_checked,
        "packed_app": packed,
        "e2e_ran": e2e_ran,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NE_Scan SE verification & repack gate")
    parser.add_argument("--skip-pack", action="store_true", help="ข้ามการ repack mac-os/NE_Scan.app")
    parser.add_argument(
        "--pack-mode",
        choices=["auto", "pyinstaller", "wrapper"],
        default="auto",
        help="โหมดสร้าง macOS .app (default: auto)",
    )
    parser.add_argument(
        "--check-servers",
        action="store_false",
        dest="skip_server_check",
        help="รันตรวจสอบ server URLs (ค่าเริ่มต้น)",
    )
    parser.add_argument(
        "--skip-server-check",
        action="store_true",
        dest="skip_server_check",
        help="ข้ามการตรวจสอบ live DB & update servers",
    )
    parser.add_argument(
        "--e2e",
        action="store_false",
        dest="skip_e2e",
        help="รัน E2E test กับ macOS .app ที่ build แล้ว (ค่าเริ่มต้น)",
    )
    parser.add_argument(
        "--skip-e2e",
        action="store_true",
        dest="skip_e2e",
        help="ข้ามการรัน E2E test กับ packaged app",
    )
    parser.set_defaults(skip_server_check=False, skip_e2e=False)
    args = parser.parse_args(argv)
    try:
        summary = run_all(
            REPO_ROOT,
            skip_pack=args.skip_pack,
            pack_mode=args.pack_mode,
            skip_server_check=args.skip_server_check,
            skip_e2e=args.skip_e2e,
        )
    except Exception as exc:
        print(f"❌ VERIFY & PACK FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        f"✅ ALL GATES PASSED (compiled={summary['compiled']}, "
        f"ruff={summary['tools']['ruff']}, bandit={summary['tools']['bandit']}, "
        f"servers={summary['servers_checked']}, packed={summary['packed_app'] or 'skipped'}, "
        f"e2e={summary['e2e_ran']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
