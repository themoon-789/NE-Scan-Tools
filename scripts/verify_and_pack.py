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
  8. Repack mac-os/NE_Scan.app + plutil -lint + --version + sensitive-file leak scan (macOS)

Usage:
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py --pack-mode pyinstaller
    QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py --skip-pack
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "main-all-os"
EXCLUDED_DIRS = {"tests", ".git", "__pycache__", ".venv", "venv", "NE_Scan.app", "build", "dist"}

SENSITIVE_FILE_RE = re.compile(
    r"(^|/)credential\.json$|(^|/)remoteServer\.json$|(^|/)devices_ip\.txt$|"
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
    """สแกนหาไฟล์อ่อนไหวที่อาจหลุดเข้าไปใน .app bundle"""
    leaks: list[str] = []
    for dirpath, dirnames, filenames in os.walk(app_path):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fname in sorted(filenames):
            is_leak = fname in LEAK_EXACT_NAMES or any(fnmatch.fnmatch(fname, pat) for pat in LEAK_GLOBS)
            if is_leak:
                rel = os.path.relpath(os.path.join(dirpath, fname), app_path)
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
    exe_path = app_path / "Contents" / "MacOS" / "NE_Scan"
    _run([str(exe_path), "--version"], cwd=repo_root, label="Smoke test NE_Scan.app --version")
    leaks = find_sensitive_files_in_bundle(app_path)
    if leaks:
        raise RuntimeError(f"Sensitive files leaked into {app_path}: {leaks}")
    print(f"   ✅ Bundle clean: 0 leaked files ({app_path})")
    return app_path


def run_all(repo_root: Path = REPO_ROOT, skip_pack: bool = False, pack_mode: str = "auto") -> dict:
    """รัน verification pipeline ทั้งหมดและคืนสรุปผล"""
    check_version(repo_root)
    check_pyproject(repo_root)
    compiled = check_py_compile(repo_root)
    check_tests_and_coverage(repo_root)
    check_git_secrets(repo_root)
    tools = check_static_tools(repo_root)
    packed = None
    if not skip_pack and sys.platform == "darwin":
        packed = str(pack_and_verify_mac_app(repo_root, pack_mode=pack_mode))
    return {"compiled": compiled, "tools": tools, "packed_app": packed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NE_Scan SE verification & repack gate")
    parser.add_argument("--skip-pack", action="store_true", help="ข้ามการ repack mac-os/NE_Scan.app")
    parser.add_argument(
        "--pack-mode",
        choices=["auto", "pyinstaller", "wrapper"],
        default="auto",
        help="โหมดสร้าง macOS .app (default: auto)",
    )
    args = parser.parse_args(argv)
    try:
        summary = run_all(REPO_ROOT, skip_pack=args.skip_pack, pack_mode=args.pack_mode)
    except Exception as exc:
        print(f"❌ VERIFY & PACK FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        f"✅ ALL GATES PASSED (compiled={summary['compiled']}, "
        f"ruff={summary['tools']['ruff']}, bandit={summary['tools']['bandit']}, "
        f"packed={summary['packed_app'] or 'skipped'})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
