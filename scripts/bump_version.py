#!/usr/bin/env python3
"""
NE_Scan — Unified Version Bumper & CI Consistency Checker
==========================================================
Updates all version references across the repository in a single command,
translating SemVer beta strings (`2.7.0-beta.2026123001`) into PEP 440
(`2.7.0b2026123001`) for `pyproject.toml` and skipping Homebrew formula updates
on beta releases.

Usage:
    python3 scripts/bump_version.py 2.7.0-beta.2026123001
    python3 scripts/bump_version.py v2.7.0
    python3 scripts/bump_version.py --check v2.7.0-beta.2026123001
    python3 scripts/bump_version.py --check
"""

import argparse
import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_DIR = os.path.join(REPO_ROOT, "main-all-os")
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import ne_version  # noqa: E402

HOMEBREW_REL_PATH = "packaging/homebrew/ne-scan-tools.rb"
HOMEBREW_TAG_RE = re.compile(
    r'(url\s+"https://github\.com/themoon-789/NE-Scan-Tools/archive/refs/tags/)(v[^"]+)(\.tar\.gz")'
)
PYPROJECT_VER_RE = re.compile(r'(?m)^(\[project\][\s\S]*?^version\s*=\s*")([^"]+)(")')
WIN_BAT_VER_RE = re.compile(r'(?m)^(echo\s+NE_Scan v)([^\s—]+)(?:\s+\[BETA\])?( — All-OS Edition \(Windows\))$')


def _build_rules(semver):
    """Build deterministic regex replacement/check specs for all versioned files."""
    pep440 = ne_version.to_pep440(semver)
    bat_suffix = " [BETA]" if ne_version.is_beta(semver) else ""
    return [
        {
            "path": "main-all-os/ne_version.py",
            "pattern": re.compile(r'(?m)^(__version__\s*=\s*")([^"]+)(")$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "pyproject.toml",
            "pattern": PYPROJECT_VER_RE,
            "expected": pep440,
            "replace": lambda m, v=pep440: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "main-all-os/network_mapper.py",
            "pattern": re.compile(r'(?m)^(\s*APP_VERSION\s*=\s*")([^"]+)(")$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "windows/launch_windows.bat",
            "pattern": WIN_BAT_VER_RE,
            "expected": f"{semver}{bat_suffix}",
            "replace": lambda m, v=semver, s=bat_suffix: f"{m.group(1)}{v}{s}{m.group(3)}",
            "extract": lambda m: f"{m.group(2)}{' [BETA]' if ' [BETA]' in m.group(0) else ''}",
        },
        {
            "path": "README.md",
            "pattern": re.compile(r'(?m)^(# NE_Scan — All-OS Network Security Toolkit \(v)([^)]+)(\))$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "main-all-os/README.md",
            "pattern": re.compile(r'(?m)^(# NE_Scan – All-OS Network Security Toolkit \(v)([^)]+)(\))$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "mac-os/README.md",
            "pattern": re.compile(r'(?m)^(# 🍎 NE_Scan สำหรับ macOS \(v)([^)]+)(\))$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "windows/README.md",
            "pattern": re.compile(r'(?m)^(# 🪟 NE_Scan สำหรับ Windows 10 / 11 \(v)([^)]+)(\))$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
        {
            "path": "main-all-os/docs/USER_GUIDE.md",
            "pattern": re.compile(r'(?m)^(# 📘 คู่มือการใช้งาน NE_Scan — All-OS Edition \(v)([^)]+)(\))$'),
            "expected": semver,
            "replace": lambda m, v=semver: f"{m.group(1)}{v}{m.group(3)}",
            "extract": lambda m: m.group(2),
        },
    ]


def read_current_version(repo_root=REPO_ROOT):
    """Read current __version__ from main-all-os/ne_version.py on disk."""
    path = os.path.join(repo_root, "main-all-os", "ne_version.py")
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    m = re.search(r'(?m)^__version__\s*=\s*"([^"]+)"$', content)
    if not m:
        raise ValueError(f"Could not locate __version__ in {path}")
    return ne_version.normalize_version(m.group(1))


def bump_versions(target_version, repo_root=REPO_ROOT):
    """Update all tracked version files to target_version; skip Homebrew on beta."""
    semver = ne_version.normalize_version(target_version)
    is_beta_ver = ne_version.is_beta(semver)
    updated = []
    skipped = []

    for rule in _build_rules(semver):
        abs_path = os.path.join(repo_root, rule["path"])
        if not os.path.isfile(abs_path):
            raise FileNotFoundError(f"Missing target file: {rule['path']}")
        with open(abs_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        new_text, count = rule["pattern"].subn(rule["replace"], text, count=1)
        if count != 1:
            raise ValueError(f"Version marker not found in {rule['path']}")
        if new_text != text:
            with open(abs_path, "w", encoding="utf-8") as fh:
                fh.write(new_text)
        updated.append(rule["path"])

    rb_path = os.path.join(repo_root, HOMEBREW_REL_PATH)
    if os.path.isfile(rb_path):
        if is_beta_ver:
            skipped.append(f"{HOMEBREW_REL_PATH} (beta release — Homebrew kept on stable)")
        else:
            with open(rb_path, "r", encoding="utf-8") as fh:
                text = fh.read()
            new_text, count = HOMEBREW_TAG_RE.subn(
                lambda m, v=f"v{semver}": f"{m.group(1)}{v}{m.group(3)}",
                text,
                count=1,
            )
            if count != 1:
                raise ValueError(f"Version marker not found in {HOMEBREW_REL_PATH}")
            if new_text != text:
                with open(rb_path, "w", encoding="utf-8") as fh:
                    fh.write(new_text)
            updated.append(HOMEBREW_REL_PATH)

    return {
        "version": semver,
        "pep440": ne_version.to_pep440(semver),
        "is_beta": is_beta_ver,
        "updated": updated,
        "skipped": skipped,
    }


def check_versions(expected_version=None, repo_root=REPO_ROOT):
    """Verify every managed file matches expected_version (or disk ne_version.__version__)."""
    semver = (
        read_current_version(repo_root=repo_root)
        if expected_version is None
        else ne_version.normalize_version(expected_version)
    )
    is_beta_ver = ne_version.is_beta(semver)
    mismatches = []
    checked = []

    for rule in _build_rules(semver):
        rel = rule["path"]
        abs_path = os.path.join(repo_root, rel)
        if not os.path.isfile(abs_path):
            mismatches.append((rel, rule["expected"], "<missing>"))
            continue
        with open(abs_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        match = rule["pattern"].search(text)
        if not match:
            mismatches.append((rel, rule["expected"], "<pattern not found>"))
            continue
        actual = rule["extract"](match)
        checked.append(rel)
        if actual != rule["expected"]:
            mismatches.append((rel, rule["expected"], actual))

    rb_path = os.path.join(repo_root, HOMEBREW_REL_PATH)
    if os.path.isfile(rb_path):
        with open(rb_path, "r", encoding="utf-8") as fh:
            rb_text = fh.read()
        rb_match = HOMEBREW_TAG_RE.search(rb_text)
        if not rb_match:
            mismatches.append((HOMEBREW_REL_PATH, f"v{semver}" if not is_beta_ver else "stable vX.Y.Z", "<pattern not found>"))
        else:
            rb_tag = rb_match.group(2)
            checked.append(HOMEBREW_REL_PATH)
            if is_beta_ver:
                if "-beta." in rb_tag:
                    mismatches.append((HOMEBREW_REL_PATH, "stable vX.Y.Z (non-beta)", rb_tag))
            elif rb_tag != f"v{semver}":
                mismatches.append((HOMEBREW_REL_PATH, f"v{semver}", rb_tag))

    return {
        "ok": len(mismatches) == 0,
        "version": semver,
        "pep440": ne_version.to_pep440(semver),
        "is_beta": is_beta_ver,
        "checked": checked,
        "mismatches": mismatches,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="NE_Scan unified version bumper and CI check")
    parser.add_argument("version", nargs="?", help="Target version (e.g. 2.7.0-beta.2026123001 or v2.7.0)")
    parser.add_argument(
        "--check",
        nargs="?",
        const="__CURRENT__",
        default=None,
        metavar="TAG",
        help="Verify all files match TAG (or current ne_version.__version__ if TAG omitted)",
    )
    args = parser.parse_args(argv)

    if args.check is not None:
        target = None if args.check == "__CURRENT__" else args.check
        try:
            res = check_versions(expected_version=target)
        except ValueError as exc:
            print(f"❌ {exc}", file=sys.stderr)
            return 1
        if res["ok"]:
            print(
                f"✅ Version check passed: {res['version']} (PEP 440: {res['pep440']}, "
                f"files checked: {len(res['checked'])})"
            )
            return 0
        print(f"❌ Version mismatch detected (expected {res['version']}):", file=sys.stderr)
        for path, exp, act in res["mismatches"]:
            print(f"   - {path}: expected '{exp}', found '{act}'", file=sys.stderr)
        return 1

    if not args.version:
        parser.error("Provide a target version or pass --check [TAG]")

    try:
        res = bump_versions(args.version)
    except (ValueError, FileNotFoundError) as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 1

    print(f"✅ Bumped version to {res['version']} (PEP 440: {res['pep440']})")
    for path in res["updated"]:
        print(f"   • updated: {path}")
    for note in res["skipped"]:
        print(f"   • skipped: {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
