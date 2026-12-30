#!/usr/bin/env python3
"""
NE_Scan — Git & GitHub Application Updater
==========================================
ตรวจสอบและอัปเดต NE_Scan ผ่าน GitHub (Releases/Tags + Git `main` branch)
- Zero External Dependencies (Pure Python Standard Library)
- รองรับ Update Channel: `stable` (ค่าเริ่มต้น, ข้าม -beta.) และ `beta` (opt-in)
- ปลอดภัย: ใช้ `git pull --ff-only`, ปฏิเสธอัปเดตหากมีไฟล์ที่แก้ค้าง (dirty tree)
- ไม่แตะต้องข้อมูลส่วนตัว (credential.json, *.pem, data/, output/, oui_cache.json)
- บน macOS จะ rebuild `mac-os/NE_Scan.app` ให้อัตโนมัติหลังอัปเดต

Usage:
    python3 updater.py --status
    python3 updater.py --check
    python3 updater.py --channel beta --check
    python3 updater.py --apply
"""

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

import mac_ip_db
import ne_sources
import ne_tls
import ne_version

ALLOWED_OWNER = "themoon-789"
TRUSTED_RELEASE_AUTHORS = (ALLOWED_OWNER, "github-actions[bot]")
DEFAULT_REPO = ne_sources.DEFAULT_GITHUB_REPO
DEFAULT_BRANCH = ne_sources.DEFAULT_GITHUB_BRANCH
GITHUB_API_RELEASES = ne_sources.GITHUB_API_RELEASES
GITHUB_API_COMMITS = ne_sources.GITHUB_API_COMMITS
GITHUB_RELEASES_WEB = ne_sources.GITHUB_RELEASES_WEB
VALID_CHANNELS = ("stable", "beta")
DEFAULT_CHANNEL = "stable"

_SEMVER_PARSE_RE = re.compile(
    r"^\s*[vV]?(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]?(alpha|a|beta|b|rc|dev|pre|[a-z]+)[.-]?(\d*))?\s*$",
    re.IGNORECASE,
)
_PRE_STAGE = {
    "dev": 0,
    "pre": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
}
_INVALID_VERSION = (-1, 0, 0, 0, 0)


_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def _is_valid_repo(repo):
    return isinstance(repo, str) and bool(_REPO_RE.match(repo)) and ".." not in repo


def _is_valid_branch(branch):
    return (
        isinstance(branch, str)
        and bool(_BRANCH_RE.match(branch))
        and not branch.startswith("-")
        and not branch.startswith("/")
        and not branch.endswith("/")
        and ".." not in branch
    )


def is_trusted_remote(remote_url, allowed_owner=ALLOWED_OWNER):
    """ตรวจสอบว่า git remote URL เป็นของเจ้าของที่อนุญาต (GitHub HTTPS/SSH)"""
    text = (remote_url or "").strip()
    if not text or not allowed_owner or re.search(r"\s", text):
        return False
    owner = re.escape(allowed_owner)
    pattern = (
        rf"^(?:https://(?:[A-Za-z0-9._-]+@)?github\.com/"
        rf"|ssh://(?:[A-Za-z0-9._-]+@)?github\.com/"
        rf"|git@github\.com:)"
        rf"{owner}/[A-Za-z0-9_.-]+(?:\.git)?$"
    )
    return bool(re.match(pattern, text, re.IGNORECASE))


def is_beta_tag(tag_name):
    """คืน True หาก tag เป็นเวอร์ชัน pre-release beta (-beta.)"""
    return "-beta." in str(tag_name or "").strip().lower()


def parse_version(ver_str):
    """แปลง SemVer/beta เป็น 5-int tuple ที่เรียงลำดับถูกต้อง (invalid < alpha < beta < rc < stable)"""
    if not ver_str:
        return _INVALID_VERSION
    text = str(ver_str).split("+", 1)[0].strip()
    match = _SEMVER_PARSE_RE.match(text)
    if not match:
        return _INVALID_VERSION
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    tag = match.group(4)
    pre_digits = match.group(5)
    if not tag:
        return (major, minor, patch, 4, 0)
    stage = _PRE_STAGE.get(tag.lower(), 0)
    pre_num = int(pre_digits) if pre_digits else 0
    return (major, minor, patch, stage, pre_num)


def get_user_config_path():
    """คืน path ของไฟล์ตั้งค่าผู้ใช้ (อยู่นอกโฟลเดอร์ git repo เสมอ)"""
    env_dir = os.environ.get("NE_SCAN_CONFIG_DIR", "").strip()
    if env_dir:
        return os.path.join(os.path.abspath(env_dir), "config.json")
    sys_name = platform.system().lower()
    if sys_name == "windows":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NE_Scan", "config.json")
    if sys_name == "darwin":
        return os.path.join(
            os.path.expanduser("~"), "Library", "Application Support", "NE_Scan", "config.json"
        )
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(xdg, "ne_scan", "config.json")


def load_update_channel(config_path=None):
    """อ่านช่องอัปเดตที่ผู้ใช้เลือกไว้ (ค่าเริ่มต้น: stable)"""
    path = config_path or get_user_config_path()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            ch = str(data.get("update_channel", DEFAULT_CHANNEL)).strip().lower()
            if ch in VALID_CHANNELS:
                return ch
    except Exception:
        pass
    return DEFAULT_CHANNEL


def save_update_channel(channel, config_path=None):
    """บันทึกช่องอัปเดต (stable/beta) ลงไฟล์ config ของผู้ใช้"""
    norm = str(channel or "").strip().lower()
    if norm not in VALID_CHANNELS:
        raise ValueError(f"Invalid update channel '{channel}': choose from {VALID_CHANNELS}")
    path = config_path or get_user_config_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    data = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                existing = json.load(fh)
            if isinstance(existing, dict):
                data = existing
        except Exception:
            data = {}
    data["update_channel"] = norm
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    return norm, path


def get_repo_root():
    """ค้นหาโฟลเดอร์หลักที่มี .git (รองรับกรณีรันจาก macOS .app ผ่าน NE_SCAN_HOME)"""
    starts = []
    env_home = os.environ.get("NE_SCAN_HOME", "").strip()
    if env_home:
        starts.append(os.path.abspath(env_home))
    starts.append(os.path.dirname(os.path.abspath(__file__)))

    for start in starts:
        cur = start
        for _ in range(6):
            if os.path.exists(os.path.join(cur, ".git")):
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return None


def _run_git(args, cwd):
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
    )


def get_local_git_info(repo_dir=None):
    """อ่านสถานะ Git ของเครื่องปัจจุบัน (branch, commit, date, dirty, remote)"""
    target = repo_dir or get_repo_root()
    if not target or not os.path.exists(os.path.join(target, ".git")):
        return {
            "is_git_repo": False,
            "repo_dir": target,
            "branch": None,
            "commit": None,
            "commit_date": None,
            "dirty": False,
            "remote_url": None,
        }

    try:
        br = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], target).stdout.strip() or None
        sha = _run_git(["rev-parse", "--short", "HEAD"], target).stdout.strip() or None
        dt = _run_git(["log", "-1", "--format=%ci"], target).stdout.strip() or None
        dirty = bool(_run_git(["status", "--porcelain"], target).stdout.strip())
        rem = _run_git(["remote", "get-url", "origin"], target).stdout.strip() or None
        return {
            "is_git_repo": True,
            "repo_dir": target,
            "branch": br,
            "commit": sha,
            "commit_date": dt,
            "dirty": dirty,
            "remote_url": rem,
        }
    except Exception:
        return {
            "is_git_repo": False,
            "repo_dir": target,
            "branch": None,
            "commit": None,
            "commit_date": None,
            "dirty": False,
            "remote_url": None,
        }


def _fetch_json(url, timeout=8):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"{ne_version.APP_NAME}/{ne_version.__version__}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ne_tls.create_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _check_release_author(rel, trusted_authors):
    """คืน login ของ author ถ้าไม่อยู่ในรายการที่อนุญาต มิฉะนั้นคืน None"""
    rel_author = (rel.get("author") or {}).get("login")
    if rel_author and rel_author.lower() not in trusted_authors:
        return rel_author
    return None


def _pick_release_from_list(releases, include_beta, trusted_authors):
    """เลือก Release ที่เวอร์ชันสูงสุดตาม channel และตรวจสอบสิทธิ์ author"""
    candidates = []
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        untrusted = _check_release_author(rel, trusted_authors)
        if untrusted:
            return None, untrusted
        tag = (rel.get("tag_name") or "").strip()
        if not tag:
            continue
        is_pre = bool(rel.get("prerelease")) or is_beta_tag(tag)
        if not include_beta and is_pre:
            continue
        candidates.append(rel)
    if not candidates:
        return None, None
    best = max(candidates, key=lambda r: parse_version(r.get("tag_name", "")))
    return best, None


def _pick_tag_from_list(tags, include_beta):
    """เลือก Git tag ที่เวอร์ชันสูงสุดตาม channel"""
    names = []
    for item in tags:
        if not isinstance(item, dict):
            continue
        name = (item.get("name") or "").strip()
        if not name:
            continue
        if not include_beta and is_beta_tag(name):
            continue
        names.append(name)
    if not names:
        return None
    return max(names, key=parse_version)


def check_github_update(
    repo=DEFAULT_REPO,
    branch=DEFAULT_BRANCH,
    timeout=8,
    repo_dir=None,
    channel=None,
):
    """ตรวจสอบเวอร์ชันล่าสุดและ commit ล่าสุดจาก GitHub (อนุญาตเฉพาะ owner และ channel ที่กำหนด)"""
    active_channel = (
        str(channel).strip().lower() if channel is not None else load_update_channel()
    )
    if active_channel not in VALID_CHANNELS:
        raise ValueError(f"Invalid update channel '{active_channel}'")
    include_beta = active_channel == "beta"

    local = get_local_git_info(repo_dir=repo_dir)
    current_ver = ne_version.__version__
    if not _is_valid_repo(repo):
        return {
            "ok": False,
            "repo": repo,
            "branch": branch,
            "channel": active_channel,
            "trusted_owner": ALLOWED_OWNER,
            "author": None,
            "current_version": f"v{current_ver}",
            "latest_version": f"v{current_ver}",
            "local_commit": local["commit"],
            "remote_commit": None,
            "update_available": False,
            "is_prerelease": False,
            "release_url": ne_sources.github_releases_web_url(DEFAULT_REPO),
            "notes": "",
            "is_git_repo": local["is_git_repo"],
            "dirty": local["dirty"],
            "error": f"Invalid repository name: {repo}",
        }
    if not _is_valid_branch(branch):
        return {
            "ok": False,
            "repo": repo,
            "branch": branch,
            "channel": active_channel,
            "trusted_owner": ALLOWED_OWNER,
            "author": None,
            "current_version": f"v{current_ver}",
            "latest_version": f"v{current_ver}",
            "local_commit": local["commit"],
            "remote_commit": None,
            "update_available": False,
            "is_prerelease": False,
            "release_url": ne_sources.github_releases_web_url(DEFAULT_REPO),
            "notes": "",
            "is_git_repo": local["is_git_repo"],
            "dirty": local["dirty"],
            "error": f"Invalid branch name: {branch}",
        }
    if not (repo or "").lower().startswith(f"{ALLOWED_OWNER.lower()}/"):
        return {
            "ok": False,
            "repo": repo,
            "branch": branch,
            "channel": active_channel,
            "trusted_owner": ALLOWED_OWNER,
            "author": None,
            "current_version": f"v{current_ver}",
            "latest_version": f"v{current_ver}",
            "local_commit": local["commit"],
            "remote_commit": None,
            "update_available": False,
            "is_prerelease": False,
            "release_url": ne_sources.github_releases_web_url(DEFAULT_REPO),
            "notes": "",
            "is_git_repo": local["is_git_repo"],
            "dirty": local["dirty"],
            "error": f"Untrusted repository owner: only {ALLOWED_OWNER} is allowed",
        }

    latest_ver = None
    release_url = ne_sources.github_releases_web_url(repo)
    notes = ""
    author = None
    latest_is_prerelease = False
    remote_commit = None
    err_msg = None
    trusted_authors = {a.lower() for a in TRUSTED_RELEASE_AUTHORS}

    def _untrusted_author_response(bad_author):
        return {
            "ok": False,
            "repo": repo,
            "branch": branch,
            "channel": active_channel,
            "trusted_owner": ALLOWED_OWNER,
            "author": bad_author,
            "current_version": f"v{current_ver}",
            "latest_version": f"v{current_ver}",
            "local_commit": local["commit"],
            "remote_commit": None,
            "update_available": False,
            "is_prerelease": False,
            "release_url": release_url,
            "notes": "",
            "is_git_repo": local["is_git_repo"],
            "dirty": local["dirty"],
            "error": (
                f"Untrusted release author '{bad_author}': "
                f"only {ALLOWED_OWNER} (or {ALLOWED_OWNER}'s GitHub Actions) is allowed"
            ),
        }

    # 1. Query GitHub Releases respecting selected channel, fallback to tags
    try:
        if include_beta:
            rel_list = _fetch_json(
                ne_sources.github_releases_url(repo, latest=False, per_page=20),
                timeout=timeout,
            )
            if isinstance(rel_list, list):
                picked, bad_author = _pick_release_from_list(
                    rel_list, include_beta=True, trusted_authors=trusted_authors
                )
                if bad_author:
                    return _untrusted_author_response(bad_author)
                if picked:
                    author = (picked.get("author") or {}).get("login")
                    latest_ver = (picked.get("tag_name") or "").strip() or None
                    release_url = picked.get("html_url") or release_url
                    notes = (picked.get("body") or "")[:400]
                    latest_is_prerelease = bool(
                        picked.get("prerelease") or is_beta_tag(latest_ver)
                    )
        else:
            rel = _fetch_json(
                ne_sources.github_releases_url(repo, latest=True),
                timeout=timeout,
            )
            if isinstance(rel, dict):
                bad_author = _check_release_author(rel, trusted_authors)
                if bad_author:
                    return _untrusted_author_response(bad_author)
                tag_name = (rel.get("tag_name") or "").strip()
                if tag_name and not rel.get("prerelease") and not is_beta_tag(tag_name):
                    author = (rel.get("author") or {}).get("login")
                    latest_ver = tag_name
                    release_url = rel.get("html_url") or release_url
                    notes = (rel.get("body") or "")[:400]
                else:
                    rel_list = _fetch_json(
                        ne_sources.github_releases_url(repo, latest=False, per_page=20),
                        timeout=timeout,
                    )
                    if isinstance(rel_list, list):
                        picked, bad_author2 = _pick_release_from_list(
                            rel_list, include_beta=False, trusted_authors=trusted_authors
                        )
                        if bad_author2:
                            return _untrusted_author_response(bad_author2)
                        if picked:
                            author = (picked.get("author") or {}).get("login")
                            latest_ver = (picked.get("tag_name") or "").strip() or None
                            release_url = picked.get("html_url") or release_url
                            notes = (picked.get("body") or "")[:400]
    except Exception as rel_exc:
        try:
            tags = _fetch_json(
                ne_sources.github_tags_url(repo, per_page=20),
                timeout=timeout,
            )
            if isinstance(tags, list) and tags:
                latest_ver = _pick_tag_from_list(tags, include_beta=include_beta)
                latest_is_prerelease = is_beta_tag(latest_ver)
        except Exception as exc:
            err_msg = str(exc) or str(rel_exc)

    # 2. Check latest commit on branch
    try:
        commit_info = _fetch_json(
            ne_sources.github_commits_url(repo, branch),
            timeout=timeout,
        )
        if isinstance(commit_info, dict) and commit_info.get("sha"):
            remote_commit = str(commit_info["sha"])[:7]
    except Exception as exc:
        if not err_msg and not latest_ver:
            err_msg = str(exc)

    ok = bool(latest_ver or remote_commit)
    newer_release = bool(
        latest_ver and parse_version(latest_ver) > parse_version(current_ver)
    )
    newer_commit = bool(
        local["is_git_repo"]
        and local["branch"] == branch
        and local["commit"]
        and remote_commit
        and local["commit"] != remote_commit
    )
    update_available = (newer_release or newer_commit) if include_beta else newer_release

    return {
        "ok": ok,
        "repo": repo,
        "branch": branch,
        "channel": active_channel,
        "trusted_owner": ALLOWED_OWNER,
        "author": author,
        "current_version": f"v{current_ver}",
        "latest_version": latest_ver or f"v{current_ver}",
        "local_commit": local["commit"],
        "remote_commit": remote_commit,
        "update_available": update_available,
        "is_prerelease": latest_is_prerelease,
        "release_url": release_url,
        "notes": notes,
        "is_git_repo": local["is_git_repo"],
        "dirty": local["dirty"],
        "error": None if ok else (err_msg or "Unable to reach GitHub"),
    }


def apply_git_update(repo_dir=None, branch=DEFAULT_BRANCH, rebuild_mac_app=True):
    """ดึงอัปเดตล่าสุดด้วย `git pull --ff-only` และ rebuild macOS .app อัตโนมัติ"""
    if not _is_valid_branch(branch):
        return {
            "ok": False,
            "updated": False,
            "error": f"Invalid branch name: {branch}",
        }
    target = repo_dir or get_repo_root()
    local = get_local_git_info(repo_dir=target)
    if not local["is_git_repo"]:
        return {
            "ok": False,
            "updated": False,
            "error": "Not a git repository — please clone with git or download latest release from GitHub",
        }

    if not is_trusted_remote(local.get("remote_url")):
        return {
            "ok": False,
            "updated": False,
            "error": f"Untrusted git remote: only {ALLOWED_OWNER} repository is allowed",
        }

    if local["dirty"]:
        return {
            "ok": False,
            "updated": False,
            "error": "พบไฟล์ที่แก้ไขค้างอยู่ (uncommitted changes) กรุณา commit หรือ stash ก่อนอัปเดต",
        }

    old_commit = local["commit"]
    try:
        fetch_res = _run_git(["fetch", "--", "origin", branch], target)
        if fetch_res.returncode != 0:
            return {
                "ok": False,
                "updated": False,
                "error": f"git fetch failed: {fetch_res.stderr.strip() or fetch_res.stdout.strip()}",
            }

        pull_res = _run_git(["pull", "--ff-only", "--", "origin", branch], target)
        if pull_res.returncode != 0:
            return {
                "ok": False,
                "updated": False,
                "error": f"git pull --ff-only failed: {pull_res.stderr.strip() or pull_res.stdout.strip()}",
            }
    except Exception as exc:
        return {"ok": False, "updated": False, "error": str(exc)}

    new_info = get_local_git_info(repo_dir=target)
    new_commit = new_info["commit"]
    updated = bool(old_commit != new_commit)

    app_rebuilt = False
    builder_path = os.path.join(target, "packaging", "macos", "build_mac_app.py")
    if rebuild_mac_app and platform.system().lower() == "darwin" and os.path.isfile(builder_path):
        venv_py = os.path.join(target, ".venv", "bin", "python")
        if os.path.isfile(venv_py) and os.access(venv_py, os.X_OK):
            py_exe = venv_py
        elif not getattr(sys, "frozen", False):
            py_exe = sys.executable
        else:
            py_exe = shutil.which("python3")
        if py_exe:
            rb = subprocess.run([py_exe, builder_path], cwd=target, capture_output=True, text=True)
            app_rebuilt = rb.returncode == 0

    msg = (
        f"Updated {old_commit} → {new_commit}"
        if updated
        else f"Already up to date ({new_commit})"
    )
    if app_rebuilt:
        msg += " + rebuilt mac-os/NE_Scan.app"

    return {
        "ok": True,
        "updated": updated,
        "old_commit": old_commit,
        "new_commit": new_commit,
        "app_rebuilt": app_rebuilt,
        "message": msg,
    }


def print_status(repo_dir=None, channel=None):
    """แสดงสถานะเวอร์ชัน, ช่องอัปเดต และ Git ของเครื่องปัจจุบัน"""
    info = get_local_git_info(repo_dir=repo_dir)
    active_channel = channel or load_update_channel()
    build_kind = "BETA (Pre-release)" if ne_version.is_beta() else "Stable"
    print(f"\n  NE_Scan {ne_version.format_version_banner()} (DB: {mac_ip_db.DB_UPDATED})")
    print(f"  Build     : {build_kind}")
    print(f"  Channel   : {active_channel}")
    print(f"  Trusted   : {ALLOWED_OWNER} only")
    print("  " + "─" * 48)
    if info["is_git_repo"]:
        print(f"  Git Repo  : {info['repo_dir']}")
        print(f"  Branch    : {info['branch']}")
        print(f"  Commit    : {info['commit']} ({info['commit_date']})")
        print(f"  Dirty     : {'Yes (uncommitted changes)' if info['dirty'] else 'No (clean)'}")
        print(f"  Remote    : {info['remote_url']}\n")
    else:
        print("  Git Repo  : No (installed from ZIP / non-git copy)\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="NE_Scan Git / GitHub App Updater")
    parser.add_argument("--status", action="store_true", help="แสดงเวอร์ชันและสถานะ Git")
    parser.add_argument("--check", action="store_true", help="ตรวจสอบอัปเดตจาก GitHub")
    parser.add_argument("--apply", action="store_true", help="อัปเดตทันทีด้วย git pull --ff-only")
    parser.add_argument(
        "--channel",
        choices=list(VALID_CHANNELS),
        default=None,
        help="เลือกช่องรับอัปเดต (stable = ค่าเริ่มต้น, beta = รับ Pre-release)",
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repo (owner/name)")
    parser.add_argument("--branch", default=DEFAULT_BRANCH, help="Git branch (default: main)")
    parser.add_argument("--no-rebuild", action="store_true", help="ไม่ต้อง rebuild macOS .app")
    args = parser.parse_args(argv)

    if args.channel is not None:
        saved_ch, cfg_path = save_update_channel(args.channel)
        print(f"  ⚙️  บันทึกช่องรับอัปเดตเป็น '{saved_ch}' ({cfg_path})")
        active_channel = saved_ch
    else:
        active_channel = load_update_channel()

    if args.status:
        print_status(channel=active_channel)
        return

    if args.apply:
        res = apply_git_update(branch=args.branch, rebuild_mac_app=not args.no_rebuild)
        if res["ok"]:
            print(f"  ✅ {res['message']}")
            return
        print(f"  ❌ {res['error']}")
        sys.exit(1)

    # Default: check
    info = check_github_update(repo=args.repo, branch=args.branch, channel=active_channel)
    if not info["ok"]:
        print(f"  ❌ ตรวจสอบอัปเดตไม่สำเร็จ: {info['error']}")
        sys.exit(1)

    print(f"\n  Current : {info['current_version']} ({info['local_commit'] or 'non-git'})")
    print(f"  Channel : {info['channel']}")
    pre_label = " [BETA Pre-release]" if info.get("is_prerelease") else ""
    print(f"  Latest  : {info['latest_version']}{pre_label} ({info['remote_commit'] or '-'})")
    print(f"  Owner   : {ALLOWED_OWNER} (locked)")
    if info["update_available"]:
        print(f"  🆕 มีอัปเดตใหม่! ดูได้ที่: {info['release_url']}")
        print("  รัน: python3 main-all-os/updater.py --apply")
    else:
        print("  ✅ คุณใช้เวอร์ชันล่าสุดแล้ว")
    print()


if __name__ == "__main__":
    main()
