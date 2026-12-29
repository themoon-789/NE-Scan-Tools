#!/usr/bin/env python3
"""
NE_Scan — Git & GitHub Application Updater
==========================================
ตรวจสอบและอัปเดต NE_Scan ผ่าน GitHub (Releases/Tags + Git `main` branch)
- Zero External Dependencies (Pure Python Standard Library)
- ปลอดภัย: ใช้ `git pull --ff-only`, ปฏิเสธอัปเดตหากมีไฟล์ที่แก้ค้าง (dirty tree)
- ไม่แตะต้องข้อมูลส่วนตัว (credential.json, *.pem, data/, output/, oui_cache.json)
- บน macOS จะ rebuild `mac-os/NE_Scan.app` ให้อัตโนมัติหลังอัปเดต

Usage:
    python3 updater.py --status
    python3 updater.py --check
    python3 updater.py --apply
"""

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import urllib.error
import urllib.request

import mac_ip_db

ALLOWED_OWNER = "themoon-789"
TRUSTED_RELEASE_AUTHORS = (ALLOWED_OWNER, "github-actions[bot]")
DEFAULT_REPO = f"{ALLOWED_OWNER}/NE-Scan-Tools"
DEFAULT_BRANCH = "main"


def is_trusted_remote(remote_url, allowed_owner=ALLOWED_OWNER):
    """ตรวจสอบว่า git remote URL เป็นของเจ้าของที่อนุญาต (GitHub HTTPS/SSH)"""
    text = (remote_url or "").strip()
    if not text or not allowed_owner:
        return False
    pattern = rf"(?:^|@|//)github\.com[:/]{re.escape(allowed_owner)}/"
    return bool(re.search(pattern, text, re.IGNORECASE))


def parse_version(ver_str):
    """แปลงเวอร์ชันเช่น 'v2.5.0' หรือ '2.5.0' เป็น tuple ของตัวเลข (2, 5, 0)"""
    if not ver_str:
        return (0,)
    nums = re.findall(r"\d+", str(ver_str))
    return tuple(int(n) for n in nums[:4]) if nums else (0,)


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
            "User-Agent": f"{mac_ip_db.APP_NAME}/{mac_ip_db.APP_VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def check_github_update(repo=DEFAULT_REPO, branch=DEFAULT_BRANCH, timeout=8, repo_dir=None):
    """ตรวจสอบเวอร์ชันล่าสุดและ commit ล่าสุดจาก GitHub (อนุญาตเฉพาะ owner ที่กำหนด)"""
    local = get_local_git_info(repo_dir=repo_dir)
    current_ver = mac_ip_db.APP_VERSION
    if not (repo or "").lower().startswith(f"{ALLOWED_OWNER.lower()}/"):
        return {
            "ok": False,
            "repo": repo,
            "branch": branch,
            "trusted_owner": ALLOWED_OWNER,
            "author": None,
            "current_version": f"v{current_ver}",
            "latest_version": f"v{current_ver}",
            "local_commit": local["commit"],
            "remote_commit": None,
            "update_available": False,
            "release_url": f"https://github.com/{DEFAULT_REPO}/releases",
            "notes": "",
            "is_git_repo": local["is_git_repo"],
            "dirty": local["dirty"],
            "error": f"Untrusted repository owner: only {ALLOWED_OWNER} is allowed",
        }

    latest_ver = None
    release_url = f"https://github.com/{repo}/releases"
    notes = ""
    author = None
    remote_commit = None
    err_msg = None

    # 1. Try latest GitHub Release, fallback to latest tag
    try:
        rel = _fetch_json(f"https://api.github.com/repos/{repo}/releases/latest", timeout=timeout)
        if isinstance(rel, dict):
            rel_author = (rel.get("author") or {}).get("login")
            trusted_authors = {a.lower() for a in TRUSTED_RELEASE_AUTHORS}
            if rel_author and rel_author.lower() not in trusted_authors:
                return {
                    "ok": False,
                    "repo": repo,
                    "branch": branch,
                    "trusted_owner": ALLOWED_OWNER,
                    "author": rel_author,
                    "current_version": f"v{current_ver}",
                    "latest_version": f"v{current_ver}",
                    "local_commit": local["commit"],
                    "remote_commit": None,
                    "update_available": False,
                    "release_url": release_url,
                    "notes": "",
                    "is_git_repo": local["is_git_repo"],
                    "dirty": local["dirty"],
                    "error": f"Untrusted release author '{rel_author}': only {ALLOWED_OWNER} (or {ALLOWED_OWNER}'s GitHub Actions) is allowed",
                }
            author = rel_author
            latest_ver = (rel.get("tag_name") or "").strip() or None
            release_url = rel.get("html_url") or release_url
            notes = (rel.get("body") or "")[:400]
    except Exception:
        try:
            tags = _fetch_json(f"https://api.github.com/repos/{repo}/tags?per_page=1", timeout=timeout)
            if isinstance(tags, list) and tags:
                latest_ver = (tags[0].get("name") or "").strip() or None
        except Exception as exc:
            err_msg = str(exc)

    # 2. Check latest commit on branch
    try:
        commit_info = _fetch_json(
            f"https://api.github.com/repos/{repo}/commits/{branch}", timeout=timeout
        )
        if isinstance(commit_info, dict) and commit_info.get("sha"):
            remote_commit = str(commit_info["sha"])[:7]
    except Exception as exc:
        if not err_msg and not latest_ver:
            err_msg = str(exc)

    ok = bool(latest_ver or remote_commit)
    newer_release = bool(latest_ver and parse_version(latest_ver) > parse_version(current_ver))
    newer_commit = bool(
        local["is_git_repo"]
        and local["branch"] == branch
        and local["commit"]
        and remote_commit
        and local["commit"] != remote_commit
    )
    update_available = newer_release or newer_commit

    return {
        "ok": ok,
        "repo": repo,
        "branch": branch,
        "trusted_owner": ALLOWED_OWNER,
        "author": author,
        "current_version": f"v{current_ver}",
        "latest_version": latest_ver or f"v{current_ver}",
        "local_commit": local["commit"],
        "remote_commit": remote_commit,
        "update_available": update_available,
        "release_url": release_url,
        "notes": notes,
        "is_git_repo": local["is_git_repo"],
        "dirty": local["dirty"],
        "error": None if ok else (err_msg or "Unable to reach GitHub"),
    }


def apply_git_update(repo_dir=None, branch=DEFAULT_BRANCH, rebuild_mac_app=True):
    """ดึงอัปเดตล่าสุดด้วย `git pull --ff-only` และ rebuild macOS .app อัตโนมัติ"""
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
        fetch_res = _run_git(["fetch", "origin", branch], target)
        if fetch_res.returncode != 0:
            return {
                "ok": False,
                "updated": False,
                "error": f"git fetch failed: {fetch_res.stderr.strip() or fetch_res.stdout.strip()}",
            }

        pull_res = _run_git(["pull", "--ff-only", "origin", branch], target)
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
    builder_path = os.path.join(target, "mac-os", "build_mac_app.py")
    if rebuild_mac_app and platform.system().lower() == "darwin" and os.path.isfile(builder_path):
        rb = subprocess.run([sys.executable, builder_path], cwd=target, capture_output=True, text=True)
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


def print_status(repo_dir=None):
    """แสดงสถานะเวอร์ชันและ Git ของเครื่องปัจจุบัน"""
    info = get_local_git_info(repo_dir=repo_dir)
    print(f"\n  NE_Scan v{mac_ip_db.APP_VERSION} (DB: {mac_ip_db.DB_UPDATED})")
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
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repo (owner/name)")
    parser.add_argument("--branch", default=DEFAULT_BRANCH, help="Git branch (default: main)")
    parser.add_argument("--no-rebuild", action="store_true", help="ไม่ต้อง rebuild macOS .app")
    args = parser.parse_args(argv)

    if args.status:
        print_status()
        return

    if args.apply:
        res = apply_git_update(branch=args.branch, rebuild_mac_app=not args.no_rebuild)
        if res["ok"]:
            print(f"  ✅ {res['message']}")
            return
        print(f"  ❌ {res['error']}")
        sys.exit(1)

    # Default: check
    info = check_github_update(repo=args.repo, branch=args.branch)
    if not info["ok"]:
        print(f"  ❌ ตรวจสอบอัปเดตไม่สำเร็จ: {info['error']}")
        sys.exit(1)

    print(f"\n  Current : {info['current_version']} ({info['local_commit'] or 'non-git'})")
    print(f"  Latest  : {info['latest_version']} ({info['remote_commit'] or '-'})")
    print(f"  Owner   : {ALLOWED_OWNER} (locked)")
    if info["update_available"]:
        print(f"  🆕 มีอัปเดตใหม่! ดูได้ที่: {info['release_url']}")
        print("  รัน: python3 main-all-os/updater.py --apply")
    else:
        print("  ✅ คุณใช้เวอร์ชันล่าสุดแล้ว")
    print()


if __name__ == "__main__":
    main()
