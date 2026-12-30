---
description: End-to-end autonomous update, optimize, test, security check, server verify, bump, git push, and multi-platform release
---

# Autonomous Ship Workflow

Execute the full NE_Scan maintenance, QA/security, packaging, and multi-platform release pipeline in order:

1. **Workspace Boundary Check**:
   - Confirm `/Users/siraphoptee/Desktop/Tool Set` will not be read or modified (`stat` baseline check if desired).

2. **Maintenance, DB Updates & Cleanup (`ne-scan-maintenance`)**:
   - Clean stale runtime artifacts (`main-all-os/output/*`, scratch CSVs/logs/caches) without touching tracked source or user fixtures.
   - Research and update built-in datasets (`mac_ip_db.py`, `vuln_scanner.py`, `port_scanner.py`, `ne_toolkit/mibs.py`) and ensure all external endpoints are registered in `main-all-os/ne_sources.py`.
   - Sync documentation (`main-all-os/docs/USER_GUIDE.md`, `main-all-os/docs/UPDATE_GUIDE.md`, `README.md`) with current database sources and versions.

3. **Quality, Security, Server Check & Real-App `cwd=/` E2E (`ne-scan-qa-security`)**:
   - Run live server verification:
     ```bash
     .venv/bin/python main-all-os/ne_sources.py --check --allow-rate-limit
     ```
   - Run full canonical verification, macOS PyInstaller `.app` build, and `cwd=/` E2E suite:
     ```bash
     QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
     ```
   - If UI files in `main-all-os/ne_desktop/` were modified, inspect offscreen Light and Dark mode screenshots for contrast, clipping, and layout consistency.

4. **Version Bump & Changelog (`ne-scan-release`)**:
   - Bump target version via:
     ```bash
     .venv/bin/python scripts/bump_version.py <target_version>
     .venv/bin/python scripts/bump_version.py --check v<target_version>
     ```
   - Update `CHANGELOG.md` and re-run `QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py`.

5. **Commit, Push & Multi-Platform Release (`ne-scan-release`)**:
   - Verify `git status` is clean of secrets/untracked runtime files, commit changes, and push to `origin main`.
   - Monitor `.github/workflows/ci.yml` (`quality-and-security`, `test-and-coverage`, `mac-app-build-check`, `windows-exe-build-check`, `linux-app-build-check`) until green.
   - Create and push annotated tag `v<target_version>`, monitor `.github/workflows/release.yml` across macOS, Windows, and Linux, and verify the published GitHub Release assets (`gh release view v<target_version>`).
