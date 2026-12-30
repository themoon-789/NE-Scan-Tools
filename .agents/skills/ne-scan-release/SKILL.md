---
name: ne-scan-release
description: >-
  Autonomous release workflow for NE_Scan: version bump via bump_version.py,
  CHANGELOG update, full local macOS build & E2E verification, git commit/push
  to main, release tag push, and multi-platform GitHub Actions CI/Release monitoring.
---

# NE_Scan Multi-Platform Release Runbook

Use this skill to cut and deploy a release across macOS (`.dmg`), Windows (`.exe`), Linux (`.tar.gz`), and Python package artifacts.

## 1. Pre-Release Integrity Check

1. Verify `/Users/siraphoptee/Desktop/Tool Set` is unmodified.
2. Confirm `git status` has no unintended runtime files, secrets, or local build leftovers.
3. Determine target SemVer version (`X.Y.Z` for stable or `X.Y.Z-beta.YYYYMMDDNN` for beta).

## 2. Single-Source Version Bump & Changelog

1. Bump all tracked version markers in one command:
   ```bash
   .venv/bin/python scripts/bump_version.py <version>
   .venv/bin/python scripts/bump_version.py --check v<version>
   ```
2. Update `CHANGELOG.md` with a clean Keep-a-Changelog section for `[<version>]` summarizing all changes.

## 3. Full Local Verification & macOS `.app` E2E

Run the complete canonical gate (do NOT skip pack, servers, or E2E):
```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
```
If building a macOS `.dmg` locally as well:
```bash
.venv/bin/python packaging/macos/build_mac_app.py --mode pyinstaller --dmg
```
Verify `mac-os/NE_Scan*.dmg` / `NE_Scan.app` is clean and `git status` does not track ignored build outputs.

## 4. Commit, Push to `main`, Tag & Monitor Workflows

1. Stage intended changes (never `git add -A` blindly over untracked runtime/secret files) and commit cleanly:
   ```bash
   git status
   git add <files>
   git commit -m "chore(release): v<version> — <concise summary>"
   ```
2. Push `main` to `origin` and wait for `.github/workflows/ci.yml` (`quality-and-security`, `test-and-coverage` 3 OS x 3 Python, `mac-app-build-check`, `windows-exe-build-check`, `linux-app-build-check`) to pass:
   ```bash
   git push origin main
   gh run watch --exit-status
   ```
3. Create and push the annotated release tag `v<version>` to trigger `.github/workflows/release.yml` (`verify-release`, `build-dist`, `build-macos-dmg`, `build-windows-exe`, `build-linux-tarball`, `publish-release`):
   ```bash
   git tag -a v<version> -m "NE_Scan v<version>"
   git push origin v<version>
   gh run watch --exit-status
   ```
4. Verify the published GitHub Release (`gh release view v<version>`) includes `.dmg`, `.exe`, `-linux-x86_64.tar.gz`, `.whl`/`.tar.gz`, `sbom.cdx.json`, and `SHA256SUMS.txt`.
