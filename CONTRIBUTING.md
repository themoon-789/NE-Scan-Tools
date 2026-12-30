# Contributing to NE_Scan

Thank you for contributing! NE_Scan follows a **Trunk-based Lean Enterprise DevSecOps** workflow with **Python 3.11+** and **Zero External Core Dependencies**.

## Workflow
1. Branch directly from `main` (trunk):
   - `feat/<short-name>` for new features
   - `fix/<short-name>` for bug fixes
   - `docs/<short-name>` for documentation updates
   - `chore/<short-name>` for version bumps or maintenance
   - *(Never create long-lived `beta` or `develop` branches — beta builds are tags on `main`.)*
2. Keep core CLI / scanner / `ne_toolkit/` runtime code **stdlib-only** (UI uses `PySide6>=6.7` inside `ne_desktop/`; optional SSH libraries belong strictly in `extras/` or `[project.optional-dependencies]`).
3. Keep the version centralized in `main-all-os/ne_version.py` (`__version__`) and **never edit version numbers manually** — always use `python3 scripts/bump_version.py <version>`.
4. Never commit sensitive files or build artifacts (`credential.json`, `remoteServer.json`, `devices_ip.txt`, `*.pem`, `*.log`, `*.csv`, `output/`, `NE_Scan*.app/`, `*.dmg`, `*.exe`, `dist/`).

## Local Quality Gates & Repack (Run After Every Code Change)
```bash
# Canonical single-command SE gate (version, pyproject, compile, tests, 100% coverage,
# secret guard, ruff, bandit, and macOS standalone .app repack + leak scan)
QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
```

Individual commands:
```bash
python3 scripts/bump_version.py --check
cd main-all-os
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -p "test_*.py" -W error::ResourceWarning -v
QT_QPA_PLATFORM=offscreen python3 tests/verify_coverage.py   # Must stay 100.0%
```

Optional dev checks (matching GitHub Actions CI):
```bash
pip install ruff bandit mypy build
ruff check main-all-os packaging scripts
bandit -c pyproject.toml -r main-all-os packaging scripts -ll -ii
```

## Versioning & Releases

NE_Scan uses Semantic Versioning (`vMAJOR.MINOR.PATCH`) plus timestamped beta pre-releases (`vMAJOR.MINOR.PATCH-beta.YYYYMMDDNN`, e.g. `v2.7.0-beta.2026123001`), with no `rc` stage.

### Release Process (Beta & Stable)
1. **Bump version** (writes SemVer to code/docs, PEP 440 to `pyproject.toml`, and updates Homebrew only for stable releases):
   ```bash
   # Beta pre-release
   python3 scripts/bump_version.py 2.7.0-beta.2026123001
   # Or Stable release
   python3 scripts/bump_version.py 2.7.0

   python3 scripts/bump_version.py --check
   ```
2. **Open PR → Wait for CI → Merge to `main`**:
   - Ensure all CI checks (`quality-and-security`, `test-and-coverage`, `mac-app-build-check`) pass, then merge into `main`.
3. **Tag `main` and push tag**:
   ```bash
   git checkout main && git pull --ff-only origin main
   git tag -a v2.7.0-beta.2026123001 -m "NE_Scan v2.7.0-beta.2026123001"
   git push origin v2.7.0-beta.2026123001
   ```
4. **Automated Release Pipeline (`.github/workflows/release.yml`)**:
   - Verifies `bump_version.py --check "$GITHUB_REF_NAME"` matches the pushed tag before building.
   - Builds `.whl`, `.tar.gz`, `sbom.cdx.json`, `SHA256SUMS.txt`, macOS `NE_Scan_v<ver>.dmg`, and Windows `NE_Scan_v<ver>.exe`.
   - For `-beta.` tags: marks GitHub Release as **Pre-release** (`--prerelease --latest=false`), keeps the previous stable release as **Latest**, and skips PyPI & Homebrew publishing.
   - For stable tags: marks GitHub Release as **Latest** and enables PyPI / Homebrew release steps.

See [main-all-os/docs/UPDATE_GUIDE.md](main-all-os/docs/UPDATE_GUIDE.md) and [main-all-os/docs/SDLC_ARCHITECTURE.md](main-all-os/docs/SDLC_ARCHITECTURE.md) for more details.
