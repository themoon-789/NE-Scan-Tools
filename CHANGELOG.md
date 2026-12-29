# Changelog

All notable changes to **NE_Scan** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.6.0] — 2026-12-30

### Added
- Enterprise DevSecOps CI/CD workflows (`.github/workflows/ci.yml` & `.github/workflows/release.yml`):
  - Multi-OS & multi-Python matrix testing (`ubuntu-latest`, `macos-latest`, `windows-latest` × Python `3.11`, `3.12`, `3.13`) with enforced **100.0% function coverage**
  - Static analysis (`ruff`), SAST (`bandit`), secret/sensitive-file guard, and macOS `.app` build verification
  - Automated Release artifacts: Python wheel/sdist (`.whl`, `.tar.gz`), macOS `.dmg`, CycloneDX SBOM (`sbom.cdx.json`), and `SHA256SUMS.txt`
  - Optional PyPI Trusted Publishing (OIDC) job gated by `ENABLE_PYPI_PUBLISH`
- Standard Python packaging (`pyproject.toml` — `ne-scan-tools`, Python `3.11+`, zero core runtime dependencies)
- Homebrew Tap formula template (`packaging/homebrew/ne-scan-tools.rb`)
- Governance & community docs: `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.github/pull_request_template.md`, `.github/dependabot.yml`
- Enterprise SDLC & Open-Core Architecture Blueprint (`main-all-os/docs/SDLC_ARCHITECTURE.md`)
- Cross-platform test portability guard for Windows CI in `test_build_mac_app.py` and packaging hygiene test in `test_integration_hygiene.py`

### Changed
- Bumped `APP_VERSION` across all scripts, docs, and macOS bundle to `2.6.0`
- Required Pull Request + CI status checks on `main` branch ruleset (with Repository Admin bypass)

## [2.5.1] — 2026-12-30

### Security
- Locked `updater.py` to `ALLOWED_OWNER = "themoon-789"` (validates repo owner, GitHub Release author, and `origin` remote URL)
- Enabled GitHub Repository Rulesets: `protect-main` and `protect-release-tags`

### Changed
- Unified all script banners (`port_scanner.py`, `vuln_scanner.py`, `security_monitor.py`, `windows_audit.py`) to read `APP_VERSION` dynamically from `mac_ip_db.py`
- Added SemVer policy and owner-only update documentation in `main-all-os/docs/UPDATE_GUIDE.md`
- Added `test_consistent_app_version_across_scripts`

## [2.5.0] — 2026-12-30

### Added
- Reorganized repository into `main-all-os/`, `mac-os/`, and `windows/` sharing one codebase
- Pure-Python Offline Desktop Web UI (`ne_scan_gui.py`, `127.0.0.1` + CSRF token)
- Pure-Python macOS `.app` / `.dmg` builder (`mac-os/build_mac_app.py`) with generated `AppIcon.icns`
- Cross-platform launchers for macOS, Windows 10/11, and Linux
- Unified MAC/OUI & IPv4/IPv6 database (`mac_ip_db.py`: 2,040 OUIs / 69 vendors, 23 RFC ranges, 40 known services)
- IP / MAC / OUI / Subnet Lookup tool (`lookup_tool.py`) with optional IEEE OUI CSV cache updater
- Built-in Git/GitHub updater (`updater.py`) with `--status`, `--check`, `--apply`
- 100% mocked unit test suite and AST + `settrace` coverage verification gate
