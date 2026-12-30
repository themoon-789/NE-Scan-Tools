# Changelog

All notable changes to **NE_Scan** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.7.0-beta.2026123002] — 2026-12-30

### Added
- **Custom Network Naming, Auto-save & Save Controls** (`main-all-os/ne_scan_gui.py`, `main-all-os/network_mapper.py`):
  - Added custom network name input (`--name` CLI & Web UI) reflected in the Interactive HTML Map header, exported SVG/PNG filenames, and saved `<network_name>_<timestamp>.*` output files.
  - Added an **Auto-save** toggle (with in-memory `/preview/<id>` when disabled) plus explicit **Save** actions (`POST /api/map/save`, `POST /api/scan/network/save`) for both Topology Mapper and Network Scanner.
  - Added per-file delete and **Clear Output** controls (`POST /api/reports/delete`, `POST /api/reports/clear`) in the Reports & Output Files tab.
- **Topology MAC Address & Vendor Mapping**:
  - Updated SVG topology node cards (`network_mapper.py`) to show 3 lines (`IP`, `MAC Address`, `Vendor / Latency`) and added `MAC OUI / Type` to the Inspector panel.
  - Added a searchable **MAC → Vendor & Device Type** summary table directly in the Desktop Web UI Topology tab.
  - Added opt-in online OUI lookup fallback (`mac_ip_db.lookup_vendor_online()`, `--online-oui`, `POST /api/map/resolve-macs`) cached into `oui_cache.json`.

### Changed
- Unified `network_mapper.normalize_mac` and `_lookup_vendor` directly with `mac_ip_db` (supporting Cisco dotted and compact hex MAC formats).
- Switched `network_scanner.export_results()` to `csv.writer` to safely quote vendor names containing commas.

## [2.7.0-beta.2026123001] — 2026-12-30

### Added
- **Single-Source Version & Channel Metadata** (`main-all-os/ne_version.py`): centralized `__version__`, `CHANNEL`, `is_beta()`, `base_version()`, `to_pep440()`, `display_app_name()`, and `format_version_banner()` imported across core modules and builders.
- **Unified Version Bumper & CI Gate** (`scripts/bump_version.py`): updates all version references in one command (PEP 440 for `pyproject.toml`, SemVer for code/docs, skips Homebrew formula on beta) and provides `--check [TAG]` for CI tag verification.
- **Opt-in Beta Update Channel**:
  - Added `--channel {stable,beta}` to `main-all-os/updater.py` with per-user config stored outside the git repository (`~/Library/Application Support/NE_Scan/config.json`, `%APPDATA%\NE_Scan\config.json`, or `~/.config/ne_scan/config.json`).
  - Default `stable` channel skips `-beta.` releases and tags; `beta` channel offers the highest SemVer pre-release or stable release while preserving strict owner and `github-actions[bot]` validation.
  - Added a Stable/Beta toggle switch in Desktop Web UI (`ne_scan_gui.py` + `POST /api/update/channel`) with explicit confirmation before switching to Beta.
- **BETA Visibility Badges**: displayed `BETA` across the Desktop Web UI title/header, CLI main menu and banners, `updater.py --status`, macOS `.app`/`.dmg` (`CFBundleName`/`CFBundleDisplayName` = `NE_Scan BETA` with numeric `2.7.0` `CFBundle*Version`), and Windows `.exe` PE metadata (`ProductName` = `NE_Scan BETA`).
- **Windows Standalone `.exe` Builder & Release Job**:
  - Added `packaging/windows/build_win_exe.py` (PyInstaller single-file `.exe`, pure-Python `.ico`, `VSVersionInfo`, sensitive-file filtering, and frozen `--run-module` support in `app_launcher.py`, `main.py`, `ne_paths.py`, `ne_scan_gui.py`).
  - Extended `.github/workflows/release.yml` with `bump_version.py --check`, `build-windows-exe`, automatic `--prerelease --latest=false` for `-beta.` tags, Gatekeeper/SmartScreen unsigned binary release notes, combined `SHA256SUMS.txt`, and stable-only gating for PyPI/Homebrew.

### Changed
- **Fixed `updater.parse_version()`**: switched to a 5-integer SemVer comparison key so `2.6.0 < 2.7.0-beta.2026123001 < 2.7.0-beta.2026123002 < 2.7.0` sorts properly and malformed inputs return the lowest key without crashing.
- **Reorganized Build & Packaging Scripts**: moved `mac-os/build_mac_app.py` to `packaging/macos/build_mac_app.py` and updated launchers, workflows, docs, and tests.
- Updated `README.md`, `main-all-os/README.md`, `mac-os/README.md`, `windows/README.md`, `main-all-os/docs/UPDATE_GUIDE.md`, `main-all-os/docs/USER_GUIDE.md`, and `CONTRIBUTING.md`.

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
