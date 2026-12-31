# Changelog

All notable changes to **NE_Scan** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.7.3] — 2026-12-31

### Fixed
- **Multi-Digit & Thai Numeral Input in SpinBoxes** (`main-all-os/ne_desktop/widgets.py`, `toolkit_tabs.py`, `main_window.py`):
  - Replaced raw `QSpinBox` / `QDoubleSpinBox` with `NumericSpinBox` and `NumericDoubleSpinBox` supporting free multi-digit typing, Thai numerals (`๐-๙`), prefix/suffix handling, and automatic range clamping on confirm/submit (`interpretText()`).
  - Raised restrictive upper limits across Diagnostics/SNMP tools (Ping `Count`: `50 → 1000`, Ping `Timeout`: `10.0s → 60.0s`, Traceroute `Probes`: `5 → 20`, Availability `Checks`: `20 → 100`, WoL `Repeat`: `10 → 20`, Proxy Ping `Count`: `20 → 100`, OID Graph `Samples`: `30 → 200`).
- **SpinBox Stepper Arrows** (`main-all-os/ne_desktop/theme.py`):
  - Adjusted `QSpinBox, QDoubleSpinBox` padding and height so native Fusion up/down stepper arrows render crisply in both Dark and Light 2027 themes.

## [2.7.2] — 2026-12-31

### Added
- **Startup Infinity (`∞`) Overlay & Unified App Icon (`main-all-os/ne_desktop/`)**:
  - Added non-blocking glassmorphic `StartupInfinityOverlay` (`WA_TransparentForMouseEvents`, translucent background, theme-aware Cyan→Emerald→Indigo border glow, `QTimer` fade-out) shown once on `NEScanMainWindow` launch with zero startup delay and clean teardown under `QT_QPA_PLATFORM=offscreen` and `cwd=/` E2E (`e2e_probe.py`).
  - Unified the Infinity (`∞`) emblem across multi-resolution `create_infinity_icon()` (`16`–`256` px) for window/Dock/Taskbar/System Tray and pure-Python `packaging/macos/build_mac_app.py:generate_icon_png()` for macOS `.icns`, Windows `.ico`, and Linux `AppIcon.png` + `install_linux.sh`.
- **Reproducible README, Metric SVG & Screenshot Sync Tooling (`scripts/sync_readme_assets.py`)**:
  - Added zero-dep CLI safe `scripts/sync_readme_assets.py` extracting live database/endpoint/AST test counts, generating dark/light `numbers-*.svg` and `security-*.svg`, capturing `1280x820` offscreen PySide6 Desktop screenshots using synthetic RFC 5737 demo data (`192.0.2.0/24`, `203.0.113.42`, `Demo-Core-LAN`), and validating sync + secret/PII hygiene (`--check`).
- **Automated Post-Release README Sync Workflow (`.github/workflows/sync-readme.yml`)**:
  - Triggers automatically after `Release` succeeds on a tag push (plus `workflow_dispatch` with `dry_run`), installs Qt + Thai/emoji fonts, verifies versions & assets, and commits refreshed `README.md` and `docs/pictures/` back to `main` with `[skip ci]`.

### Changed
- **Refreshed `README.md` & `docs/pictures/`**:
  - Replaced legacy browser Web UI screenshots with 4 adaptive Dark/Light `<picture>` Desktop App screenshot pairs (Dashboard with Infinity startup badge, Enriched Lookup with 4 KPI cards, Native `QGraphicsView` Topology Map, and TCP/UDP Port Scanner with Export PDF), updated `security-*.svg` to In-Process & Strict TLS, and synchronized live metrics (`2,070` OUIs / `69` vendors, `415` ports, `31` CVEs, `20` MIBs / `318` OIDs, `17` endpoints, `100%` AST coverage).
- **Maintenance & Database Audit**:
  - Cleaned stale runtime artifacts in `main-all-os/output/`, synchronized `main-all-os/README.md`, `main-all-os/docs/USER_GUIDE.md`, and `main-all-os/docs/UPDATE_GUIDE.md`, and verified all `17` external endpoints in `ne_sources.py`.

## [2.7.1] — 2026-12-31

### Added
- **Enriched IP Intelligence (`main-all-os/ne_intel.py`)**:
  - Added offline IPinfo 4-CSV database manager (`ipinfo_location.csv`, `ipinfo_asn.csv`, `ipinfo_privacy.csv`, `company.csv` stored in gitignored `DATA_DIR/ipinfo_db/`).
  - Added live strict-TLS **IPinfo JSON API** and **VirusTotal v3 IP Intelligence API** integration with local-only credential vault (`DATA_DIR/api_keys.json`, `chmod 0600`, env var overrides `NE_SCAN_IPINFO_TOKEN` / `NE_SCAN_VT_API_KEY` — never committed or bundled).
  - Added `--online` and `--update-ipinfo` options to `lookup_tool.py`.
- **Zero-Dependency Port Scan PDF Exporter (`main-all-os/ne_pdf.py`)**:
  - Added pure-Python multi-page PDF 1.4 report exporter (`%PDF-1.4`, KPI summary cards, risk badges, TCP/UDP tables, `xref` table) routed through `ne_paths.out_path()` for read-only CWD safety.
  - Added `--pdf` and `-o *.pdf` support in `port_scanner.py`, **📄 Export PDF** button in the Desktop Port Scanner tab, and `.pdf` metadata preview in Native Report Viewer.
- **External Source Registry Expansion (`main-all-os/ne_sources.py`)**:
  - Registered token-free IPinfo sample CSV URLs and VirusTotal v3 API endpoint (`HEAD` expecting `200`/`401` when unauthenticated).

### Changed
- **Redesigned Lookup Tab Display (`main-all-os/ne_desktop/main_window.py`)**:
  - Replaced raw key-value dump with **4 KPI summary cards**, **Summary & Details** grouped table, **Threat & Privacy (VT / IPinfo)** tab, non-blocking background lookups, **API Keys** modal dialog, and **อัปเดต IPinfo DB** button.
  - Fixed Qt mnemonic underscore escaping (`&&`) on tab labels.
- **Security Guards**: Added `api_keys.json` and `ipinfo_db/` exclusions to `.gitignore`, `packaging/common.py`, `scripts/verify_and_pack.py`, and `.github/workflows/ci.yml`.

## [2.7.0] — 2026-12-30

### Added
- **Strict TLS & Bundled CA Resolution** (`main-all-os/ne_tls.py`, `pyproject.toml`):
  - Added `certifi>=2024.8.30` and `ne_tls.create_ssl_context()` (`CERT_REQUIRED`, `check_hostname=True`, `TLSv1.2+`) across App Update checks, OUI/database downloads, public IP lookups, and live server verification while preserving zero-dep CLI importability.
  - Bundled `certifi/cacert.pem` across macOS, Windows, and Linux standalone builds via `packaging/common.py`.
- **Centralized External Source Registry & Live Server Gate** (`main-all-os/ne_sources.py`):
  - Consolidated all database upstream URLs (IEEE OUI, MacVendors, IANA IPv4/IPv6/Ports, CISA KEV, NVD), GitHub update endpoints, and public network intelligence endpoints with `--check` / `--allow-rate-limit` verification integrated into `scripts/verify_and_pack.py` and CI/Release workflows.
- **Linux Standalone Packaging & Multi-Platform CI/Release** (`packaging/common.py`, `packaging/linux/build_linux_app.py`, `.github/workflows/{ci,release}.yml`):
  - Added `packaging/common.py` unifying payload staging and PyInstaller flags across macOS, Windows, and Linux.
  - Added standalone Linux PyInstaller tarball builder (`NE_Scan_v*-linux-x86_64.tar.gz`) and CI/Release build & E2E jobs for macOS, Windows, and Linux.
- **Real-App Read-Only-CWD E2E Test Suite** (`main-all-os/tests/e2e_packaged_app.py`, `main-all-os/ne_desktop/e2e_probe.py`):
  - Launches actual built executables with `cwd=/` (both with `NE_SCAN_HOME` and outside the repo with `NE_SCAN_HOME` unset), exercises all GUI tabs, Light/Dark themes, exporters, and loopback HTTPS positive/negative strict-TLS checks.
- **Antigravity `/agy-customizations` & Theme Template** (`AGENTS.md`, `GEMINI.md`, `.agents/`):
  - Installed workspace rules (`.agents/rules/ne-scan-standards.md`), skills (`ne-scan-maintenance`, `ne-scan-qa-security`, `ne-scan-release`), autonomous ship workflow (`.agents/workflows/autonomous-ship.md`), `skills.json`, autopilot plugin manifest, and installable 2027 Antigravity UI theme plugin template (`.agents/themes/ne-scan-2027/`).

### Changed
- **Read-Only CWD (`Errno 30`) Fix & Codebase Cleanup** (`main-all-os/ne_paths.py`, `network_mapper.py`, `report_generator.py`, `monitor.py`, `ne_desktop/`, `extras/`):
  - Resolved all file writers, topology/report exporters, SQLite/caches, GUI open/save dialogs, `extras/siraspaces/scp_server.py`, and `extras/CiscoIOS_v0.6/` to writable user/app directories (`DATA_DIR`/`OUTPUT_DIR`), preventing `[Errno 30] Read-only file system` when launched from `/`.
  - Removed stale runtime artifacts and consolidated shared packaging/TLS/path logic.
- **December 2026 Reference Databases** (`mac_ip_db.py`, `vuln_scanner.py`, `port_scanner.py`, `ne_toolkit/mibs.py`):
  - Updated OUI/IPv4/IPv6 datasets, 2025–2026 CVEs, modern infrastructure/DevOps/AI service ports, and MIB metadata (`2026-12`), and documented all authoritative sources in `README.md`, `main-all-os/docs/USER_GUIDE.md`, and `main-all-os/docs/UPDATE_GUIDE.md`.
- **2027 Desktop UI Theme Redesign** (`main-all-os/ne_desktop/`):
  - Redesigned Dark (**Obsidian Telemetry**) and Light (**Porcelain Precision**) themes with unified 2027 design tokens, cross-platform `ui_font()`/`mono_font()` stacks, and theme-aware custom painters across charts, radial gauges, severity badges, and topology canvas/exports.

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
