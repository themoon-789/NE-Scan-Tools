# NE_Scan — Workspace Agent Contract

Operational rules and engineering guardrails for `/Users/siraphoptee/Desktop/NE_Scan` (`github.com/themoon-789/NE-Scan-Tools`).

## 1. Non-Negotiable Boundaries & Invariants

1. **Workspace Isolation**: `/Users/siraphoptee/Desktop/Tool Set` is strictly off-limits. Never read, modify, create, or delete files inside it.
2. **Read-Only CWD & Path Safety (`ne_paths`)**:
   - Packaged macOS/Windows/Linux apps may launch with `cwd=/` or a read-only install directory.
   - Route ALL runtime file I/O (reports, CSVs, topology HTML/JSON/MMD/PNG/SVG, caches, SQLite, baselines, logs) through `ne_paths` (`DATA_DIR` / `OUTPUT_DIR` / `out_path()` / `ensure_dir()`).
   - Never write to bare relative filenames without passing through `ne_paths.out_path()` (or `DATA_DIR`). Default GUI open/save dialogs to `ne_paths.DATA_DIR` / `ne_paths.OUTPUT_DIR`.
3. **Strict TLS Verification (`ne_tls`)**:
   - Every outbound HTTPS request (updater, OUI/DB updates, server checks, public IP lookups) MUST use `ne_tls.create_ssl_context()` (`ssl.CERT_REQUIRED`, `check_hostname=True`, `TLSv1.2+`).
   - Never set `ssl.CERT_NONE`, `check_hostname = False`, or bypass verification for app/database traffic.
   - Standalone builds MUST bundle `certifi` (`cacert.pem`) via `packaging/common.py`.
4. **Zero-Dependency Core CLI Preservation**:
   - Core CLI modules (`main.py`, `lookup_tool.py`, `updater.py`, scanners, `ne_toolkit/*`, `ne_tls.py`, `ne_sources.py`) MUST import cleanly with zero third-party packages (`certifi`, `PySide6`, `paramiko`, etc. must be lazy-imported inside functions).
   - Verified automatically by `test_zero_dependency_import_all_modules` in `main-all-os/tests/test_integration_hygiene.py`.
5. **Centralized Source Registry (`ne_sources`)**:
   - Define and maintain all external database, update server, and network-intel URLs in `main-all-os/ne_sources.py` (`SOURCE_ENDPOINTS`).
   - Keep `main-all-os/docs/USER_GUIDE.md` and `README.md` synchronized with all reference sources, and verify live reachability with `.venv/bin/python main-all-os/ne_sources.py --check --allow-rate-limit`.
6. **Single-Source Versioning (`scripts/bump_version.py`)**:
   - Never hand-edit version numbers across code, `pyproject.toml`, Homebrew formula, launchers, or docs.
   - Always run `.venv/bin/python scripts/bump_version.py <version>` and verify with `--check`.

## 2. Mandatory Quality, Coverage & Security Gate

Before committing, pushing, or tagging, every change MUST pass:

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
```

This canonical gate enforces:
- Version consistency (`scripts/bump_version.py --check`) and `pyproject.toml` validity
- `py_compile -W error::SyntaxWarning` across `main-all-os/`, `packaging/`, `scripts/`
- `unittest` (`-W error::ResourceWarning`) + **100.0% AST function coverage** (`main-all-os/tests/verify_coverage.py`)
- Git secret & sensitive-file guard (`credential.json`, `*.pem`, `*.key`, `*.sqlite`, private key material)
- Static analysis (`ruff check`) and SAST (`bandit -c pyproject.toml -r ... -ll -ii`)
- Live DB & update server reachability (`ne_sources.py --check --allow-rate-limit`)
- macOS PyInstaller `.app` build (`plutil -lint`, `certifi/cacert.pem` check, `--version`, bundle leak scan) and real-app `cwd=/` E2E (`main-all-os/tests/e2e_packaged_app.py`)

## 3. UI & Antigravity Theme Note

- NE_Scan Desktop uses 2027 design tokens (`Obsidian Telemetry` Dark & `Porcelain Precision` Light) in `main-all-os/ne_desktop/theme.py`. Custom painters (`widgets.py`, `topology_view.py`) must read theme tokens and use `mono_font()`/`ui_font()`.
- Antigravity UI themes are global-only (`~/.gemini/config/plugins/`); an installable theme plugin template lives in `.agents/themes/ne-scan-2027/`.

## 4. Autonomous Customizations & Ship Flow

- **Rules**: `.agents/rules/ne-scan-standards.md`
- **Skills**: `.agents/skills/ne-scan-maintenance/`, `ne-scan-qa-security/`, `ne-scan-release/`
- **Workflow**: `.agents/workflows/autonomous-ship.md` (Maintain -> QA/Security -> E2E -> Bump -> Push `main` -> Tag `v<ver>` -> Monitor multi-platform CI/Release for macOS, Windows, Linux).
