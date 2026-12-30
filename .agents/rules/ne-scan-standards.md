---
trigger: always_on
description: Coding, security, strict TLS, read-only CWD path safety, zero-dep CLI, and 100% AST coverage standards for NE_Scan.
---

# NE_Scan Engineering & Security Standards

1. **Workspace Isolation**:
   - `/Users/siraphoptee/Desktop/Tool Set` is strictly off-limits (no reads, writes, or modifications).
   - Never commit runtime artifacts (`output/`, `*.csv`, `*.log`, `*.sqlite*`, `*.pem`, `*.key`, `credential.json`, `remoteServer.json`, `oui_cache.json`, `monitor_baseline.json`, `NE_Scan.app/`).

2. **Read-Only CWD & File I/O (`ne_paths`)**:
   - Every file write (scans, reports, topology maps, PNG/SVG exports, SQLite DBs, baselines, caches, logs) MUST resolve through `ne_paths.out_path()`, `ne_paths.OUTPUT_DIR`, or `ne_paths.DATA_DIR`.
   - Never open bare relative paths for writing (fails with `Errno 30` when packaged `.app` runs with `cwd=/`).
   - GUI file dialogs (`QFileDialog`) must default to `ne_paths.DATA_DIR` (open) or `ne_paths.OUTPUT_DIR` (save).

3. **Strict TLS (`ne_tls`)**:
   - All outbound HTTPS calls (App Update checks, OUI/DB downloads, `ne_sources.py --check`, public IP lookups) MUST pass `context=ne_tls.create_ssl_context()` (`CERT_REQUIRED`, `check_hostname=True`, `TLSv1.2+`).
   - Never bypass certificate verification (`CERT_NONE` / `check_hostname=False`) for client/update/DB connections.
   - Keep `certifi` bundled in macOS, Windows, and Linux PyInstaller builds via `packaging/common.py`.

4. **Zero-Dep CLI & 100.0% AST Coverage**:
   - Core CLI modules (`main.py`, `ne_tls.py`, `ne_sources.py`, `updater.py`, `mac_ip_db.py`, scanners, `ne_toolkit/*`) MUST import cleanly without `PySide6`, `certifi`, or `paramiko` installed (lazy-import optional/runtime packages inside functions).
   - Keep `urllib.request.urlopen(...)` calls directly mockable in module namespaces where unit tests patch `<mod>.urllib.request.urlopen`.
   - Every new function/method in `main-all-os/`, `packaging/`, and `scripts/` MUST be covered by `main-all-os/tests/verify_coverage.py` (100.0% AST function coverage) with `-W error::ResourceWarning` and `-W error::SyntaxWarning`.

5. **Static Analysis, SAST & Versioning**:
   - Pass `ruff check main-all-os packaging scripts` and `bandit -c pyproject.toml -r main-all-os packaging scripts -ll -ii`.
   - Manage versions exclusively via `.venv/bin/python scripts/bump_version.py <version>`.
