# GEMINI.md — NE_Scan Project Instructions

Context instructions for Gemini/Antigravity agents working in `/Users/siraphoptee/Desktop/NE_Scan`.

## Core Guardrails
- **Off-Limits Directory**: Never read, modify, or write inside `/Users/siraphoptee/Desktop/Tool Set`.
- **Writable I/O Only**: All runtime writes must resolve via `main-all-os/ne_paths.py` (`OUTPUT_DIR`, `DATA_DIR`, `out_path()`) so packaged apps run cleanly from `cwd=/`.
- **Strict TLS**: Use `ne_tls.create_ssl_context()` (`CERT_REQUIRED`, `check_hostname=True`, `TLSv1.2+`) for every HTTPS call; bundle `certifi` in all PyInstaller builds via `packaging/common.py`.
- **Zero-Dep CLI**: Keep core CLI modules importable without third-party packages (`certifi`, `PySide6`, `paramiko` lazy-imported inside functions).
- **100.0% AST Coverage & Clean Warnings**: Every function in `main-all-os/`, `packaging/`, and `scripts/` must be covered by unit tests (`verify_coverage.py`) with zero `ResourceWarning` or `SyntaxWarning`, plus passing `ruff` and `bandit -ll -ii`.
- **Centralized Sources & Versioning**: Register external URLs in `main-all-os/ne_sources.py` (`--check --allow-rate-limit`), and update versions solely via `scripts/bump_version.py`.

## Primary Commands
- **Full Gate (Test + Coverage + Lint + Security + Servers + Mac Pack + `cwd=/` E2E)**:
  ```bash
  QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
  ```
- **Fast Offline Dev Gate**:
  ```bash
  QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py --skip-pack --skip-e2e --skip-server-check
  ```
- **Version Bump & Check**:
  ```bash
  .venv/bin/python scripts/bump_version.py <version>
  .venv/bin/python scripts/bump_version.py --check
  ```

## Autonomous Workflows & Skills
- End-to-end release pipeline: `.agents/workflows/autonomous-ship.md`
- Specialized skills: `.agents/skills/ne-scan-maintenance/`, `.agents/skills/ne-scan-qa-security/`, `.agents/skills/ne-scan-release/`
- Always-on standards: `.agents/rules/ne-scan-standards.md`
