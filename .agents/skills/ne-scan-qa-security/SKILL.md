---
name: ne-scan-qa-security
description: >-
  Autonomous QA, security, strict TLS, 100% AST coverage, real-app cwd=/ E2E,
  and Light/Dark UI screenshot verification for NE_Scan. Use before every
  release or after any code, packaging, TLS, path, or UI change.
---

# NE_Scan QA, Security & Real-App E2E Runbook

Execute all quality, security, packaging, and UI gates cleanly without bypassing TLS verification or AST coverage.

## 1. Static Analysis, SAST & Hygiene Audit

1. Verify `pyproject.toml` and version consistency:
   ```bash
   .venv/bin/python scripts/bump_version.py --check
   ```
2. Compile check with `SyntaxWarning` as error:
   ```bash
   .venv/bin/python -W error::SyntaxWarning -m py_compile main-all-os/*.py packaging/*/*.py scripts/*.py
   ```
3. Run `ruff`, `bandit`, and secret/sensitive-file guard:
   ```bash
   .venv/bin/ruff check main-all-os packaging scripts
   .venv/bin/bandit -c pyproject.toml -r main-all-os packaging scripts -ll -ii
   ```
4. Audit TLS call sites: confirm no `ssl.CERT_NONE` or `check_hostname = False` exists outside intentional target-device audit inspection in `vuln_scanner.py`.

## 2. Unit Tests & 100.0% AST Function Coverage

```bash
cd main-all-os
QT_QPA_PLATFORM=offscreen ../.venv/bin/python -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py"
QT_QPA_PLATFORM=offscreen ../.venv/bin/python tests/verify_coverage.py
```
Ensure `100.0%` across `main-all-os/`, `packaging/`, and `scripts/`, including `test_zero_dependency_import_all_modules`.

## 3. Canonical Verify, Server Check, Mac Pack & `cwd=/` E2E Gate

Run the full verification and packaging pipeline:
```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/verify_and_pack.py
```
Confirm all 10 steps pass:
- Version check, `pyproject.toml`, `py_compile`, unit tests, 100% AST coverage
- Git secret guard, `ruff`, `bandit`
- `ne_sources.py --check --allow-rate-limit`
- `mac-os/NE_Scan.app` build (`plutil -lint`, `certifi/cacert.pem` present, `--version`, 0 leaked sensitive files)
- `main-all-os/tests/e2e_packaged_app.py --app mac-os/NE_Scan.app`:
  - Launches built app with `cwd=/` (both with `NE_SCAN_HOME` and outside repo with `NE_SCAN_HOME` unset)
  - Exercises all tabs, exporters (HTML map, CSV, PNG, SVG, HTML report), lookup, loopback HTTPS OUI/update checks (positive CA + negative untrusted TLS failure check)

## 4. Light & Dark 2027 Theme Visual Inspection

When `main-all-os/ne_desktop/` changes:
1. Capture Light (`porcelain`) and Dark (`obsidian`) screenshots across tabs under `QT_QPA_PLATFORM=offscreen` into a temporary scratch directory (never commit screenshots to the repo).
2. Inspect rendered PNGs with multimodal vision checking:
   - WCAG AA contrast & legibility across charts, radial gauges, topology nodes, badges, and buttons
   - Zero text clipping, truncated headers, or widget overlap at `1280x820`
   - Consistent 2027 tokens, radii, spacing, and typography across both themes.
