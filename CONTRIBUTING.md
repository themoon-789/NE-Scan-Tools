# Contributing to NE_Scan

Thank you for contributing! NE_Scan follows a **Lean Enterprise DevSecOps** workflow with **Python 3.11+** and **Zero External Core Dependencies**.

## Workflow
1. Create a branch from `main`:
   - `feat/<short-name>` for new features
   - `fix/<short-name>` for bug fixes
   - `docs/<short-name>` for documentation updates
2. Keep core runtime code **stdlib-only** (optional libraries belong strictly in `extras/` or `[project.optional-dependencies]`).
3. Keep version numbers centralized in `main-all-os/mac_ip_db.py` (`APP_VERSION`) and mirrored in `pyproject.toml`.
4. Never commit sensitive files (`credential.json`, `remoteServer.json`, `devices_ip.txt`, `*.pem`, `*.log`, `*.csv`, `output/`).

## Local Quality Gates (Run Before Opening a PR)
```bash
cd main-all-os
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 tests/verify_coverage.py   # Must stay 100.0%
```

Optional dev checks (matching GitHub Actions CI):
```bash
pip install ruff bandit mypy build
ruff check main-all-os mac-os/build_mac_app.py
bandit -c pyproject.toml -r main-all-os mac-os/build_mac_app.py -ll -ii
```

## Versioning & Releases
Follow Semantic Versioning (`vMAJOR.MINOR.PATCH`). See [main-all-os/docs/UPDATE_GUIDE.md](main-all-os/docs/UPDATE_GUIDE.md) and [main-all-os/docs/SDLC_ARCHITECTURE.md](main-all-os/docs/SDLC_ARCHITECTURE.md).
