---
name: ne-scan-maintenance
description: >-
  Autonomous maintenance workflow for NE_Scan: research and update built-in
  databases (OUI/IP, CVEs, service ports, MIBs), synchronize ne_sources.py,
  clean stale runtime artifacts, verify docs, and check live source endpoints.
  Use when asked to update databases, clean/optimize the repo, or audit sources.
---

# NE_Scan Maintenance & Database Update Runbook

Use this skill to keep built-in reference datasets current, clean stale runtime files, optimize shared helpers, and verify upstream source reachability.

## 1. Clean Stale Runtime Artifacts & Verify Isolation

1. Confirm `/Users/siraphoptee/Desktop/Tool Set` is completely untouched.
2. Check for untracked runtime files in `main-all-os/output/`, `main-all-os/data/`, `main-all-os/extras/siraspaces/`, or root (`*.csv`, `*.log`, `*.sqlite*`, `monitor_baseline.json`, `oui_cache.json`, `.DS_Store`) and remove stale scratch outputs without touching tracked code or user fixtures.
3. Verify `git status` shows no sensitive files or stray artifacts.

## 2. Research & Update Built-in Databases

1. **MAC/OUI & IP Ranges (`main-all-os/mac_ip_db.py`)**:
   - Verify/refresh `OUI_DATABASE`, `SPECIAL_IP_RANGES`, and `KNOWN_IP_SERVICES` against IEEE OUI and IANA IPv4/IPv6 special registries (`YYYY-MM` `DB_UPDATED`).
   - Keep entries sorted, deduplicated, and formatted cleanly.
2. **Known CVEs & Vulnerability Checks (`main-all-os/vuln_scanner.py`)**:
   - Research current NVD / CISA KEV advisories and update `KNOWN_CVES` (`CVE_DB_UPDATED`) using safe, non-destructive `banner_match` or passive `http_path` checks and accurate `https://nvd.nist.gov/vuln/detail/...` URLs.
3. **Service Ports (`main-all-os/port_scanner.py`)**:
   - Audit `SERVICE_PORTS` (`PORTS_DB_UPDATED`) against IANA service ports and modern infrastructure/network services.
4. **SNMP MIBs (`main-all-os/ne_toolkit/mibs.py`)**:
   - Verify OID integrity and update `MIB_DB_UPDATED` if modified.

## 3. Centralize & Verify External Source Registry

1. Ensure all upstream database, update server, and public network-intel URLs are registered in `main-all-os/ne_sources.py` (`SOURCE_ENDPOINTS`) using `https://` and strict TLS (`ne_tls.create_ssl_context()`).
2. Update `main-all-os/docs/USER_GUIDE.md`, `main-all-os/docs/UPDATE_GUIDE.md`, and `README.md` so all database reference sources and update dates match `ne_sources.py`.
3. Run live endpoint verification:
   ```bash
   .venv/bin/python main-all-os/ne_sources.py --check --allow-rate-limit
   ```

## 4. Validate Unit Tests & 100% AST Coverage

1. Update or add unit tests in `main-all-os/tests/` (`test_mac_ip_db.py`, `test_vuln_scanner.py`, `test_port_scanner.py`, `test_ne_sources.py`, `test_integration_hygiene.py`) for every added function or dataset invariant.
2. Run:
   ```bash
   cd main-all-os && QT_QPA_PLATFORM=offscreen ../.venv/bin/python tests/verify_coverage.py -v
   ```
   Confirm `100.0%` AST function coverage and zero warnings.
