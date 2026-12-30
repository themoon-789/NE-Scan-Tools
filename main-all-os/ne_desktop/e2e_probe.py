#!/usr/bin/env python3
"""
NE_Scan Desktop — Packaged Executable In-Process E2E Probe
===========================================================
Executed inside the built standalone executable via:
    NE_Scan --run-module ne_desktop/e2e_probe.py

Verifies under offscreen Qt + read-only CWD:
  1. Writable path resolution (`ne_paths.get_base_dir`, `OUTPUT_DIR`, `DATA_DIR`)
  2. `NEScanMainWindow` creation, live Dark <-> Light switching across all 12 tabs,
     and zero QSS parse errors
  3. All exporters & local DBs (`save_topology_outputs`, `generate_html_map`,
     `export_csv_dialog`, `export_png_dialog`, `export_svg_dialog`,
     `generate_html_report_task`, `generate_html_report`, `port_scanner`,
     `vuln_scanner`, `monitor`, `mac_ip_db`, `ToolkitDatabase`)
  4. Loopback HTTPS strict-TLS verification (`updater._fetch_json`,
     `mac_ip_db.update_oui_cache`, `ne_sources.verify_endpoints`)
  5. Negative TLS verification (`--negative-tls` / `NE_SCAN_E2E_NEG_TLS=1`) proving
     untrusted CAs are strictly rejected with `CERTIFICATE_VERIFY_FAILED`
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any


def _ensure_bundle_on_path() -> None:
    """Ensure the bundle / core directory is importable on sys.path."""
    here_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if here_parent not in sys.path:
        sys.path.insert(0, here_parent)


_ensure_bundle_on_path()

from PySide6.QtCore import qInstallMessageHandler  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import mac_ip_db  # noqa: E402
import monitor  # noqa: E402
import ne_paths  # noqa: E402
import ne_sources  # noqa: E402
import ne_tls  # noqa: E402
import network_mapper  # noqa: E402
import port_scanner  # noqa: E402
import report_generator  # noqa: E402
import updater  # noqa: E402
import vuln_scanner  # noqa: E402
from ne_desktop import main_window, workers  # noqa: E402
from ne_toolkit.db import ToolkitDatabase  # noqa: E402


def _assert_in_dir(file_path: str, expected_dir: str, label: str) -> str:
    """Assert `file_path` exists, is non-empty, and resides inside `expected_dir`."""
    if not file_path:
        raise RuntimeError(f"{label}: empty file path")
    real_file = os.path.realpath(file_path)
    real_dir = os.path.realpath(expected_dir)
    try:
        common = os.path.commonpath([real_dir, real_file])
    except ValueError as exc:
        raise RuntimeError(f"{label}: path {real_file} not inside {real_dir}") from exc
    if common != real_dir or real_file == real_dir:
        raise RuntimeError(f"{label}: path {real_file} escaped {real_dir}")
    if not os.path.isfile(real_file) or os.path.getsize(real_file) <= 0:
        raise RuntimeError(f"{label}: missing or empty file at {real_file}")
    return real_file


def _probe_paths() -> dict[str, Any]:
    """Verify writable OUTPUT_DIR/DATA_DIR resolution and TLS CA bundle discovery."""
    base_dir = os.path.abspath(ne_paths.get_base_dir())
    out_dir = os.path.abspath(ne_paths.OUTPUT_DIR)
    data_dir = os.path.abspath(ne_paths.DATA_DIR)
    ne_paths.ensure_dir(out_dir)
    ne_paths.ensure_dir(data_dir)

    if not ne_paths._is_writable_dir(out_dir):
        raise RuntimeError(f"OUTPUT_DIR is not writable: {out_dir}")
    if not ne_paths._is_writable_dir(data_dir):
        raise RuntimeError(f"DATA_DIR is not writable: {data_dir}")

    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""

    if cwd and os.path.realpath(cwd) in (
        os.path.realpath(base_dir),
        os.path.realpath(out_dir),
        os.path.realpath(data_dir),
    ):
        raise RuntimeError(f"Writable dirs must not resolve to read-only CWD: {cwd}")

    ca_bundle = ne_tls.resolve_ca_bundle()
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise RuntimeError(f"Resolved CA bundle does not exist: {ca_bundle}")

    return {
        "cwd": cwd,
        "base_dir": base_dir,
        "output_dir": out_dir,
        "data_dir": data_dir,
        "ca_bundle": ca_bundle,
        "frozen": bool(getattr(sys, "frozen", False)),
    }


def _probe_ui_and_exporters() -> dict[str, Any]:
    """Exercise NEScanMainWindow, 12 tabs, Dark<->Light switching, exporters, and DBs."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    created_app = False
    if app is None:
        app = QApplication([])
        created_app = True

    qt_msgs: list[str] = []
    prev_handler = qInstallMessageHandler(lambda _t, _c, msg: qt_msgs.append(str(msg)))
    win = None
    try:
        win = main_window.NEScanMainWindow(app, initial_theme="dark")
        win.show()
        app.processEvents()

        startup_overlay_visible = bool(win.startup_overlay.isVisible())
        if not startup_overlay_visible:
            raise RuntimeError("StartupInfinityOverlay did not display on initial win.show()")
        win.dismiss_startup_overlay(immediate=True)
        app.processEvents()

        tab_count = win.nav_list.count()
        page_count = win.pages.count()
        if tab_count != 12 or page_count != 12:
            raise RuntimeError(f"Expected 12 sidebar tabs/pages, got {tab_count}/{page_count}")

        tab_titles = [win.nav_list.item(i).text() for i in range(tab_count)]
        themes_applied: list[str] = []
        for mode in ("dark", "light", "dark"):
            resolved = win.set_theme_mode(mode)
            themes_applied.append(resolved)
            for idx in range(tab_count):
                win.nav_list.setCurrentRow(idx)
                app.processEvents()

        qss_errors = [
            m
            for m in qt_msgs
            if "Could not parse stylesheet" in m or "Unknown property" in m
        ]
        if qss_errors:
            raise RuntimeError(f"QSS warnings/errors detected: {qss_errors}")

        topo: dict[str, Any] = {
            "meta": {"network_name": "E2E_Lab", "target": "127.0.0.0/24", "gateway_ip": "127.0.0.1"},
            "nodes": [
                {
                    "id": "gw",
                    "ip": "127.0.0.1",
                    "mac": "00:00:0C:01:02:03",
                    "vendor": "Cisco Systems, Inc",
                    "hostname": "gw.e2e.local",
                    "os": "IOS XE",
                    "role": "gateway",
                    "role_label": "Gateway",
                    "rtt_ms": 1.2,
                    "open_ports": [{"port": 443, "service": "https"}],
                },
                {
                    "id": "node2",
                    "ip": "127.0.0.2",
                    "mac": "BC:24:11:AA:BB:CC",
                    "vendor": "Proxmox Server Solutions GmbH",
                    "hostname": "pve.e2e.local",
                    "os": "Linux",
                    "role": "server",
                    "role_label": "Server",
                    "rtt_ms": 2.4,
                    "open_ports": [{"port": 8006, "service": "proxmox"}],
                },
            ],
            "edges": [{"source": "gw", "target": "node2"}],
        }

        saved_topo = workers.save_topology_outputs(topo, network_name="E2E_Lab")
        topo_html = _assert_in_dir(
            os.path.join(ne_paths.OUTPUT_DIR, saved_topo["html_file"]),
            ne_paths.OUTPUT_DIR,
            "save_topology_outputs.html",
        )
        topo_json = _assert_in_dir(
            os.path.join(ne_paths.OUTPUT_DIR, saved_topo["json_file"]),
            ne_paths.OUTPUT_DIR,
            "save_topology_outputs.json",
        )
        topo_mmd = _assert_in_dir(
            os.path.join(ne_paths.OUTPUT_DIR, saved_topo["mermaid_file"]),
            ne_paths.OUTPUT_DIR,
            "save_topology_outputs.mmd",
        )

        bare_map = _assert_in_dir(
            network_mapper.generate_html_map(topo, "e2e_bare_map.html"),
            ne_paths.OUTPUT_DIR,
            "generate_html_map(bare)",
        )

        win.net_table.set_rows(
            [
                {"ip": "127.0.0.1", "mac": "00:00:0C:01:02:03", "vendor": "Cisco", "status": "ONLINE"},
                {"ip": "127.0.0.2", "mac": "BC:24:11:AA:BB:CC", "vendor": "Proxmox", "status": "ONLINE"},
            ]
        )
        csv_file = _assert_in_dir(
            win.net_table.export_csv_dialog(out_path="e2e_bare_table.csv"),
            ne_paths.OUTPUT_DIR,
            "export_csv_dialog",
        )

        win.topology_tab._on_map_ready(
            {
                "topo": topo,
                "devices": workers.extract_map_devices(topo),
                "node_count": len(topo["nodes"]),
            }
        )
        png_file = _assert_in_dir(
            win.topology_tab.export_png_dialog(out_path="e2e_bare_topo.png"),
            ne_paths.OUTPUT_DIR,
            "export_png_dialog",
        )
        svg_file = _assert_in_dir(
            win.topology_tab.export_svg_dialog(out_path="e2e_bare_topo.svg"),
            ne_paths.OUTPUT_DIR,
            "export_svg_dialog",
        )

        vuln_findings = [
            {
                "severity": "INFO",
                "module": "E2E",
                "title": "Loopback E2E Probe Finding",
                "description": "Synthetic finding for report rendering",
                "recommendation": "None",
            }
        ]
        vuln_scanner.export_report("127.0.0.1", vuln_findings, 0.1, "e2e_vuln.json")
        vuln_json = _assert_in_dir(
            os.path.join(ne_paths.OUTPUT_DIR, "e2e_vuln.json"),
            ne_paths.OUTPUT_DIR,
            "vuln_scanner.export_report",
        )
        cve_findings: list[dict[str, Any]] = []
        vuln_scanner.check_known_cves("127.0.0.1", [], cve_findings)

        rep_res = workers.generate_html_report_task("e2e_vuln.json")
        report_html = _assert_in_dir(rep_res["path"], ne_paths.OUTPUT_DIR, "generate_html_report_task")
        direct_report_html = _assert_in_dir(
            report_generator.generate_html_report(vuln_json, "e2e_bare_report.html"),
            ne_paths.OUTPUT_DIR,
            "generate_html_report(bare)",
        )

        parsed_ports = port_scanner.parse_ports("80,443")
        if parsed_ports != [80, 443]:
            raise RuntimeError(f"port_scanner.parse_ports unexpected: {parsed_ports}")
        port_scanner.export_results(
            "127.0.0.1",
            [{"port": 80, "state": "open", "service": "http", "banner": ""}],
            "e2e_ports.json",
        )
        ports_json = _assert_in_dir(
            os.path.join(ne_paths.OUTPUT_DIR, "e2e_ports.json"),
            ne_paths.OUTPUT_DIR,
            "port_scanner.export_results",
        )
        pdf_res = workers.export_port_scan_pdf_task(
            "127.0.0.1",
            [{"port": 80, "state": "open", "service": "http", "banner": "nginx"}],
            udp_results=[{"port": 53, "state": "open|filtered", "service": "dns", "banner": ""}],
            preset="quick",
            output_path="e2e_ports.pdf",
        )
        ports_pdf = _assert_in_dir(pdf_res["path"], ne_paths.OUTPUT_DIR, "export_port_scan_pdf_task")
        with open(ports_pdf, "rb") as pdf_fh:
            pdf_bytes = pdf_fh.read()
        if not pdf_bytes.startswith(b"%PDF-1.4") or not pdf_bytes.rstrip().endswith(b"%%EOF"):
            raise RuntimeError(f"Generated PDF invalid header/footer: {ports_pdf}")

        with ToolkitDatabase() as db:
            snap = db.save_config_snapshot("e2e-sw1", "hostname e2e-sw1\n", device_ip="127.0.0.1", tags=["e2e"])
            loaded_snap = db.get_config_snapshot(snap["id"])
            if not loaded_snap or loaded_snap["device_name"] != "e2e-sw1":
                raise RuntimeError("SQLite config snapshot CRUD failed")
            db.update_config_snapshot(snap["id"], notes="updated")
            db.delete_config_snapshot(snap["id"])

            db.upsert_ipam_subnet("10.99.0.0/24", name="E2E-Lab")
            db.upsert_ipam_entry("10.99.0.10", subnet_cidr="10.99.0.0/24", status="used")
            if db.get_ipam_entry("10.99.0.10") is None:
                raise RuntimeError("SQLite IPAM CRUD failed")
            db.delete_ipam_entry("10.99.0.10")
            db.delete_ipam_subnet("10.99.0.0/24")

            db.insert_syslog("127.0.0.1", "E2E syslog probe")
            if not db.query_syslog(source_ip="127.0.0.1"):
                raise RuntimeError("SQLite syslog CRUD failed")
            db.clear_syslog()
            db_path = db.db_path
        sqlite_file = _assert_in_dir(db_path, ne_paths.DATA_DIR, "ToolkitDatabase")

        mac_info = mac_ip_db.analyze_mac("00:00:0C:11:22:33")
        ip_info = mac_ip_db.classify_ip("8.8.8.8")
        subnet_info = mac_ip_db.calculate_subnet("192.168.10.0/24", include_subnets=2)
        lk_res = workers.perform_lookup("192.168.10.0/24", include_subnets=2)
        lk_ip = workers.perform_lookup("8.8.8.8")
        if not (mac_info["valid"] and ip_info["valid"] and subnet_info["valid"] and lk_res["ok"] and lk_ip["ok"]):
            raise RuntimeError("mac_ip_db lookup verification failed")
        if len((lk_ip.get("display") or {}).get("cards") or []) != 4:
            raise RuntimeError("Expected 4 formatted KPI cards from enriched lookup")

        baseline_sample = {"127.0.0.1": {"mac": "00:00:0C:01:02:03", "os": "Linux"}}
        monitor.save_baseline(baseline_sample)
        loaded_baseline = monitor.load_baseline()
        if "127.0.0.1" not in loaded_baseline:
            raise RuntimeError("monitor baseline load/save failed")
        baseline_file = _assert_in_dir(
            os.path.join(ne_paths.DATA_DIR, "monitor_baseline.json"),
            ne_paths.DATA_DIR,
            "monitor_baseline.json",
        )
        mon_events_path = monitor.out_path("e2e_monitor_events.json")
        with open(mon_events_path, "w", encoding="utf-8") as fh:
            json.dump([{"event": "E2E_PROBE", "ip": "127.0.0.1"}], fh)
        mon_events_file = _assert_in_dir(mon_events_path, ne_paths.OUTPUT_DIR, "monitor_events")

        listed_count = win.report_viewer.refresh_files()
        if listed_count < 6:
            raise RuntimeError(f"Expected >= 6 output files in report_viewer, got {listed_count}")

        return {
            "tabs": tab_count,
            "tab_titles": tab_titles,
            "themes_applied": themes_applied,
            "startup_overlay_visible": startup_overlay_visible,
            "report_viewer_files": listed_count,
            "artifacts": {
                "topo_html": topo_html,
                "topo_json": topo_json,
                "topo_mmd": topo_mmd,
                "bare_map": bare_map,
                "csv": csv_file,
                "png": png_file,
                "svg": svg_file,
                "vuln_json": vuln_json,
                "report_html": report_html,
                "direct_report_html": direct_report_html,
                "ports_json": ports_json,
                "ports_pdf": ports_pdf,
                "sqlite_db": sqlite_file,
                "monitor_baseline": baseline_file,
                "monitor_events": mon_events_file,
            },
        }
    finally:
        qInstallMessageHandler(prev_handler)
        if win is not None:
            win.quit_application()
            app.processEvents()
        if created_app:
            app.processEvents()


def _probe_https_positive(https_base: str) -> dict[str, Any]:
    """Verify strict-TLS loopback HTTPS updater, OUI download, and ne_sources.verify_endpoints."""
    base = https_base.rstrip("/")
    rel_data = updater._fetch_json(f"{base}/releases", timeout=5)
    if not isinstance(rel_data, list) or not rel_data or "tag_name" not in rel_data[0]:
        raise RuntimeError(f"Unexpected /releases payload: {rel_data!r}")

    commit_data = updater._fetch_json(f"{base}/commits/main", timeout=5)
    if not isinstance(commit_data, dict) or not commit_data.get("sha"):
        raise RuntimeError(f"Unexpected /commits/main payload: {commit_data!r}")

    oui_count, oui_path = mac_ip_db.update_oui_cache(url=f"{base}/oui.csv", timeout=5)
    if oui_count < 1:
        raise RuntimeError(f"Expected >= 1 OUI entry from loopback CSV, got {oui_count}")
    oui_file = _assert_in_dir(oui_path, ne_paths.DATA_DIR, "oui_cache.json")

    endpoints = (
        ne_sources.SourceEndpoint(
            id="e2e_releases",
            category="app_update",
            name="E2E Releases",
            url=f"{base}/releases",
            probe_url=f"{base}/releases",
            method="GET",
            expected_status=(200,),
            payload_type="json",
        ),
        ne_sources.SourceEndpoint(
            id="e2e_commits",
            category="app_update",
            name="E2E Commits",
            url=f"{base}/commits/main",
            probe_url=f"{base}/commits/main",
            method="GET",
            expected_status=(200,),
            payload_type="json",
        ),
        ne_sources.SourceEndpoint(
            id="ieee_oui_csv",
            category="database",
            name="E2E OUI CSV",
            url=f"{base}/oui.csv",
            probe_url=f"{base}/oui.csv",
            method="GET",
            expected_status=(200,),
            payload_type="csv",
        ),
        ne_sources.SourceEndpoint(
            id="e2e_ipinfo",
            category="network_intel",
            name="E2E IPinfo",
            url=f"{base}/ipinfo.json",
            probe_url=f"{base}/ipinfo.json",
            method="GET",
            expected_status=(200,),
            payload_type="json",
        ),
    )

    saved_endpoints = ne_sources.SOURCE_ENDPOINTS
    ne_sources.SOURCE_ENDPOINTS = endpoints
    try:
        summary = ne_sources.verify_endpoints(timeout=5.0)
    finally:
        ne_sources.SOURCE_ENDPOINTS = saved_endpoints

    if not summary.get("ok") or summary.get("passed_count") != len(endpoints):
        raise RuntimeError(f"ne_sources.verify_endpoints failed: {summary!r}")

    return {
        "latest_tag": rel_data[0]["tag_name"],
        "commit_sha": commit_data["sha"],
        "oui_count": oui_count,
        "oui_cache_path": oui_file,
        "endpoints_passed": summary["passed_count"],
    }


def _probe_https_negative(https_base: str) -> dict[str, Any]:
    """Verify untrusted HTTPS CA is strictly rejected with CERTIFICATE_VERIFY_FAILED."""
    base = https_base.rstrip("/")
    ctx = ne_tls.create_ssl_context()
    req = urllib.request.Request(f"{base}/releases", method="GET")
    rejected_exc: Exception | None = None
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:  # noqa: S310
            resp.read(64)
    except (ssl.SSLCertVerificationError, urllib.error.URLError) as exc:
        rejected_exc = exc

    if rejected_exc is None:
        raise RuntimeError("Negative TLS probe failed: untrusted certificate was accepted!")

    err_text = str(rejected_exc)
    reason = getattr(rejected_exc, "reason", None)
    is_cert_err = (
        isinstance(rejected_exc, ssl.SSLCertVerificationError)
        or isinstance(reason, ssl.SSLCertVerificationError)
        or "CERTIFICATE_VERIFY_FAILED" in err_text
    )
    if not is_cert_err:
        raise RuntimeError(f"Expected SSLCertVerificationError/CERTIFICATE_VERIFY_FAILED, got: {err_text}")

    ep = ne_sources.SourceEndpoint(
        id="e2e_neg_releases",
        category="app_update",
        name="E2E Untrusted TLS",
        url=f"{base}/releases",
        probe_url=f"{base}/releases",
        method="GET",
        expected_status=(200,),
        payload_type="json",
    )
    saved_endpoints = ne_sources.SOURCE_ENDPOINTS
    ne_sources.SOURCE_ENDPOINTS = (ep,)
    try:
        neg_summary = ne_sources.verify_endpoints(timeout=5.0)
    finally:
        ne_sources.SOURCE_ENDPOINTS = saved_endpoints

    if neg_summary.get("ok"):
        raise RuntimeError("ne_sources.verify_endpoints unexpectedly succeeded on untrusted TLS!")

    return {
        "rejected": True,
        "error": err_text,
        "verify_endpoints_error": neg_summary["results"][0].get("error"),
    }


def run_probe(
    negative_tls: bool = False,
    https_base: str | None = None,
    report_path: str | None = None,
) -> dict[str, Any]:
    """Execute the packaged-app E2E probe and optionally write a JSON summary report."""
    eff_neg = bool(negative_tls or os.environ.get("NE_SCAN_E2E_NEG_TLS", "").strip() == "1")
    eff_base = (https_base if https_base is not None else os.environ.get("NE_SCAN_E2E_HTTPS_BASE", "")).strip()
    eff_report = (report_path if report_path is not None else os.environ.get("NE_SCAN_E2E_REPORT", "")).strip()

    paths_info = _probe_paths()
    result: dict[str, Any] = {
        "ok": True,
        "mode": "negative_tls" if eff_neg else "full",
        "paths": paths_info,
    }

    if eff_neg:
        if not eff_base:
            raise RuntimeError("NE_SCAN_E2E_HTTPS_BASE is required for --negative-tls mode")
        result["negative_tls"] = _probe_https_negative(eff_base)
    else:
        result["ui_and_exporters"] = _probe_ui_and_exporters()
        if eff_base:
            result["https_positive"] = _probe_https_positive(eff_base)

    if eff_report:
        parent = os.path.dirname(eff_report)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(eff_report, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)

    return result


def _configure_utf8_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 on Windows consoles when supported."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                continue


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `e2e_probe.py`."""
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="NE_Scan Packaged App E2E Probe")
    parser.add_argument("--negative-tls", action="store_true", help="Assert untrusted HTTPS CA is rejected")
    parser.add_argument("--https-base", default=None, help="Loopback HTTPS base URL")
    parser.add_argument("--report", default=None, help="Path to write JSON probe summary")
    args = parser.parse_args(argv)

    try:
        summary = run_probe(
            negative_tls=args.negative_tls,
            https_base=args.https_base,
            report_path=args.report,
        )
    except Exception as exc:
        err_payload = {"ok": False, "error": str(exc)}
        rep_target = (args.report or os.environ.get("NE_SCAN_E2E_REPORT", "")).strip()
        if rep_target:
            parent = os.path.dirname(rep_target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(rep_target, "w", encoding="utf-8") as fh:
                json.dump(err_payload, fh, indent=2, ensure_ascii=False)
        print(json.dumps(err_payload, ensure_ascii=True), file=sys.stderr)
        return 1

    print(json.dumps(summary, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
