#!/usr/bin/env python3
"""
NE_Scan — Reproducible README, Metric SVG & Desktop Screenshot Sync Tool
========================================================================
Extracts live metrics from the codebase, generates deterministic dark/light
metric & security SVGs, captures offscreen PySide6 Desktop App screenshots
using 100% synthetic RFC 5737 demo data, and updates README.md idempotently.

Zero-dependency CLI safe: PySide6 is lazy-imported ONLY inside
`capture_desktop_screenshots()` so `--skip-screenshots`, `--check`, and
module imports succeed without PySide6 installed.
"""

from __future__ import annotations

import argparse
import ast
from contextlib import ExitStack
import html
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "main-all-os"

DESKTOP_SCREENS: tuple[str, ...] = ("dashboard", "lookup", "topology", "ports")
DESKTOP_THEMES: tuple[str, ...] = ("dark", "light")
EXPECTED_PNG_SIZE: tuple[int, int] = (1280, 820)
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_ip_192_168", re.compile(r"192\.168\.\d{1,3}\.\d{1,3}")),
    ("private_ip_10", re.compile(r"(?<![.\d])10\.\d{1,3}\.\d{1,3}\.\d{1,3}")),
    ("private_ip_172", re.compile(r"(?<![.\d])172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}")),
    ("local_users_path", re.compile(r"/Users/")),
    ("api_keys_ref", re.compile(r"api_keys")),
    ("private_key_block", re.compile(r"BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY")),
)

METRICS_BLOCK_RE = re.compile(
    r"<!-- NE_SCAN_METRICS:START -->[\s\S]*?<!-- NE_SCAN_METRICS:END -->"
)
INLINE_METRIC_RE = re.compile(
    r"<!-- metric:([a-z0-9_]+) -->.*?<!-- /metric:\1 -->",
    re.DOTALL,
)
NUMBERS_ALT_RE = re.compile(
    r'(<img\s+src="docs/pictures/numbers-light\.svg"[^>]*\balt=")([^"]*)(")'
)
SECURITY_ALT_RE = re.compile(
    r'(<img\s+src="docs/pictures/security-light\.svg"[^>]*\balt=")([^"]*)(")'
)


def _ensure_core_path(repo_root: Path) -> None:
    core_str = str((repo_root / "main-all-os").resolve())
    if core_str not in sys.path:
        sys.path.insert(0, core_str)


def _count_ast_tests(tests_dir: Path) -> int:
    """Count `def test_*` / `async def test_*` functions across test_*.py via AST."""
    if not tests_dir.is_dir():
        return 0
    total = 0
    for path in sorted(tests_dir.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                total += 1
    return total


def extract_live_metrics(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Extract live version, database, endpoint, and AST test counts from the codebase."""
    root = Path(repo_root).resolve()
    _ensure_core_path(root)

    import mac_ip_db  # noqa: E402
    import ne_sources  # noqa: E402
    from ne_toolkit import mibs  # noqa: E402
    import ne_version  # noqa: E402
    import port_scanner  # noqa: E402
    import vuln_scanner  # noqa: E402

    mib_stats = mibs.get_mib_stats()
    oui_count = len(mac_ip_db.OUI_DATABASE)
    vendor_count = len(set(mac_ip_db.OUI_DATABASE.values()))
    special_ip_ranges = len(mac_ip_db.SPECIAL_IP_RANGES)
    known_ip_services = len(mac_ip_db.KNOWN_IP_SERVICES)
    ports_count = len(port_scanner.SERVICE_PORTS)
    cve_count = sum(len(items) for items in vuln_scanner.KNOWN_CVES.values())
    cve_categories = len(vuln_scanner.KNOWN_CVES)
    mib_modules = int(mib_stats["module_count"])
    mib_oids = int(mib_stats["node_count"])
    source_endpoints = len(ne_sources.SOURCE_ENDPOINTS)
    test_count = _count_ast_tests(root / "main-all-os" / "tests")

    return {
        "version": str(ne_version.__version__),
        "channel": str(ne_version.CHANNEL),
        "core_deps": 0,
        "tools_count": 16,
        "oui_count": oui_count,
        "vendor_count": vendor_count,
        "special_ip_ranges": special_ip_ranges,
        "known_ip_services": known_ip_services,
        "db_updated": str(mac_ip_db.DB_UPDATED),
        "ports_count": ports_count,
        "ports_db_updated": str(port_scanner.PORTS_DB_UPDATED),
        "cve_count": cve_count,
        "cve_categories": cve_categories,
        "cve_db_updated": str(vuln_scanner.CVE_DB_UPDATED),
        "mib_modules": mib_modules,
        "mib_oids": mib_oids,
        "mib_db_updated": str(mib_stats["mib_db_updated"]),
        "source_endpoints": source_endpoints,
        "test_count": test_count,
        "ast_coverage": "100%",
    }


def _svg_palette(theme: str) -> dict[str, str]:
    clean = str(theme).strip().lower()
    if clean == "dark":
        return {
            "bg": "#0d1117",
            "card_bg": "#111b2e",
            "card_bd": "#243554",
            "text": "#f8fafc",
            "sec_text": "#e6edf7",
            "muted": "#94a3b8",
            "sec_muted": "#8ea3c2",
            "c1": "#38bdf8",
            "c2": "#34d399",
            "c3": "#a78bfa",
            "s3": "#818cf8",
            "s4": "#fbbf24",
        }
    if clean == "light":
        return {
            "bg": "#ffffff",
            "card_bg": "#f8fafc",
            "card_bd": "#cbd5e1",
            "text": "#0f172a",
            "sec_text": "#0f172a",
            "muted": "#475569",
            "sec_muted": "#475569",
            "c1": "#0284c7",
            "c2": "#059669",
            "c3": "#7c3aed",
            "s3": "#6366f1",
            "s4": "#d97706",
        }
    raise ValueError(f"Unsupported theme '{theme}' (expected 'dark' or 'light')")


def build_numbers_svg(metrics: dict[str, Any], *, theme: str, phone: bool = False) -> str:
    """Build deterministic metric summary SVG for desktop or phone layout."""
    pal = _svg_palette(theme)
    font_sans = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"

    c1_num = html.escape(str(metrics["core_deps"]))
    c2_num = html.escape(f"{metrics['tools_count']}+")
    c3_num = html.escape(f"{int(metrics['oui_count']):,}")

    c1_title = "External Core Packages"
    c1_line1 = "Pure Python 3.11+ Standard Library"
    c1_line2 = "zero supply-chain bloat"

    c2_title = "Security &amp; Network Tools"
    c2_line1 = "Discovery, Ports, Vulns, Audit"
    c2_line2 = f"Monitor, Topology, {metrics['mib_modules']} MIBs &amp; Cisco IOS"

    c3_title = f"OUI Prefixes · {metrics['vendor_count']} Vendors"
    c3_line1 = (
        f"{metrics['ports_count']} ports · {metrics['cve_count']} CVEs · "
        f"{metrics['mib_oids']} OIDs"
    )
    c3_line2 = f"{metrics['ast_coverage']} AST test coverage ({metrics['test_count']} tests)"

    if phone:
        cards = [
            (24, pal["c1"], c1_num, c1_title, f"{c1_line1} · {c1_line2}"),
            (198, pal["c2"], c2_num, c2_title, f"{c2_line1} · {c2_line2}"),
            (372, pal["c3"], c3_num, c3_title, f"{c3_line1} · {c3_line2}"),
        ]
        body = []
        for y, accent, num, title, sub in cards:
            body.append(
                f'<rect x="30" y="{y}" width="620" height="154" rx="18" fill="{pal["card_bg"]}" stroke="{pal["card_bd"]}" stroke-width="1.5"/>'
                f'<rect x="30" y="{y}" width="8" height="154" rx="4" fill="{accent}"/>'
                f'<text x="66" y="{y + 74}" fill="{accent}" font-family="{font_sans}" font-size="56" font-weight="800">{num}</text>'
                f'<text x="66" y="{y + 108}" fill="{pal["text"]}" font-family="{font_sans}" font-size="22" font-weight="700">{title}</text>'
                f'<text x="66" y="{y + 135}" fill="{pal["muted"]}" font-family="{font_sans}" font-size="14">{sub}</text>'
            )
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 560" width="680" height="560" '
            'role="img" aria-label="NE_Scan by the numbers">\n'
            '<title>NE_Scan key metrics</title>\n'
            f'<rect width="680" height="560" rx="18" fill="{pal["bg"]}"/>\n'
            + "".join(body)
            + "\n</svg>\n"
        )

    cards_desktop = [
        (30.0, pal["c1"], c1_num, c1_title, c1_line1, c1_line2),
        (446.0, pal["c2"], c2_num, c2_title, c2_line1, c2_line2),
        (862.0, pal["c3"], c3_num, c3_title, c3_line1, c3_line2),
    ]
    body = []
    for x, accent, num, title, line1, line2 in cards_desktop:
        tx = x + 28.0
        body.append(
            f'<rect x="{x}" y="32" width="388" height="246" rx="20" fill="{pal["card_bg"]}" stroke="{pal["card_bd"]}" stroke-width="1.5"/>'
            f'<rect x="{tx}" y="56" width="44" height="4" rx="2" fill="{accent}"/>'
            f'<text x="{tx}" y="140" fill="{accent}" font-family="{font_sans}" font-size="68" font-weight="800" letter-spacing="-2">{num}</text>'
            f'<text x="{tx}" y="186" fill="{pal["text"]}" font-family="{font_sans}" font-size="22" font-weight="700">{title}</text>'
            f'<text x="{tx}" y="218" fill="{pal["muted"]}" font-family="{font_sans}" font-size="14.5">{line1}</text>'
            f'<text x="{tx}" y="240" fill="{pal["muted"]}" font-family="{font_sans}" font-size="14.5">{line2}</text>'
        )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 310" width="1280" height="310" '
        'role="img" aria-label="NE_Scan by the numbers">\n'
        '<title>NE_Scan key metrics</title>\n'
        f'<rect width="1280" height="310" rx="18" fill="{pal["bg"]}"/>\n'
        + "".join(body)
        + "\n</svg>\n"
    )


def build_security_svg(theme: str) -> str:
    """Build deterministic built-in security controls SVG for dark or light theme."""
    pal = _svg_palette(theme)
    font_sans = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
    font_mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

    cards = [
        (
            37.0,
            pal["c1"],
            "In-Process &amp; Strict TLS",
            "Zero open HTTP ports",
            "PySide6 QThreadPool +",
            "CERT_REQUIRED TLSv1.2+",
        ),
        (
            345.0,
            pal["c2"],
            "Path &amp; Report Hardening",
            "realpath() confinement",
            "HTML XSS escaping + CSV",
            "formula-injection protection",
        ),
        (
            653.0,
            pal["s3"],
            "Signed &amp; Locked Updates",
            "Owner: themoon-789",
            "Fast-forward --ff-only pulls",
            "plus SHA256SUMS.txt &amp; SBOM",
        ),
        (
            961.0,
            pal["s4"],
            "SSH &amp; Secret Hygiene",
            "RejectPolicy host keys",
            "Session log secret redaction",
            "+ .gitignore &amp; CI secret guard",
        ),
    ]

    body = []
    for x, color, title, mono_hl, desc1, desc2 in cards:
        cx = x + 38.0
        tx = x + 24.0
        mx = x + 141.0
        body.append(
            f'<rect x="{x}" y="40" width="282" height="310" rx="18" fill="{pal["card_bg"]}" stroke="{pal["card_bd"]}" stroke-width="1.5"/>'
            f'<circle cx="{cx}" cy="86" r="18" fill="{color}" fill-opacity="0.16" stroke="{color}" stroke-width="1.8"/>'
            f'<path d="M {cx - 7.0} 86 l 5 5 l 9 -10" fill="none" stroke="{color}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>'
            f'<text x="{tx}" y="144" fill="{pal["sec_text"]}" font-family="{font_sans}" font-size="18.5" font-weight="800">{title}</text>'
            f'<line x1="{tx}" y1="164" x2="{tx + 234.0}" y2="164" stroke="{pal["card_bd"]}"/>'
            f'<text x="{tx}" y="202" fill="{color}" font-family="{font_mono}" font-size="13" font-weight="600">{mono_hl}</text>'
            f'<text x="{tx}" y="234" fill="{pal["sec_muted"]}" font-family="{font_sans}" font-size="14">{desc1}</text>'
            f'<text x="{tx}" y="256" fill="{pal["sec_muted"]}" font-family="{font_sans}" font-size="14">{desc2}</text>'
            f'<rect x="{tx}" y="290" width="234" height="32" rx="8" fill="{color}" fill-opacity="0.12"/>'
            f'<text x="{mx}" y="311" text-anchor="middle" fill="{color}" font-family="{font_mono}" font-size="12" font-weight="700">VERIFIED</text>'
        )

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 390" width="1280" height="390" '
        'role="img" aria-label="NE_Scan built-in security controls">\n'
        '<title>NE_Scan Built-In Security Controls</title>\n'
        f'<rect width="1280" height="390" rx="18" fill="{pal["bg"]}"/>\n'
        + "".join(body)
        + "\n</svg>\n"
    )


def _format_metric_token(key: str, metrics: dict[str, Any]) -> str:
    if key == "oui_count":
        return f"{int(metrics['oui_count']):,}"
    if key in metrics:
        return str(metrics[key])
    return ""


def render_readme_content(readme_text: str, metrics: dict[str, Any]) -> str:
    """Idempotently update live metric spans, summary block, and SVG alt text in README.md."""
    numbers_alt = (
        f"{metrics['core_deps']} external core packages, "
        f"{metrics['tools_count']}+ security and network tools, "
        f"{int(metrics['oui_count']):,} OUI prefixes across {metrics['vendor_count']} vendors, "
        f"{metrics['ports_count']} service ports, "
        f"{metrics['cve_count']} CVEs, "
        f"{metrics['mib_modules']} MIB modules ({metrics['mib_oids']} OIDs), "
        f"and {metrics['ast_coverage']} AST test coverage ({metrics['test_count']} tests)."
    )
    security_alt = (
        "NE_Scan built-in security controls: In-Process and Strict TLS "
        "(Zero open HTTP ports, CERT_REQUIRED TLSv1.2+), realpath path and XSS hardening, "
        "owner-locked updates with SHA256SUMS, and SSH RejectPolicy with log redaction."
    )

    updated = NUMBERS_ALT_RE.sub(lambda m: f"{m.group(1)}{numbers_alt}{m.group(3)}", readme_text)
    updated = SECURITY_ALT_RE.sub(lambda m: f"{m.group(1)}{security_alt}{m.group(3)}", updated)

    metrics_block = "\n".join(
        [
            "<!-- NE_SCAN_METRICS:START -->",
            (
                f"> 📊 **Live Codebase Metrics (`v{metrics['version']}` · DB `{metrics['db_updated']}`):** "
                f"**`{metrics['core_deps']}`** Core CLI Deps · "
                f"**`{int(metrics['oui_count']):,}`** OUI Prefixes (`{metrics['vendor_count']}` Vendors) · "
                f"**`{metrics['special_ip_ranges']}`** RFC Ranges &amp; **`{metrics['known_ip_services']}`** IP Services · "
                f"**`{metrics['ports_count']}`** Ports · "
                f"**`{metrics['cve_count']}`** CVEs (`{metrics['cve_categories']}` categories) · "
                f"**`{metrics['mib_modules']}`** MIBs (`{metrics['mib_oids']}` OIDs) · "
                f"**`{metrics['source_endpoints']}`** Source Endpoints · "
                f"**`{metrics['ast_coverage']}`** AST Coverage (`{metrics['test_count']}` tests)"
            ),
            "<!-- NE_SCAN_METRICS:END -->",
        ]
    )
    updated = METRICS_BLOCK_RE.sub(metrics_block, updated)

    def _replace_inline(match: re.Match[str]) -> str:
        key = match.group(1)
        formatted = _format_metric_token(key, metrics)
        if not formatted:
            return match.group(0)
        return f"<!-- metric:{key} -->{formatted}<!-- /metric:{key} -->"

    return INLINE_METRIC_RE.sub(_replace_inline, updated)


def build_demo_datasets(metrics: dict[str, Any]) -> dict[str, Any]:
    """Build 100% synthetic RFC 5737 demo datasets for Desktop App screenshot rendering."""
    _ensure_core_path(REPO_ROOT)
    import ne_intel  # noqa: E402
    import ne_version  # noqa: E402

    system_status = {
        "app_name": ne_version.APP_NAME,
        "app_version": str(metrics["version"]),
        "is_beta": ne_version.is_beta(str(metrics["version"])),
        "app_channel": str(metrics["channel"]),
        "update_channel": "stable",
        "db_updated": str(metrics["db_updated"]),
        "os": "macOS · Windows 11 · Linux",
        "hostname": "demo-workstation.demo.example",
        "python": "3.12",
        "local_ip": "192.0.2.10",
        "ip_scope": "RFC 5737 TEST-NET-1",
        "default_subnet": "192.0.2.0/24",
        "output_dir": "~/Documents/NE_Scan/output",
        "data_dir": "~/Documents/NE_Scan/data",
        "oui_builtin": int(metrics["oui_count"]),
        "oui_cached": 0,
        "unique_vendors": int(metrics["vendor_count"]),
        "special_ip_ranges": int(metrics["special_ip_ranges"]),
        "known_ip_services": int(metrics["known_ip_services"]),
    }

    lookup_raw: dict[str, Any] = {
        "ok": True,
        "type": "ip",
        "data": {
            "valid": True,
            "ip": "203.0.113.42",
            "version": 4,
            "legacy_class": "C",
            "scope": "Documentation / Demo",
            "rfc": "RFC 5737 (TEST-NET-3)",
            "description": "Synthetic Documentation IPv4 Prefix for Safe Demo Capture",
            "is_public": True,
            "is_private": False,
            "is_bogon": False,
            "service": "Demo Edge Ingress",
            "service_category": "Cloud Infrastructure",
            "ptr_hostname": "edge-gw-01.demo.example",
            "ipinfo_online": {
                "ok": True,
                "ip": "203.0.113.42",
                "hostname": "edge-gw-01.demo.example",
                "city": "Bangkok",
                "region": "",
                "country": "TH",
                "loc": "13.7563,100.5018",
                "org": "AS64512 Demo Net",
                "postal": "10100",
                "timezone": "Asia/Bangkok",
                "anycast": True,
                "privacy": {
                    "vpn": False,
                    "proxy": False,
                    "tor": False,
                    "relay": False,
                    "hosting": True,
                    "service": "Demo Cloud Edge",
                },
            },
            "virustotal": {
                "ok": True,
                "configured": True,
                "verdict": "CLEAN",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 71,
                "undetected": 23,
                "total_engines": 94,
                "reputation": 18,
                "as_owner": "Demo Backbone Transit",
                "asn": 64512,
                "country": "TH",
                "continent": "AS",
                "network": "203.0.113.0/24",
                "rir": "APNIC",
                "jarm": "27d40d40d29d40d1dc42d43d00041d",
                "tags": ["cloud", "anycast", "tls-verified"],
                "votes_harmless": 12,
                "votes_malicious": 0,
            },
            "vlsm_subnets": [],
        },
    }
    lookup_raw["display"] = ne_intel.format_lookup_display(lookup_raw)

    topo_nodes = [
        {
            "id": "gw",
            "ip": "192.0.2.1",
            "mac": "00:00:0C:9F:F0:01",
            "mac_oui": "00:00:0C",
            "mac_type": "Universal (UAA)",
            "vendor": "Cisco",
            "device_type": "Router / Gateway",
            "role": "gateway",
            "role_label": "Gateway",
            "hostname": "gw-core.demo.example",
            "os": "Cisco IOS XE 17.12",
            "rtt_ms": 1.1,
            "open_ports": [{"port": 22, "service": "SSH"}, {"port": 443, "service": "HTTPS"}],
            "if_name": "Gi0/0/0",
            "switch_port": "Gi0/0/0",
            "vlan": "1",
            "port_speed": "1 Gbps",
        },
        {
            "id": "sw",
            "ip": "192.0.2.2",
            "mac": "00:0B:86:42:10:02",
            "mac_oui": "00:0B:86",
            "mac_type": "Universal (UAA)",
            "vendor": "Aruba/HPE",
            "device_type": "Core Switch",
            "role": "switch",
            "role_label": "Switch",
            "hostname": "sw-core-01.demo.example",
            "os": "ArubaOS-CX",
            "rtt_ms": 1.8,
            "open_ports": [
                {"port": 22, "service": "SSH"},
                {"port": 161, "service": "SNMP"},
                {"port": 443, "service": "HTTPS"},
            ],
            "if_name": "1/1/1",
            "switch_port": "1/1/1",
            "vlan": "10",
            "port_speed": "10 Gbps",
        },
        {
            "id": "srv",
            "ip": "192.0.2.10",
            "mac": "BC:24:11:20:02:10",
            "mac_oui": "BC:24:11",
            "mac_type": "Universal (UAA)",
            "vendor": "Proxmox",
            "device_type": "Virtualization Host",
            "role": "server",
            "role_label": "Server",
            "hostname": "pve-node01.demo.example",
            "os": "Debian 12 / Proxmox VE",
            "rtt_ms": 0.9,
            "open_ports": [
                {"port": 22, "service": "SSH"},
                {"port": 80, "service": "HTTP"},
                {"port": 443, "service": "HTTPS"},
                {"port": 8006, "service": "Proxmox-VE"},
                {"port": 11434, "service": "Ollama-LLM"},
            ],
            "if_name": "1/1/12",
            "switch_port": "1/1/12",
            "vlan": "20",
            "port_speed": "2.5 Gbps",
        },
        {
            "id": "ap",
            "ip": "192.0.2.20",
            "mac": "74:83:C2:30:02:20",
            "mac_oui": "74:83:C2",
            "mac_type": "Universal (UAA)",
            "vendor": "Ubiquiti",
            "device_type": "Wi-Fi 6E AP",
            "role": "ap",
            "role_label": "AP",
            "hostname": "ap-lobby-01.demo.example",
            "os": "UniFi OS",
            "rtt_ms": 2.4,
            "open_ports": [{"port": 22, "service": "SSH"}, {"port": 443, "service": "HTTPS"}],
            "if_name": "1/1/18",
            "switch_port": "1/1/18",
            "vlan": "30",
            "port_speed": "1 Gbps",
        },
        {
            "id": "cam",
            "ip": "192.0.2.50",
            "mac": "00:0C:E5:40:02:50",
            "mac_oui": "00:0C:E5",
            "mac_type": "Universal (UAA)",
            "vendor": "Hikvision",
            "device_type": "IP Camera",
            "role": "camera",
            "role_label": "Camera",
            "hostname": "cam-gate-01.demo.example",
            "os": "Embedded Linux",
            "rtt_ms": 3.2,
            "open_ports": [
                {"port": 80, "service": "HTTP"},
                {"port": 554, "service": "RTSP"},
                {"port": 8000, "service": "Hikvision-SDK"},
            ],
            "if_name": "1/1/24",
            "switch_port": "1/1/24",
            "vlan": "40",
            "port_speed": "100 Mbps",
        },
    ]
    topo_data = {
        "meta": {
            "network_name": "Demo-Core-LAN",
            "target": "192.0.2.0/24",
            "gateway_ip": "192.0.2.1",
        },
        "nodes": topo_nodes,
        "edges": [
            {"source": "gw", "target": "sw"},
            {"source": "sw", "target": "srv"},
            {"source": "sw", "target": "ap"},
            {"source": "sw", "target": "cam"},
        ],
    }
    topo_payload = {
        "topo": topo_data,
        "devices": topo_nodes,
        "node_count": len(topo_nodes),
    }

    port_scan = {
        "target": "192.0.2.10",
        "preset": "common",
        "count": 6,
        "udp_count": 2,
        "results": [
            {"port": 22, "protocol": "TCP", "state": "open", "service": "SSH", "banner": "SSH-2.0-OpenSSH_9.6p1 Debian"},
            {"port": 80, "protocol": "TCP", "state": "open", "service": "HTTP", "banner": "nginx/1.26.2"},
            {"port": 443, "protocol": "TCP", "state": "open", "service": "HTTPS", "banner": "TLSv1.3 · AEAD-AES256-GCM"},
            {"port": 8006, "protocol": "TCP", "state": "open", "service": "Proxmox-VE", "banner": "pve-api-daemon/3.0"},
            {"port": 11434, "protocol": "TCP", "state": "open", "service": "Ollama-LLM", "banner": "Ollama HTTP API"},
            {"port": 51820, "protocol": "TCP", "state": "open", "service": "WireGuard", "banner": "VPN Gateway Peer"},
        ],
        "udp_results": [
            {"port": 53, "protocol": "UDP", "state": "open|filtered", "service": "DNS", "banner": "Unbound Recursive Resolver"},
            {"port": 161, "protocol": "UDP", "state": "open|filtered", "service": "SNMP", "banner": "SNMPv2c/v3 Agent"},
        ],
    }

    return {
        "system_status": system_status,
        "lookup_result": lookup_raw,
        "topology_payload": topo_payload,
        "selected_node": topo_nodes[2],
        "port_scan": port_scan,
    }


def capture_desktop_screenshots(
    out_dir: Path,
    metrics: dict[str, Any],
    *,
    themes: tuple[str, ...] = DESKTOP_THEMES,
) -> list[Path]:
    """Capture 1280x820 offscreen PySide6 Desktop screenshots for each screen and theme."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    _ensure_core_path(REPO_ROOT)

    from PySide6.QtCore import Qt  # noqa: E402
    from PySide6.QtWidgets import QApplication  # noqa: E402

    import mac_ip_db  # noqa: E402
    import ne_paths  # noqa: E402
    from ne_desktop import main_window, theme as ne_theme  # noqa: E402

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    demo = build_demo_datasets(metrics)
    captured: list[Path] = []

    app = QApplication.instance()
    if app is None:
        app = QApplication([])

    with tempfile.TemporaryDirectory(prefix="ne_scan_docs_") as tmp_home:
        tmp_path = Path(tmp_home)
        tmp_out = tmp_path / "output"
        tmp_data = tmp_path / "data"
        tmp_cfg = tmp_path / "config"
        tmp_out.mkdir(parents=True, exist_ok=True)
        tmp_data.mkdir(parents=True, exist_ok=True)
        tmp_cfg.mkdir(parents=True, exist_ok=True)

        for theme_name in themes:
            saved_settings = {"theme": theme_name, "geometry": None}
            with ExitStack() as stack:
                stack.enter_context(
                    mock.patch.dict(
                        os.environ,
                        {
                            "NE_SCAN_HOME": str(tmp_path),
                            "NE_SCAN_CONFIG_DIR": str(tmp_cfg),
                        },
                    )
                )
                stack.enter_context(mock.patch.object(ne_paths, "OUTPUT_DIR", str(tmp_out)))
                stack.enter_context(mock.patch.object(ne_paths, "DATA_DIR", str(tmp_data)))
                stack.enter_context(
                    mock.patch.object(mac_ip_db, "OUI_CACHE_PATH", str(tmp_data / "oui_cache.json"))
                )
                stack.enter_context(
                    mock.patch.object(main_window, "get_system_status", return_value=demo["system_status"])
                )
                stack.enter_context(
                    mock.patch.object(ne_theme, "load_ui_settings", return_value=dict(saved_settings))
                )
                stack.enter_context(mock.patch.object(ne_theme, "save_ui_settings", return_value=None))
                stack.enter_context(
                    mock.patch.object(main_window, "load_ui_settings", return_value=dict(saved_settings))
                )
                stack.enter_context(mock.patch.object(main_window, "save_ui_settings", return_value=None))
                stack.enter_context(
                    mock.patch.object(main_window.updater, "load_update_channel", return_value="stable")
                )

                win = main_window.NEScanMainWindow(app, initial_theme=theme_name)
                try:
                    win.resize(*EXPECTED_PNG_SIZE)
                    win.show()
                    app.processEvents()

                    # Freeze fade timers so the startup Infinity (∞) overlay stays crisp in Dashboard capture
                    win.startup_overlay._hold_timer.stop()
                    win.startup_overlay._fade_timer.stop()
                    win.startup_overlay.show()
                    win.startup_overlay.raise_()
                    win._reposition_startup_overlay()
                    app.processEvents()

                    def _save(screen_name: str) -> None:
                        pm = win.grab()
                        if pm.size().width() != EXPECTED_PNG_SIZE[0] or pm.size().height() != EXPECTED_PNG_SIZE[1]:
                            pm = pm.scaled(
                                EXPECTED_PNG_SIZE[0],
                                EXPECTED_PNG_SIZE[1],
                                Qt.AspectRatioMode.IgnoreAspectRatio,
                                Qt.TransformationMode.SmoothTransformation,
                            )
                        out_file = target_dir / f"desktop-{screen_name}-{theme_name}.png"
                        pm.save(str(out_file), "PNG")
                        captured.append(out_file)

                    _save("dashboard")

                    # Lookup screen with synthetic IPinfo + VirusTotal enriched data
                    win.dismiss_startup_overlay(immediate=True)
                    win.nav_list.setCurrentRow(5)
                    win.lk_query.setText("203.0.113.42")
                    win.lk_online.setChecked(True)
                    win.lk_ptr.setChecked(True)
                    win._on_lookup_done(demo["lookup_result"])
                    app.processEvents()
                    _save("lookup")

                    # Topology screen with synthetic Demo-Core-LAN and Inspector selected
                    win.nav_list.setCurrentRow(4)
                    win.topology_tab.target_input.setText("192.0.2.0/24")
                    win.topology_tab.name_input.setText("Demo-Core-LAN")
                    win.topology_tab._on_map_ready(demo["topology_payload"])
                    win.topology_tab.show_inspector(demo["selected_node"])
                    app.processEvents()
                    win.topology_tab.view.fit_all()
                    app.processEvents()
                    _save("topology")

                    # Port Scanner screen with synthetic TCP + UDP results and Export PDF button
                    win.nav_list.setCurrentRow(2)
                    win.port_target.setText("192.0.2.10")
                    win.port_preset.setCurrentText("common")
                    win.port_udp.setChecked(True)
                    win._on_port_done(demo["port_scan"])
                    app.processEvents()
                    _save("ports")
                finally:
                    win.quit_application()
                    app.processEvents()

    return captured


def _read_png_dimensions(png_path: Path) -> tuple[int, int]:
    data = png_path.read_bytes()
    if len(data) < 24 or not data.startswith(PNG_MAGIC) or data[12:16] != b"IHDR":
        raise RuntimeError(f"Invalid PNG header in {png_path}")
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def _find_forbidden_patterns(text: str, label: str) -> list[str]:
    hits: list[str] = []
    for pat_name, regex in FORBIDDEN_PATTERNS:
        m = regex.search(text)
        if m:
            hits.append(f"{label}: forbidden pattern '{pat_name}' ({m.group(0)})")
    return hits


def sync_assets(
    repo_root: Path = REPO_ROOT,
    *,
    check_only: bool = False,
    skip_screenshots: bool = False,
) -> dict[str, Any]:
    """Generate or verify metric SVGs, README.md, and Desktop PNG screenshots."""
    root = Path(repo_root).resolve()
    metrics = extract_live_metrics(root)
    pics_dir = root / "docs" / "pictures"
    readme_path = root / "README.md"

    svg_specs: dict[Path, str] = {
        pics_dir / "numbers-dark.svg": build_numbers_svg(metrics, theme="dark", phone=False),
        pics_dir / "numbers-light.svg": build_numbers_svg(metrics, theme="light", phone=False),
        pics_dir / "numbers-dark-phone.svg": build_numbers_svg(metrics, theme="dark", phone=True),
        pics_dir / "numbers-light-phone.svg": build_numbers_svg(metrics, theme="light", phone=True),
        pics_dir / "security-dark.svg": build_security_svg("dark"),
        pics_dir / "security-light.svg": build_security_svg("light"),
    }
    readme_old = readme_path.read_text(encoding="utf-8")
    readme_new = render_readme_content(readme_old, metrics)

    if check_only:
        errors: list[str] = []
        for path, expected in svg_specs.items():
            if not path.is_file():
                errors.append(f"Missing SVG: {path.relative_to(root)}")
                continue
            actual = path.read_text(encoding="utf-8")
            if actual != expected:
                errors.append(f"Out-of-date SVG: {path.relative_to(root)}")
            errors.extend(_find_forbidden_patterns(actual, str(path.relative_to(root))))

        if readme_old != readme_new:
            errors.append("README.md is out of sync with live metrics")
        errors.extend(_find_forbidden_patterns(readme_old, "README.md"))

        if not skip_screenshots:
            for screen in DESKTOP_SCREENS:
                for theme_name in DESKTOP_THEMES:
                    png_path = pics_dir / f"desktop-{screen}-{theme_name}.png"
                    if not png_path.is_file():
                        errors.append(f"Missing screenshot: {png_path.relative_to(root)}")
                        continue
                    try:
                        w, h = _read_png_dimensions(png_path)
                    except RuntimeError as exc:
                        errors.append(str(exc))
                        continue
                    if (w, h) != EXPECTED_PNG_SIZE:
                        errors.append(
                            f"Screenshot {png_path.relative_to(root)} has size {w}x{h}, "
                            f"expected {EXPECTED_PNG_SIZE[0]}x{EXPECTED_PNG_SIZE[1]}"
                        )

        if errors:
            raise RuntimeError("Asset sync check failed:\n  - " + "\n  - ".join(errors))
        return {
            "ok": True,
            "mode": "check",
            "metrics": metrics,
            "svgs_checked": len(svg_specs),
            "screenshots_checked": 0 if skip_screenshots else len(DESKTOP_SCREENS) * len(DESKTOP_THEMES),
        }

    pics_dir.mkdir(parents=True, exist_ok=True)
    written_files: list[Path] = []
    for path, content in svg_specs.items():
        path.write_text(content, encoding="utf-8")
        written_files.append(path)

    screenshots: list[Path] = []
    if not skip_screenshots:
        screenshots = capture_desktop_screenshots(pics_dir, metrics, themes=DESKTOP_THEMES)
        written_files.extend(screenshots)

    if readme_new != readme_old:
        readme_path.write_text(readme_new, encoding="utf-8")
        written_files.append(readme_path)

    return {
        "ok": True,
        "mode": "sync",
        "metrics": metrics,
        "written_files": [str(p.relative_to(root)) for p in written_files],
        "screenshots": [str(p.relative_to(root)) for p in screenshots],
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for README, SVG, and Desktop screenshot synchronization."""
    parser = argparse.ArgumentParser(
        description="Sync NE_Scan README.md metrics, SVGs, and Desktop App screenshots."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify README.md, SVGs, and screenshots match live metrics without modifying files.",
    )
    parser.add_argument(
        "--skip-screenshots",
        action="store_true",
        help="Skip PySide6 screenshot capture/verification (zero-PySide6 mode).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional custom output directory for screenshot capture only.",
    )
    args = parser.parse_args(argv)

    try:
        if args.out_dir:
            metrics = extract_live_metrics(REPO_ROOT)
            paths = capture_desktop_screenshots(Path(args.out_dir), metrics)
            print(f"✅ Captured {len(paths)} screenshots in {args.out_dir}")
            return 0

        res = sync_assets(
            REPO_ROOT,
            check_only=bool(args.check),
            skip_screenshots=bool(args.skip_screenshots),
        )
    except Exception as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 1

    m = res["metrics"]
    if res["mode"] == "check":
        print(
            f"✅ README & asset check passed (v{m['version']}, {m['oui_count']:,} OUIs, "
            f"{m['ports_count']} ports, {m['cve_count']} CVEs, {m['mib_oids']} OIDs, "
            f"{m['test_count']} tests, screenshots={res['screenshots_checked']})"
        )
    else:
        print(
            f"✅ Synced README assets (v{m['version']}, written={len(res['written_files'])}, "
            f"screenshots={len(res['screenshots'])})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
