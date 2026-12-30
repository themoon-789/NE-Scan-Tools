#!/usr/bin/env python3
"""
NE_Scan — Centralized External Source & Update Server Registry
===============================================================
Single Source of Truth for external database references, application update
endpoints, public network intelligence endpoints, and strict-TLS reachability
verification (`--check`).

Zero external dependencies: Python Standard Library + `ne_tls` + `ne_version`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable

import ne_tls
import ne_version


@dataclass(frozen=True)
class SourceEndpoint:
    """Metadata and probe specification for an external NE_Scan endpoint."""

    id: str
    category: str  # "database" | "app_update" | "network_intel" | "reference"
    name: str
    url: str
    probe_url: str
    method: str = "HEAD"
    expected_status: tuple[int, ...] = (200, 301, 302)
    required_in_gate: bool = True
    description: str = ""
    payload_type: str = "any"  # "json" | "csv" | "html" | "text" | "any"


DEFAULT_GITHUB_REPO = "themoon-789/NE-Scan-Tools"
DEFAULT_GITHUB_BRANCH = "main"

IEEE_OUI_CSV_URL = "https://standards-oui.ieee.org/oui/oui.csv"
ONLINE_OUI_API_URL = "https://api.macvendors.com/{mac}"
IANA_IPV4_SPECIAL_URL = (
    "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
)
IANA_IPV6_SPECIAL_URL = (
    "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"
)
IANA_SERVICE_PORTS_URL = (
    "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"
)
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_BASE_URL = "https://nvd.nist.gov/vuln/detail/"

GITHUB_API_BASE = "https://api.github.com"
GITHUB_WEB_BASE = "https://github.com"
GITHUB_API_RELEASES = f"{GITHUB_API_BASE}/repos/{DEFAULT_GITHUB_REPO}/releases?per_page=5"
GITHUB_API_COMMITS = f"{GITHUB_API_BASE}/repos/{DEFAULT_GITHUB_REPO}/commits/{DEFAULT_GITHUB_BRANCH}"
GITHUB_RELEASES_WEB = f"{GITHUB_WEB_BASE}/{DEFAULT_GITHUB_REPO}/releases"

IPINFO_JSON_URL = "https://ipinfo.io/json"
IPINFO_IP_API_URL = "https://ipinfo.io/{ip}/json"
IPINFO_SAMPLE_LOCATION_URL = "https://ipinfo.io/data/sample/ipinfo_location.csv"
IPINFO_SAMPLE_ASN_URL = "https://ipinfo.io/data/sample/ipinfo_asn.csv"
IPINFO_SAMPLE_PRIVACY_URL = "https://ipinfo.io/data/sample/ipinfo_privacy.csv"
IPINFO_SAMPLE_COMPANY_URL = "https://ipinfo.io/data/sample/company.csv"
VIRUSTOTAL_IP_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
IPIFY_API_URL = "https://api.ipify.org"


SOURCE_ENDPOINTS: tuple[SourceEndpoint, ...] = (
    # ─── Built-in Database Upstream Sources ─────────────────────────
    SourceEndpoint(
        id="ieee_oui_csv",
        category="database",
        name="IEEE Registration Authority OUI CSV",
        url=IEEE_OUI_CSV_URL,
        probe_url=IEEE_OUI_CSV_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="Official IEEE MA-L OUI vendor assignment registry used by mac_ip_db --update-oui.",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="macvendors_api",
        category="database",
        name="MacVendors Online OUI API",
        url=ONLINE_OUI_API_URL,
        probe_url="https://api.macvendors.com/00:00:0C:00:00:00",
        method="GET",
        expected_status=(200,),
        required_in_gate=False,
        description="On-demand MAC vendor lookup fallback API (advisory due to public rate limits).",
        payload_type="text",
    ),
    SourceEndpoint(
        id="iana_ipv4_special",
        category="database",
        name="IANA IPv4 Special-Purpose Registry",
        url=IANA_IPV4_SPECIAL_URL,
        probe_url=IANA_IPV4_SPECIAL_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="Authoritative IANA IPv4 special-purpose/RFC range registry.",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="iana_ipv6_special",
        category="database",
        name="IANA IPv6 Special-Purpose Registry",
        url=IANA_IPV6_SPECIAL_URL,
        probe_url=IANA_IPV6_SPECIAL_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="Authoritative IANA IPv6 special-purpose/RFC range registry.",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="iana_service_ports",
        category="database",
        name="IANA Service Names & Port Numbers",
        url=IANA_SERVICE_PORTS_URL,
        probe_url=IANA_SERVICE_PORTS_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="Authoritative IANA TCP/UDP port and service name assignments.",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="cisa_kev",
        category="database",
        name="CISA Known Exploited Vulnerabilities (KEV)",
        url=CISA_KEV_URL,
        probe_url=CISA_KEV_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="CISA KEV JSON catalog backing vulnerability database updates.",
        payload_type="json",
    ),
    SourceEndpoint(
        id="nvd_cve_web",
        category="database",
        name="NIST NVD CVE Reference Portal",
        url=NVD_CVE_BASE_URL,
        probe_url=f"{NVD_CVE_BASE_URL}CVE-2024-6387",
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="NIST National Vulnerability Database CVE detail reference portal.",
        payload_type="html",
    ),
    SourceEndpoint(
        id="ipinfo_sample_location",
        category="database",
        name="IPinfo Location Sample CSV",
        url=IPINFO_SAMPLE_LOCATION_URL,
        probe_url=IPINFO_SAMPLE_LOCATION_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=False,
        description="IPinfo IP-to-location sample dataset (city, region, country, lat/lon, timezone).",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="ipinfo_sample_asn",
        category="database",
        name="IPinfo ASN Sample CSV",
        url=IPINFO_SAMPLE_ASN_URL,
        probe_url=IPINFO_SAMPLE_ASN_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=False,
        description="IPinfo IP-to-ASN sample dataset (ASN, domain, name, type, country).",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="ipinfo_sample_privacy",
        category="database",
        name="IPinfo Privacy Sample CSV",
        url=IPINFO_SAMPLE_PRIVACY_URL,
        probe_url=IPINFO_SAMPLE_PRIVACY_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=False,
        description="IPinfo privacy detection sample dataset (VPN, proxy, Tor, relay, hosting).",
        payload_type="csv",
    ),
    SourceEndpoint(
        id="ipinfo_sample_company",
        category="database",
        name="IPinfo Company Sample CSV",
        url=IPINFO_SAMPLE_COMPANY_URL,
        probe_url=IPINFO_SAMPLE_COMPANY_URL,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=False,
        description="IPinfo IP-to-company sample dataset (range, org name, domain, ASN).",
        payload_type="csv",
    ),
    # ─── Application Update Servers ─────────────────────────────────
    SourceEndpoint(
        id="github_api_releases",
        category="app_update",
        name="GitHub Releases API",
        url=GITHUB_API_RELEASES,
        probe_url=GITHUB_API_RELEASES,
        method="GET",
        expected_status=(200,),
        required_in_gate=True,
        description="GitHub REST API releases feed for stable/beta app update checks.",
        payload_type="json",
    ),
    SourceEndpoint(
        id="github_api_commits",
        category="app_update",
        name="GitHub Commits API (main)",
        url=GITHUB_API_COMMITS,
        probe_url=GITHUB_API_COMMITS,
        method="GET",
        expected_status=(200,),
        required_in_gate=True,
        description="GitHub REST API branch head check for updater.py.",
        payload_type="json",
    ),
    SourceEndpoint(
        id="github_releases_web",
        category="app_update",
        name="GitHub Releases Web Page",
        url=GITHUB_RELEASES_WEB,
        probe_url=GITHUB_RELEASES_WEB,
        method="HEAD",
        expected_status=(200, 206, 301, 302),
        required_in_gate=True,
        description="Public GitHub Releases download portal for DMG/EXE/Linux packages.",
        payload_type="html",
    ),
    # ─── Public Network Intelligence ────────────────────────────────
    SourceEndpoint(
        id="ipinfo_json",
        category="network_intel",
        name="IPinfo Public IP & ASN Lookup",
        url=IPINFO_JSON_URL,
        probe_url=IPINFO_JSON_URL,
        method="GET",
        expected_status=(200,),
        required_in_gate=False,
        description="HTTPS JSON public WAN IP, ISP/ASN, and geolocation provider.",
        payload_type="json",
    ),
    SourceEndpoint(
        id="ipify_api",
        category="network_intel",
        name="ipify Public IP API",
        url=IPIFY_API_URL,
        probe_url=IPIFY_API_URL,
        method="GET",
        expected_status=(200,),
        required_in_gate=False,
        description="Minimal HTTPS public IP fallback endpoint.",
        payload_type="text",
    ),
    SourceEndpoint(
        id="virustotal_api",
        category="network_intel",
        name="VirusTotal v3 IP Intelligence API",
        url=VIRUSTOTAL_IP_API_URL,
        probe_url="https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
        method="HEAD",
        expected_status=(200, 401),
        required_in_gate=False,
        description="VirusTotal v3 IP reputation and malware telemetry API (requires local x-apikey).",
        payload_type="json",
    ),
)

_ENDPOINT_MAP: dict[str, SourceEndpoint] = {ep.id: ep for ep in SOURCE_ENDPOINTS}


def get_endpoint(endpoint_id: str) -> SourceEndpoint:
    """Return a registered SourceEndpoint by its id (raises KeyError if unknown)."""
    return _ENDPOINT_MAP[endpoint_id]


def list_endpoints(category: str | None = None) -> tuple[SourceEndpoint, ...]:
    """List all registered endpoints, optionally filtered by category."""
    if category is None:
        return SOURCE_ENDPOINTS
    norm = str(category).strip().lower()
    return tuple(ep for ep in SOURCE_ENDPOINTS if ep.category.lower() == norm)


def get_database_sources() -> tuple[SourceEndpoint, ...]:
    """Return all upstream database reference endpoints."""
    return list_endpoints("database")


def get_app_update_sources() -> tuple[SourceEndpoint, ...]:
    """Return all application update server endpoints."""
    return list_endpoints("app_update")


def get_network_intel_sources() -> tuple[SourceEndpoint, ...]:
    """Return all public network intelligence endpoints."""
    return list_endpoints("network_intel")


def github_releases_url(
    repo: str = DEFAULT_GITHUB_REPO,
    *,
    latest: bool = False,
    per_page: int = 20,
) -> str:
    """Build GitHub Releases API URL for a validated owner/repo."""
    if latest:
        return f"{GITHUB_API_BASE}/repos/{repo}/releases/latest"
    return f"{GITHUB_API_BASE}/repos/{repo}/releases?per_page={int(per_page)}"


def github_tags_url(repo: str = DEFAULT_GITHUB_REPO, *, per_page: int = 20) -> str:
    """Build GitHub Tags API URL for a validated owner/repo."""
    return f"{GITHUB_API_BASE}/repos/{repo}/tags?per_page={int(per_page)}"


def github_commits_url(repo: str = DEFAULT_GITHUB_REPO, branch: str = DEFAULT_GITHUB_BRANCH) -> str:
    """Build GitHub Branch Commit API URL for a validated owner/repo and branch."""
    return f"{GITHUB_API_BASE}/repos/{repo}/commits/{branch}"


def github_releases_web_url(repo: str = DEFAULT_GITHUB_REPO) -> str:
    """Build GitHub Releases HTML page URL."""
    return f"{GITHUB_WEB_BASE}/{repo}/releases"


def _header_ci(headers: Any, key: str) -> str | None:
    """Case-insensitive HTTP header lookup."""
    if not headers:
        return None
    target = key.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return None


def _is_verified_github_rate_limit(url: str, status: int | None, headers: Any) -> bool:
    """Return True ONLY when api.github.com explicitly reports X-RateLimit-Remaining == '0'."""
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host != "api.github.com" or status not in (403, 429):
        return False
    remaining = _header_ci(headers, "X-RateLimit-Remaining")
    return remaining is not None and remaining.strip() == "0"


def _validate_payload(endpoint: SourceEndpoint, body_bytes: bytes, is_partial: bool) -> tuple[bool, str | None]:
    """Perform lightweight payload sanity checks on GET responses."""
    text = body_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return False, "Empty response body"

    ptype = endpoint.payload_type
    if ptype == "json":
        if is_partial:
            if not text.lstrip().startswith(("{", "[")):
                return False, "Partial JSON response does not start with '{' or '['"
            return True, None
        try:
            parsed = json.loads(text)
        except Exception as exc:
            return False, f"Invalid JSON payload: {exc}"
        if not isinstance(parsed, (dict, list)):
            return False, "Unexpected JSON root type"
        return True, None

    if ptype == "csv":
        if endpoint.id == "ieee_oui_csv" and "assignment" not in text.lower():
            return False, "IEEE OUI CSV header missing 'Assignment'"
        if "," not in text:
            return False, "CSV payload missing delimiter"
        return True, None

    if ptype == "html":
        if "<" not in text:
            return False, "HTML payload missing markup"
        return True, None

    if ptype == "text":
        if endpoint.id == "macvendors_api" and "cisco" not in text.lower():
            return False, f"Unexpected macvendors response: {text[:80]}"
        if endpoint.id == "ipify_api":
            try:
                ipaddress.ip_address(text)
            except ValueError:
                return False, f"Invalid IP response from ipify: {text[:80]}"
        return True, None

    return True, None


def _build_request(url: str, method: str, extra_headers: dict[str, str] | None = None) -> urllib.request.Request:
    headers: dict[str, str] = {
        "User-Agent": f"{ne_version.APP_NAME}/{ne_version.__version__}",
    }
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    return urllib.request.Request(url, method=method, headers=headers)


def _probe_single_endpoint(
    endpoint: SourceEndpoint,
    *,
    timeout: float,
    ctx: Any,
    opener: Callable[..., Any],
    allow_rate_limit: bool,
) -> dict[str, Any]:
    """Probe a single SourceEndpoint with HEAD->GET Range fallback and strict TLS."""
    started = time.monotonic()
    method_used = endpoint.method.upper()
    status: int | None = None
    headers: Any = {}
    body = b""
    is_partial = False
    rate_limited = False
    error: str | None = None

    def _do_request(req_method: str, extra_headers: dict[str, str] | None = None):
        req = _build_request(endpoint.probe_url, req_method, extra_headers=extra_headers)
        with opener(req, timeout=timeout, context=ctx) as resp:
            st = int(getattr(resp, "status", 200))
            hdrs = getattr(resp, "headers", {}) or {}
            data = b""
            if req_method != "HEAD":
                read_limit = 512 if extra_headers else (1048576 if endpoint.payload_type == "json" else 65536)
                data = resp.read(read_limit)
            return st, hdrs, data

    try:
        try:
            status, headers, body = _do_request(method_used)
        except urllib.error.HTTPError as http_err:
            status = int(http_err.code)
            headers = getattr(http_err, "headers", {}) or {}
            http_err.close()
            if status in endpoint.expected_status:
                pass
            elif method_used == "HEAD" and status in (403, 405, 501):
                method_used = "GET"
                is_partial = True
                status, headers, body = _do_request("GET", extra_headers={"Range": "bytes=0-511"})
            elif allow_rate_limit and _is_verified_github_rate_limit(endpoint.probe_url, status, headers):
                rate_limited = True
            else:
                error = f"HTTP {status}: {http_err.reason}"
        else:
            if method_used == "HEAD" and status in (403, 405, 501):
                method_used = "GET"
                is_partial = True
                status, headers, body = _do_request("GET", extra_headers={"Range": "bytes=0-511"})
    except urllib.error.HTTPError as fallback_err:
        status = int(fallback_err.code)
        headers = getattr(fallback_err, "headers", {}) or {}
        fallback_err.close()
        if allow_rate_limit and _is_verified_github_rate_limit(endpoint.probe_url, status, headers):
            rate_limited = True
        else:
            error = f"HTTP {status}: {fallback_err.reason}"
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__

    payload_ok = True
    if error is None and not rate_limited:
        acceptable = set(endpoint.expected_status) | ({206} if is_partial else set())
        if status not in acceptable:
            error = f"Unexpected HTTP status {status} (expected {sorted(acceptable)})"
        elif method_used != "HEAD":
            payload_ok, payload_err = _validate_payload(
                endpoint, body, is_partial=(is_partial or status == 206)
            )
            if not payload_ok:
                error = payload_err

    elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
    ok = (error is None) and ((status is not None) or rate_limited)
    return {
        "id": endpoint.id,
        "category": endpoint.category,
        "name": endpoint.name,
        "url": endpoint.url,
        "probe_url": endpoint.probe_url,
        "method_used": method_used,
        "status": status,
        "ok": ok,
        "required_in_gate": endpoint.required_in_gate,
        "rate_limited": rate_limited,
        "elapsed_ms": elapsed_ms,
        "payload_ok": payload_ok,
        "error": error,
    }


def verify_endpoints(
    categories: Iterable[str] | str | None = None,
    timeout: float = 8.0,
    ssl_context: Any = None,
    urlopen_fn: Callable[..., Any] | None = None,
    allow_rate_limit: bool = False,
) -> dict[str, Any]:
    """Verify reachability, strict TLS validity, and payload sanity of registered endpoints."""
    if categories is None:
        cat_filter: set[str] | None = None
    elif isinstance(categories, str):
        cat_filter = {c.strip().lower() for c in categories.split(",") if c.strip()}
    else:
        cat_filter = {str(c).strip().lower() for c in categories if str(c).strip()}

    targets = [
        ep
        for ep in SOURCE_ENDPOINTS
        if cat_filter is None or ep.category.lower() in cat_filter
    ]

    ctx = ssl_context if ssl_context is not None else ne_tls.create_ssl_context()
    opener = urlopen_fn if urlopen_fn is not None else urllib.request.urlopen

    results = [
        _probe_single_endpoint(
            ep,
            timeout=timeout,
            ctx=ctx,
            opener=opener,
            allow_rate_limit=allow_rate_limit,
        )
        for ep in targets
    ]

    passed_count = sum(1 for r in results if r["ok"])
    failed_count = len(results) - passed_count
    required_failed = [r for r in results if r["required_in_gate"] and not r["ok"]]

    return {
        "ok": len(required_failed) == 0,
        "checked_count": len(results),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "required_failed_count": len(required_failed),
        "allow_rate_limit": bool(allow_rate_limit),
        "results": results,
    }


def _format_report_text(summary: dict[str, Any]) -> str:
    lines = [
        f"NE_Scan Source & Update Server Check ({ne_version.format_version_banner()})",
        "─" * 78,
    ]
    for item in summary["results"]:
        if item["ok"] and item["rate_limited"]:
            badge = "RATE-LIMIT(OK)"
        elif item["ok"]:
            badge = "PASS"
        elif item["required_in_gate"]:
            badge = "FAIL"
        else:
            badge = "WARN"
        status_txt = str(item["status"]) if item["status"] is not None else "-"
        lines.append(
            f"  [{badge:<14}] {item['id']:<20} {item['category']:<14} "
            f"{item['method_used']:<4} HTTP {status_txt:<4} {item['elapsed_ms']:>6.1f}ms  {item['probe_url']}"
        )
        if item["error"]:
            lines.append(f"      -> {item['error']}")
    lines.append("─" * 78)
    lines.append(
        f"Summary: {summary['passed_count']}/{summary['checked_count']} passed, "
        f"{summary['required_failed_count']} required failed -> "
        f"{'OK' if summary['ok'] else 'FAILED'}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="NE_Scan Centralized Source Registry & Live Server Verifier"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify reachability and TLS validity of configured endpoints.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all registered source endpoints without making network requests.",
    )
    parser.add_argument(
        "--category",
        action="append",
        default=None,
        help="Filter by category (database, app_update, network_intel). May be repeated.",
    )
    parser.add_argument(
        "--allow-rate-limit",
        action="store_true",
        help="Accept verified GitHub API rate-limit (403/429 with X-RateLimit-Remaining: 0).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Per-request timeout in seconds (default: 8.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit output as JSON.",
    )
    args = parser.parse_args(argv)

    cats = args.category
    if args.list and not args.check:
        endpoints = []
        if cats:
            allowed = {c.strip().lower() for c in cats if c.strip()}
            endpoints = [ep for ep in SOURCE_ENDPOINTS if ep.category.lower() in allowed]
        else:
            endpoints = list(SOURCE_ENDPOINTS)
        if args.json:
            print(json.dumps([ep.__dict__ for ep in endpoints], indent=2))
        else:
            for ep in endpoints:
                req_flag = "required" if ep.required_in_gate else "advisory"
                print(f"  {ep.id:<20} [{ep.category:<13}] ({req_flag:<8}) {ep.url}")
        return 0

    summary = verify_endpoints(
        categories=cats,
        timeout=args.timeout,
        allow_rate_limit=args.allow_rate_limit,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(_format_report_text(summary))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
