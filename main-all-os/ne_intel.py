#!/usr/bin/env python3
"""
NE_Scan — IP Intelligence, Local API Key Vault & IPinfo/VirusTotal Integration
==============================================================================
จัดการฐานข้อมูล IPinfo แบบ Offline (4 CSV: location / asn / privacy / company),
เรียก IPinfo JSON API และ VirusTotal v3 API แบบ Strict TLS (ne_tls),
เก็บบันทึก API Keys ไว้ใน DATA_DIR/api_keys.json (gitignored, chmod 0600)
และจัดรูปแบบผลลัพธ์ให้ดูอ่านง่ายสำหรับหน้า Desktop Lookup UI และ CLI

Zero external dependencies: Python Standard Library + NE_Scan core modules.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import mac_ip_db
import ne_paths
import ne_sources
import ne_tls
import ne_version

IPINFO_DATASETS: dict[str, tuple[str, str]] = {
    "location": ("ipinfo_location.csv", ne_sources.IPINFO_SAMPLE_LOCATION_URL),
    "asn": ("ipinfo_asn.csv", ne_sources.IPINFO_SAMPLE_ASN_URL),
    "privacy": ("ipinfo_privacy.csv", ne_sources.IPINFO_SAMPLE_PRIVACY_URL),
    "company": ("company.csv", ne_sources.IPINFO_SAMPLE_COMPANY_URL),
}

_CSV_CACHE: dict[str, tuple[float, list[Any]]] = {}


def get_api_keys_path() -> str:
    """Return path to local gitignored api_keys.json inside DATA_DIR."""
    return os.path.join(ne_paths.DATA_DIR, "api_keys.json")


def get_ipinfo_db_dir() -> str:
    """Return directory path storing downloaded IPinfo CSV datasets."""
    return os.path.join(ne_paths.DATA_DIR, "ipinfo_db")


def mask_secret(value: str) -> str:
    """Mask an API token/key for safe display (never exposes raw secret)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 8:
        return "****"
    return f"{text[:4]}...{text[-4:]}"


def _read_api_keys_file(path: str | None = None) -> dict[str, str]:
    target = path or get_api_keys_path()
    if not os.path.isfile(target):
        return {"ipinfo_token": "", "virustotal_api_key": ""}
    try:
        with open(target, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            return {"ipinfo_token": "", "virustotal_api_key": ""}
        return {
            "ipinfo_token": str(raw.get("ipinfo_token") or "").strip(),
            "virustotal_api_key": str(raw.get("virustotal_api_key") or "").strip(),
        }
    except (OSError, ValueError):
        return {"ipinfo_token": "", "virustotal_api_key": ""}


def load_api_keys() -> dict[str, str]:
    """Load API keys from local api_keys.json with env var override."""
    file_keys = _read_api_keys_file()
    ipinfo = os.environ.get("NE_SCAN_IPINFO_TOKEN", "").strip() or file_keys["ipinfo_token"]
    vt = os.environ.get("NE_SCAN_VT_API_KEY", "").strip() or file_keys["virustotal_api_key"]
    return {"ipinfo_token": ipinfo, "virustotal_api_key": vt}


def save_api_keys(
    ipinfo_token: str | None = None,
    virustotal_api_key: str | None = None,
) -> str:
    """Save API keys into gitignored DATA_DIR/api_keys.json with POSIX 0600 permissions."""
    current = _read_api_keys_file()
    if ipinfo_token is not None:
        current["ipinfo_token"] = str(ipinfo_token).strip()
    if virustotal_api_key is not None:
        current["virustotal_api_key"] = str(virustotal_api_key).strip()

    ne_paths.ensure_dir(ne_paths.DATA_DIR)
    target = get_api_keys_path()
    tmp_path = f"{target}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(current, fh, indent=2)
    os.replace(tmp_path, target)
    if os.name != "nt":
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    return target


def get_api_key_status() -> dict[str, Any]:
    """Return safe configuration status and masked previews of API keys."""
    keys = load_api_keys()
    return {
        "ipinfo_configured": bool(keys["ipinfo_token"]),
        "ipinfo_masked": mask_secret(keys["ipinfo_token"]),
        "virustotal_configured": bool(keys["virustotal_api_key"]),
        "virustotal_masked": mask_secret(keys["virustotal_api_key"]),
        "keys_file": get_api_keys_path(),
    }


def clear_ipinfo_cache() -> None:
    """Clear in-memory parsed IPinfo CSV cache."""
    _CSV_CACHE.clear()


def download_ipinfo_databases(
    token: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Download all 4 IPinfo sample CSV datasets atomically with strict TLS."""
    eff_token = str(token if token is not None else load_api_keys()["ipinfo_token"]).strip()
    db_dir = get_ipinfo_db_dir()
    ne_paths.ensure_dir(db_dir)
    ctx = ne_tls.create_ssl_context()

    results: dict[str, dict[str, Any]] = {}
    total_rows = 0
    for name, (filename, base_url) in IPINFO_DATASETS.items():
        url = f"{base_url}?token={urllib.parse.quote(eff_token)}" if eff_token else base_url
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"{ne_version.APP_NAME}/{ne_version.__version__}"},
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # nosec B310
            raw_bytes = resp.read()
        text = raw_bytes.decode("utf-8", errors="replace")
        row_count = max(0, sum(1 for ln in text.splitlines() if ln.strip()) - 1)
        dest = os.path.join(db_dir, filename)
        tmp = f"{dest}.tmp"
        with open(tmp, "wb") as fh:
            fh.write(raw_bytes)
        os.replace(tmp, dest)
        results[name] = {"file": filename, "path": dest, "rows": row_count, "size": len(raw_bytes)}
        total_rows += row_count

    clear_ipinfo_cache()
    return {
        "ok": True,
        "dir": db_dir,
        "datasets": results,
        "total_rows": total_rows,
    }


def get_ipinfo_db_stats() -> dict[str, Any]:
    """Return offline IPinfo CSV dataset presence and row counts."""
    db_dir = get_ipinfo_db_dir()
    datasets: dict[str, dict[str, Any]] = {}
    total_rows = 0
    installed = 0
    for name, (filename, _url) in IPINFO_DATASETS.items():
        fpath = os.path.join(db_dir, filename)
        if os.path.isfile(fpath):
            with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                rows = max(0, sum(1 for ln in fh if ln.strip()) - 1)
            datasets[name] = {"file": filename, "present": True, "rows": rows, "size": os.path.getsize(fpath)}
            total_rows += rows
            installed += 1
        else:
            datasets[name] = {"file": filename, "present": False, "rows": 0, "size": 0}
    return {
        "dir": db_dir,
        "installed_count": installed,
        "expected_count": len(IPINFO_DATASETS),
        "total_rows": total_rows,
        "datasets": datasets,
    }


def _load_csv_entries(dataset_name: str) -> list[Any]:
    filename, _url = IPINFO_DATASETS[dataset_name]
    fpath = os.path.join(get_ipinfo_db_dir(), filename)
    if not os.path.isfile(fpath):
        return []
    mtime = os.path.getmtime(fpath)
    cached = _CSV_CACHE.get(fpath)
    if cached is not None and cached[0] == mtime:
        return cached[1]

    entries: list[Any] = []
    with open(fpath, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if dataset_name == "company":
                try:
                    start_ip = ipaddress.ip_address((row.get("start_ip") or "").strip())
                    end_ip = ipaddress.ip_address((row.get("end_ip") or "").strip())
                    entries.append((start_ip.version, int(start_ip), int(end_ip), dict(row)))
                except ValueError:
                    continue
            else:
                net_txt = (row.get("network") or "").strip()
                if not net_txt:
                    continue
                try:
                    net = ipaddress.ip_network(net_txt, strict=False)
                    entries.append((net.version, int(net.network_address), int(net.broadcast_address), dict(row)))
                except ValueError:
                    continue
    _CSV_CACHE[fpath] = (mtime, entries)
    return entries


def lookup_ipinfo_offline(ip_str: str) -> dict[str, Any]:
    """Match an IP address against downloaded offline IPinfo sample CSV datasets."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return {"matched": False, "location": {}, "asn": {}, "privacy": {}, "company": {}}

    ip_ver = ip_obj.version
    ip_int = int(ip_obj)
    out: dict[str, Any] = {"matched": False, "location": {}, "asn": {}, "privacy": {}, "company": {}}
    for name in IPINFO_DATASETS:
        for ver, start_i, end_i, row in _load_csv_entries(name):
            if ver == ip_ver and start_i <= ip_int <= end_i:
                out[name] = row
                out["matched"] = True
                break
    return out


def lookup_ipinfo_online(
    ip_str: str,
    token: str | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Query live IPinfo JSON API with strict TLS and Bearer token when available."""
    clean_ip = str(ip_str or "").strip()
    eff_token = str(token if token is not None else load_api_keys()["ipinfo_token"]).strip()
    url = ne_sources.IPINFO_IP_API_URL.format(ip=urllib.parse.quote(clean_ip))
    headers = {
        "User-Agent": f"{ne_version.APP_NAME}/{ne_version.__version__}",
        "Accept": "application/json",
    }
    if eff_token:
        headers["Authorization"] = f"Bearer {eff_token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ne_tls.create_ssl_context()) as resp:  # nosec B310
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return {"ok": False, "error": "Unexpected IPinfo response"}
        return {
            "ok": True,
            "ip": data.get("ip", clean_ip),
            "hostname": data.get("hostname", ""),
            "city": data.get("city", ""),
            "region": data.get("region", ""),
            "country": data.get("country", ""),
            "loc": data.get("loc", ""),
            "org": data.get("org", ""),
            "postal": data.get("postal", ""),
            "timezone": data.get("timezone", ""),
            "anycast": bool(data.get("anycast", False)),
            "privacy": data.get("privacy") if isinstance(data.get("privacy"), dict) else {},
            "company": data.get("company") if isinstance(data.get("company"), dict) else {},
        }
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return {"ok": False, "error": f"IPinfo HTTP {code}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def lookup_virustotal_ip(
    ip_str: str,
    api_key: str | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Query VirusTotal v3 IP address intelligence API with strict TLS."""
    clean_ip = str(ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"ok": False, "configured": True, "error": "Invalid IP address"}
    if not ip_obj.is_global:
        return {"ok": False, "configured": True, "skipped": True, "error": "Skipped non-public IP"}

    eff_key = str(api_key if api_key is not None else load_api_keys()["virustotal_api_key"]).strip()
    if not eff_key:
        return {"ok": False, "configured": False, "error": "VirusTotal API key not configured"}

    url = ne_sources.VIRUSTOTAL_IP_API_URL.format(ip=urllib.parse.quote(clean_ip))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"{ne_version.APP_NAME}/{ne_version.__version__}",
            "Accept": "application/json",
            "x-apikey": eff_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ne_tls.create_ssl_context()) as resp:  # nosec B310
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total_engines = malicious + suspicious + harmless + undetected
        if malicious > 0:
            verdict = "MALICIOUS"
        elif suspicious > 0:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"
        votes = attrs.get("total_votes") or {}
        return {
            "ok": True,
            "configured": True,
            "verdict": verdict,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total_engines,
            "reputation": int(attrs.get("reputation", 0) or 0),
            "as_owner": str(attrs.get("as_owner") or ""),
            "asn": attrs.get("asn"),
            "country": str(attrs.get("country") or ""),
            "continent": str(attrs.get("continent") or ""),
            "network": str(attrs.get("network") or ""),
            "rir": str(attrs.get("regional_internet_registry") or ""),
            "jarm": str(attrs.get("jarm") or ""),
            "tags": list(attrs.get("tags") or []),
            "votes_harmless": int(votes.get("harmless", 0) or 0),
            "votes_malicious": int(votes.get("malicious", 0) or 0),
        }
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return {"ok": False, "configured": True, "error": f"VirusTotal HTTP {code}"}
    except Exception as exc:
        return {"ok": False, "configured": True, "error": str(exc)}


def enrich_ip(
    ip_str: str,
    *,
    include_online: bool = False,
    include_ipinfo: bool = True,
    include_vt: bool = True,
    resolve_ptr: bool = False,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Run offline classification + IPinfo CSV lookup + optional PTR, IPinfo Live & VirusTotal."""
    info = dict(mac_ip_db.classify_ip(ip_str))
    if not info.get("valid"):
        return info

    if resolve_ptr:
        try:
            info["ptr_hostname"] = socket.gethostbyaddr(info["ip"])[0]
        except OSError:
            info["ptr_hostname"] = ""

    offline = lookup_ipinfo_offline(info["ip"])
    if offline.get("matched"):
        info["ipinfo_offline"] = offline

    if include_online and info.get("is_public"):
        if include_ipinfo:
            info["ipinfo_online"] = lookup_ipinfo_online(info["ip"], timeout=timeout)
        if include_vt:
            info["virustotal"] = lookup_virustotal_ip(info["ip"], timeout=timeout)
    return info


def _build_ip_display(data: dict[str, Any]) -> dict[str, Any]:
    ip_on = data.get("ipinfo_online") if isinstance(data.get("ipinfo_online"), dict) else {}
    ip_off = data.get("ipinfo_offline") if isinstance(data.get("ipinfo_offline"), dict) else {}
    vt = data.get("virustotal") if isinstance(data.get("virustotal"), dict) else {}
    off_loc = ip_off.get("location") or {}
    off_asn = ip_off.get("asn") or {}
    off_priv = ip_off.get("privacy") or {}
    off_comp = ip_off.get("company") or {}

    loc_parts = [p for p in (ip_on.get("city") or off_loc.get("city"), ip_on.get("region") or off_loc.get("region"), ip_on.get("country") or off_loc.get("country_code")) if p]
    loc_summary = ", ".join(str(p) for p in loc_parts) or "N/A"
    org_summary = ip_on.get("org") or off_asn.get("name") or off_comp.get("name") or data.get("service") or "-"
    asn_sub = off_asn.get("asn") or (f"AS{vt['asn']}" if vt.get("asn") else data.get("rfc") or "")

    if vt.get("ok"):
        verdict = vt["verdict"]
        vt_sub = f"{vt['malicious']}/{vt['total_engines']} malicious · rep {vt['reputation']}"
        vt_tone = "danger" if verdict == "MALICIOUS" else ("warn" if verdict == "SUSPICIOUS" else "ok")
    elif vt.get("error"):
        verdict = "N/A"
        vt_sub = str(vt["error"])
        vt_tone = "neutral"
    else:
        verdict = "Offline"
        vt_sub = "เปิด Online เพื่อเช็ค VT/IPinfo" if data.get("is_public") else "Private / Local IP"
        vt_tone = "ok" if not data.get("is_bogon") else "warn"

    cards = [
        {"label": "IP & SCOPE", "value": str(data.get("ip", "-")), "sub": f"IPv{data.get('version', '?')} · {data.get('scope', '-')}", "tone": "accent"},
        {"label": "LOCATION / NETWORK", "value": loc_summary, "sub": str(ip_on.get("timezone") or off_loc.get("timezone") or data.get("rfc") or "-"), "tone": "neutral"},
        {"label": "ASN / ORGANIZATION", "value": str(org_summary)[:34], "sub": str(asn_sub or "-"), "tone": "neutral"},
        {"label": "THREAT VERDICT", "value": verdict, "sub": vt_sub, "tone": vt_tone},
    ]

    detail_rows: list[dict[str, str]] = [
        {"category": "Classification", "field": "IP Address", "value": str(data.get("ip", "-"))},
        {"category": "Classification", "field": "Version / Legacy Class", "value": f"IPv{data.get('version', '?')} / Class {data.get('legacy_class', '-')}"},
        {"category": "Classification", "field": "Scope & RFC", "value": f"{data.get('scope', '-')} ({data.get('rfc', '-')})"},
        {"category": "Classification", "field": "Description", "value": str(data.get("description", "-"))},
        {"category": "Classification", "field": "Reachability", "value": f"Public: {'Yes' if data.get('is_public') else 'No'} · Private: {'Yes' if data.get('is_private') else 'No'} · Bogon: {'Yes' if data.get('is_bogon') else 'No'}"},
    ]
    if data.get("service"):
        detail_rows.append({"category": "Service", "field": "Known Service", "value": f"{data['service']} [{data.get('service_category', '')}]"})
    if data.get("ptr_hostname"):
        detail_rows.append({"category": "DNS", "field": "Reverse PTR", "value": str(data["ptr_hostname"])})
    if ip_on.get("ok"):
        for lbl, key in (
            ("Hostname", "hostname"),
            ("City / Region / Country", None),
            ("Coordinates (Lat, Lon)", "loc"),
            ("Postal Code", "postal"),
            ("Timezone", "timezone"),
            ("Organization / ASN", "org"),
        ):
            val = loc_summary if key is None else ip_on.get(key)
            if val:
                detail_rows.append({"category": "IPinfo Live", "field": lbl, "value": str(val)})
        if ip_on.get("anycast"):
            detail_rows.append({"category": "IPinfo Live", "field": "Anycast", "value": "Yes"})
    if off_loc:
        detail_rows.append({"category": "IPinfo Offline", "field": "Location Match", "value": f"{off_loc.get('network', '')} → {loc_summary} ({off_loc.get('timezone', '')})"})
    if off_asn:
        detail_rows.append({"category": "IPinfo Offline", "field": "ASN Match", "value": f"{off_asn.get('asn', '')} · {off_asn.get('name', '')} ({off_asn.get('type', '')})"})
    if off_comp:
        detail_rows.append({"category": "IPinfo Offline", "field": "Company Match", "value": f"{off_comp.get('name', '')} ({off_comp.get('domain', '')}) [{off_comp.get('type', '')}]"})

    intel_rows: list[dict[str, str]] = []
    if vt.get("ok"):
        intel_rows.extend([
            {"source": "VirusTotal", "field": "Verdict", "value": verdict, "status": "CRITICAL" if verdict == "MALICIOUS" else ("HIGH" if verdict == "SUSPICIOUS" else "OK")},
            {"source": "VirusTotal", "field": "Engine Detections", "value": f"Malicious: {vt['malicious']} · Suspicious: {vt['suspicious']} · Harmless: {vt['harmless']} · Undetected: {vt['undetected']}", "status": "HIGH" if vt["malicious"] > 0 else "OK"},
            {"source": "VirusTotal", "field": "Reputation Score", "value": str(vt["reputation"]), "status": "OK" if vt["reputation"] >= 0 else "WARNING"},
            {"source": "VirusTotal", "field": "Community Votes", "value": f"Harmless: {vt['votes_harmless']} · Malicious: {vt['votes_malicious']}", "status": "INFO"},
        ])
        if vt.get("as_owner") or vt.get("asn"):
            intel_rows.append({"source": "VirusTotal", "field": "AS Owner / ASN", "value": f"{vt.get('as_owner', '-')} (AS{vt.get('asn') or '-'})", "status": "INFO"})
        if vt.get("network") or vt.get("rir"):
            intel_rows.append({"source": "VirusTotal", "field": "Network / RIR", "value": f"{vt.get('network', '-')} ({vt.get('rir', '-')})", "status": "INFO"})
        if vt.get("jarm"):
            intel_rows.append({"source": "VirusTotal", "field": "JARM Fingerprint", "value": vt["jarm"], "status": "INFO"})
        if vt.get("tags"):
            intel_rows.append({"source": "VirusTotal", "field": "Tags", "value": ", ".join(str(t) for t in vt["tags"]), "status": "INFO"})
    elif vt.get("error"):
        intel_rows.append({"source": "VirusTotal", "field": "Status", "value": str(vt["error"]), "status": "INFO"})

    priv_src = ip_on.get("privacy") or off_priv
    if isinstance(priv_src, dict) and priv_src:
        for flag in ("vpn", "proxy", "tor", "relay", "hosting"):
            if flag in priv_src:
                is_true = str(priv_src[flag]).lower() in ("true", "1", "yes")
                intel_rows.append({
                    "source": "IPinfo Privacy",
                    "field": flag.upper(),
                    "value": "Yes" if is_true else "No",
                    "status": "WARNING" if is_true and flag in ("vpn", "proxy", "tor") else "OK",
                })
        if priv_src.get("service"):
            intel_rows.append({"source": "IPinfo Privacy", "field": "Service Name", "value": str(priv_src["service"]), "status": "INFO"})

    if ip_on.get("error"):
        intel_rows.append({"source": "IPinfo Live", "field": "Status", "value": str(ip_on["error"]), "status": "WARNING"})

    if not intel_rows:
        intel_rows.append({"source": "Intel", "field": "Tip", "value": "ติ๊ก 'เช็คละเอียด Online' หรือกด 'อัปเดต IPinfo DB' เพื่อดูข้อมูล Threat & Privacy", "status": "INFO"})

    return {"cards": cards, "detail_rows": detail_rows, "intel_rows": intel_rows}


def format_lookup_display(lookup_result: dict[str, Any]) -> dict[str, Any]:
    """Format lookup result (`ip`, `cidr`, `mac`, `vendor`) into KPI cards and clean tables."""
    ltype = str(lookup_result.get("type") or "")
    data = lookup_result.get("data") or {}
    if ltype == "ip":
        return _build_ip_display(data)

    if ltype == "cidr":
        cards = [
            {"label": "NETWORK", "value": str(data.get("network", "-")), "sub": f"Mask {data.get('netmask', '-')}", "tone": "accent"},
            {"label": "USABLE HOSTS", "value": f"{int(data.get('usable_hosts', 0)):,}", "sub": f"Total {int(data.get('total_addresses', 0)):,}", "tone": "ok"},
            {"label": "WILDCARD (ACL)", "value": str(data.get("wildcard_mask", "-")), "sub": f"Class {data.get('ip_class', '-')}", "tone": "neutral"},
            {"label": "HOST RANGE", "value": str(data.get("first_host", "-")), "sub": f"to {data.get('last_host', '-')}", "tone": "neutral"},
        ]
        rows = [
            {"category": "Subnet", "field": "Network / Prefix", "value": f"{data.get('network', '-')} (/{data.get('prefixlen', '-')})"},
            {"category": "Subnet", "field": "Netmask (Binary)", "value": f"{data.get('netmask', '-')} ({data.get('netmask_binary', '-')})"},
            {"category": "Subnet", "field": "Cisco Wildcard Mask", "value": str(data.get("wildcard_mask", "-"))},
            {"category": "Subnet", "field": "Broadcast Address", "value": str(data.get("broadcast", "-"))},
            {"category": "Subnet", "field": "Usable Range", "value": f"{data.get('first_host', '-')} → {data.get('last_host', '-')}"},
            {"category": "Subnet", "field": "Reverse PTR Zone", "value": f"{data.get('reverse_dns', '-')}" + (f" → {data['ptr_hostname']}" if data.get("ptr_hostname") else "")},
            {"category": "Classification", "field": "Scope / RFC", "value": f"{data.get('scope', '-')} ({data.get('rfc', '-')})"},
        ]
        return {"cards": cards, "detail_rows": rows, "intel_rows": []}

    if ltype == "mac":
        cards = [
            {"label": "MAC ADDRESS", "value": str(data.get("normalized", "-")), "sub": str(data.get("cisco_format", "-")), "tone": "accent"},
            {"label": "OUI PREFIX", "value": str(data.get("oui", "-")), "sub": "IEEE MA-L", "tone": "neutral"},
            {"label": "VENDOR", "value": str(data.get("vendor", "Unknown"))[:30], "sub": "Hardware OUI", "tone": "ok"},
            {"label": "ADDRESS TYPE", "value": str(data.get("address_type", "-"))[:22], "sub": str(data.get("hyphen_format", "-")), "tone": "neutral"},
        ]
        rows = [
            {"category": "MAC / OUI", "field": "Normalized", "value": str(data.get("normalized", "-"))},
            {"category": "MAC / OUI", "field": "OUI Prefix", "value": str(data.get("oui", "-"))},
            {"category": "MAC / OUI", "field": "Vendor", "value": str(data.get("vendor", "Unknown"))},
            {"category": "MAC / OUI", "field": "Address Type", "value": str(data.get("address_type", "-"))},
            {"category": "Formats", "field": "Cisco Dotted", "value": str(data.get("cisco_format", "-"))},
            {"category": "Formats", "field": "Hyphen Format", "value": str(data.get("hyphen_format", "-"))},
        ]
        return {"cards": cards, "detail_rows": rows, "intel_rows": []}

    matches = data.get("matches") or []
    cards = [
        {"label": "VENDOR SEARCH", "value": str(data.get("keyword", "-"))[:24], "sub": "OUI Database", "tone": "accent"},
        {"label": "MATCHES FOUND", "value": str(data.get("total", len(matches))), "sub": f"Showing {len(matches)}", "tone": "ok"},
        {"label": "FIRST OUI", "value": str(matches[0]["oui"] if matches else "-"), "sub": "Prefix", "tone": "neutral"},
        {"label": "SOURCE", "value": "IEEE + Built-in", "sub": f"DB {mac_ip_db.DB_UPDATED}", "tone": "neutral"},
    ]
    rows = [{"category": "OUI Match", "field": m["oui"], "value": m["vendor"]} for m in matches]
    return {"cards": cards, "detail_rows": rows, "intel_rows": []}
