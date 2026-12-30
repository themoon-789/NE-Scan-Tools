#!/usr/bin/env python3
"""
NE_Scan — Standalone Packaged App Real-Binary E2E Test Suite
=============================================================
Exercises the actual built standalone executable (`NE_Scan.app`, `.exe`, or
Linux `NE_Scan-linux/NE_Scan`) from a read-only working directory (`/` on POSIX)
against an ephemeral loopback HTTPS server with strict TLS verification:

  - Scenario A: Isolated `NE_SCAN_HOME`, `cwd="/"`, `SSL_CERT_FILE=<test_ca>`,
    running full `ne_desktop/e2e_probe.py` inside the packaged binary and
    verifying all outputs (topology HTML/JSON/MMD, PNG, SVG, CSV, HTML reports,
    port/vuln JSON, SQLite DB, monitor baseline, oui_cache.json) with zero Errno 30.
  - Negative TLS Check: `cwd="/"`, `SSL_CERT_FILE` unset, `--negative-tls`,
    proving untrusted CAs are strictly rejected (`CERTIFICATE_VERIFY_FAILED`).
  - Scenario B: Bundle copied outside repo into `<temp>/Applications/`,
    `cwd="/"`, `NE_SCAN_HOME` unset, `HOME=<temp_home>`, `SSL_CERT_FILE=<test_ca>`,
    proving `ne_paths.get_base_dir()` resolves cleanly outside the repo and
    writes all probe outputs there with zero Errno 30.

Usage:
    python3 main-all-os/tests/e2e_packaged_app.py --app mac-os/NE_Scan.app
    python3 main-all-os/tests/e2e_packaged_app.py --binary dist/NE_Scan-linux/NE_Scan
    python3 -m unittest tests/e2e_packaged_app.py
"""

from __future__ import annotations

import argparse
import glob
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
CORE_DIR = TESTS_DIR.parent
REPO_ROOT = CORE_DIR.parent


def _find_openssl() -> str | None:
    exe = shutil.which("openssl")
    if exe:
        return exe
    for candidate in (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def _generate_ephemeral_certs(tmpdir: Path) -> tuple[str, str, str] | None:
    """Create an ephemeral local CA + leaf certificate for 127.0.0.1 / localhost."""
    openssl = _find_openssl()
    if not openssl:
        return None

    ca_key = tmpdir / "ca.key"
    ca_crt = tmpdir / "ca.pem"
    srv_key = tmpdir / "srv.key"
    srv_csr = tmpdir / "srv.csr"
    srv_crt = tmpdir / "srv.pem"

    ca_cfg = tmpdir / "ca.cnf"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=NE-Scan Packaged E2E CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always,issuer\n",
        encoding="utf-8",
    )
    ext_cfg = tmpdir / "ext.cnf"
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt),
            "-days", "2", "-config", str(ca_cfg), "-extensions", "v3_ca",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            openssl, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            openssl, "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_crt), "-days", "2", "-extfile", str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    return str(ca_crt), str(srv_crt), str(srv_key)


class _MockHTTPSHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def _route_payload(self) -> tuple[int, str, bytes]:
        if self.path == "/releases":
            body = json.dumps(
                [
                    {
                        "tag_name": "v2.7.0",
                        "prerelease": False,
                        "draft": False,
                        "author": {"login": "themoon-789"},
                        "html_url": "https://github.com/themoon-789/NE-Scan-Tools/releases/tag/v2.7.0",
                        "body": "Packaged E2E mock release",
                    }
                ]
            ).encode("utf-8")
            return 200, "application/json", body
        if self.path == "/commits/main":
            body = json.dumps({"sha": "cafe1234deadbeef"}).encode("utf-8")
            return 200, "application/json", body
        if self.path == "/oui.csv":
            body = (
                b"Registry,Assignment,Organization Name,Organization Address\n"
                b'MA-L,00000C,"Cisco Systems, Inc",San Jose\n'
                b"MA-L,BC2411,Proxmox Server Solutions GmbH,Vienna\n"
            )
            return 200, "text/csv", body
        if self.path == "/ipinfo.json":
            body = json.dumps(
                {
                    "ip": "203.0.113.42",
                    "city": "Bangkok",
                    "region": "Bangkok",
                    "country": "TH",
                    "org": "AS64500 E2E Net",
                }
            ).encode("utf-8")
            return 200, "application/json", body
        return 404, "text/plain", b"Not Found"

    def do_HEAD(self) -> None:
        status, ctype, body = self._route_payload()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

    def do_GET(self) -> None:
        status, ctype, body = self._route_payload()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def resolve_packaged_target(app_or_bin: str | None = None) -> tuple[Path, Path, str]:
    """Return `(executable_path, bundle_root, kind)` where kind in {'mac_app', 'linux_dir', 'onefile'}."""
    raw = app_or_bin or os.environ.get("NE_SCAN_E2E_APP", "").strip()
    if raw:
        cand = Path(raw).expanduser().resolve()
    else:
        mac_app = REPO_ROOT / "mac-os" / "NE_Scan.app"
        linux_bin = REPO_ROOT / "dist" / "NE_Scan-linux" / "NE_Scan"
        win_cands = sorted(glob.glob(str(REPO_ROOT / "dist" / "NE_Scan_v*.exe")))
        if sys.platform == "darwin" and mac_app.is_dir():
            cand = mac_app.resolve()
        elif sys.platform.startswith("win") and win_cands:
            cand = Path(win_cands[-1]).resolve()
        elif sys.platform.startswith("linux") and linux_bin.is_file():
            cand = linux_bin.resolve()
        elif mac_app.is_dir():
            cand = mac_app.resolve()
        elif linux_bin.is_file():
            cand = linux_bin.resolve()
        elif win_cands:
            cand = Path(win_cands[-1]).resolve()
        else:
            raise FileNotFoundError(
                "No packaged NE_Scan binary found (checked mac-os/NE_Scan.app, dist/NE_Scan_v*.exe, dist/NE_Scan-linux/NE_Scan)"
            )

    if cand.is_dir() and cand.name.endswith(".app"):
        exe = cand / "Contents" / "MacOS" / "NE_Scan"
        if not exe.is_file():
            raise FileNotFoundError(f"Missing macOS executable inside bundle: {exe}")
        return exe, cand, "mac_app"

    if cand.is_dir() and (cand / "NE_Scan").is_file():
        return cand / "NE_Scan", cand, "linux_dir"

    if cand.is_file():
        if cand.parent.name == "MacOS" and cand.parent.parent.name == "Contents" and cand.parent.parent.parent.name.endswith(".app"):
            return cand, cand.parent.parent.parent, "mac_app"
        if (cand.parent / "_internal").is_dir():
            return cand, cand.parent, "linux_dir"
        return cand, cand, "onefile"

    raise FileNotFoundError(f"Packaged NE_Scan target not found: {cand}")


def _build_isolated_env(
    *,
    home_dir: Path,
    ne_scan_home: Path | None,
    ca_file: str | None,
    https_base: str | None,
    report_path: Path,
    neg_tls: bool = False,
) -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "NE_SCAN_HOME",
        "NE_SCAN_CONFIG_DIR",
        "NE_SCAN_DB_PATH",
        "SSL_CERT_FILE",
        "NE_SCAN_CA_FILE",
        "REQUESTS_CA_BUNDLE",
        "NE_SCAN_E2E_HTTPS_BASE",
        "NE_SCAN_E2E_NEG_TLS",
        "NE_SCAN_E2E_REPORT",
    ):
        env.pop(key, None)

    home_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir = home_dir / ".config"
    local_app = home_dir / "AppData" / "Local"
    roaming_app = home_dir / "AppData" / "Roaming"
    xdg_data = home_dir / ".local" / "share"
    for d in (cfg_dir, local_app, roaming_app, xdg_data):
        d.mkdir(parents=True, exist_ok=True)

    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["APPDATA"] = str(roaming_app)
    env["LOCALAPPDATA"] = str(local_app)
    env["XDG_CONFIG_HOME"] = str(cfg_dir)
    env["XDG_DATA_HOME"] = str(xdg_data)
    env["NE_SCAN_CONFIG_DIR"] = str(home_dir / "ne_scan_cfg")
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NE_SCAN_E2E_REPORT"] = str(report_path)

    if ne_scan_home is not None:
        env["NE_SCAN_HOME"] = str(ne_scan_home)
    if ca_file and not neg_tls:
        env["SSL_CERT_FILE"] = ca_file
    if https_base:
        env["NE_SCAN_E2E_HTTPS_BASE"] = https_base
    if neg_tls:
        env["NE_SCAN_E2E_NEG_TLS"] = "1"

    return env


def _invoke_probe(
    exe_path: Path,
    *,
    cwd: str,
    env: dict[str, str],
    extra_args: list[str] | None = None,
    timeout: int = 120,
    label: str = "e2e_probe",
) -> dict[str, Any]:
    cmd = [str(exe_path), "--run-module", "ne_desktop/e2e_probe.py", *(extra_args or [])]
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    combined = (res.stdout + "\n" + res.stderr).strip()
    if "Errno 30" in combined or "Read-only file system" in combined:
        raise AssertionError(f"{label}: Read-only filesystem error detected!\n{combined}")
    if res.returncode != 0:
        raise AssertionError(f"{label} failed (exit {res.returncode}):\n{combined}")

    report_file = Path(env["NE_SCAN_E2E_REPORT"])
    if not report_file.is_file():
        raise AssertionError(f"{label}: missing probe JSON report at {report_file}\n{combined}")
    payload = json.loads(report_file.read_text(encoding="utf-8"))
    if not payload.get("ok"):
        raise AssertionError(f"{label}: probe reported failure: {payload}")
    return payload


def _assert_expected_artifacts(payload: dict[str, Any], expected_base: Path, *, expect_https: bool) -> None:
    paths_info = payload["paths"]
    actual_base = Path(paths_info["base_dir"]).resolve()
    if actual_base != expected_base.resolve():
        raise AssertionError(f"Expected base_dir={expected_base.resolve()}, got {actual_base}")

    ui = payload["ui_and_exporters"]
    if ui.get("tabs") != 12:
        raise AssertionError(f"Expected 12 tabs exercised, got {ui.get('tabs')}")
    if ui.get("themes_applied") != ["dark", "light", "dark"]:
        raise AssertionError(f"Unexpected themes_applied: {ui.get('themes_applied')}")

    artifacts = ui.get("artifacts", {})
    required_keys = (
        "topo_html",
        "topo_json",
        "topo_mmd",
        "bare_map",
        "csv",
        "png",
        "svg",
        "vuln_json",
        "report_html",
        "direct_report_html",
        "ports_json",
        "sqlite_db",
        "monitor_baseline",
        "monitor_events",
    )
    for key in required_keys:
        fpath = Path(artifacts.get(key, ""))
        if not fpath.is_file() or fpath.stat().st_size <= 0:
            raise AssertionError(f"Missing or empty artifact '{key}': {fpath}")
        if not fpath.resolve().is_relative_to(expected_base.resolve()):
            raise AssertionError(f"Artifact '{key}' escaped base dir {expected_base}: {fpath}")

    if expect_https:
        pos = payload.get("https_positive") or {}
        if pos.get("endpoints_passed") != 4 or pos.get("oui_count", 0) < 1:
            raise AssertionError(f"Unexpected https_positive summary: {pos}")
        oui_path = Path(pos.get("oui_cache_path", ""))
        if not oui_path.is_file() or not oui_path.resolve().is_relative_to(expected_base.resolve()):
            raise AssertionError(f"oui_cache.json missing or outside base dir: {oui_path}")


def run_e2e_suite(app_or_bin: str | None = None) -> dict[str, Any]:
    """Execute Scenario A, Negative TLS check, and Scenario B against the packaged executable."""
    exe_path, bundle_root, kind = resolve_packaged_target(app_or_bin)

    with tempfile.TemporaryDirectory(prefix="ne_scan_e2e_") as tmp_str:
        tmp = Path(tmp_str)
        ro_cwd_dir = tmp / "ro_cwd"
        ro_cwd_dir.mkdir()
        if os.name != "nt":
            ro_cwd = "/"
        else:
            os.chmod(ro_cwd_dir, 0o555)
            ro_cwd = str(ro_cwd_dir)

        certs_dir = tmp / "certs"
        certs_dir.mkdir()
        certs = _generate_ephemeral_certs(certs_dir)
        server = None
        srv_thread = None
        ca_file = None
        https_base = None

        if certs is not None:
            ca_file, srv_crt, srv_key = certs
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
            server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHTTPSHandler)
            server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            https_base = f"https://127.0.0.1:{port}"
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
        else:
            print("⚠️  OpenSSL CLI not found — running E2E without loopback HTTPS TLS checks")

        try:
            # ─── Scenario A: Isolated NE_SCAN_HOME + cwd=/ + positive TLS ───
            home_a = tmp / "home_a"
            ne_home_a = tmp / "ne_scan_home_a"
            rep_a = tmp / "report_a.json"
            env_a = _build_isolated_env(
                home_dir=home_a,
                ne_scan_home=ne_home_a,
                ca_file=ca_file,
                https_base=https_base,
                report_path=rep_a,
                neg_tls=False,
            )
            payload_a = _invoke_probe(exe_path, cwd=ro_cwd, env=env_a, label="Scenario A")
            _assert_expected_artifacts(payload_a, ne_home_a, expect_https=bool(https_base))

            # ─── Negative TLS Check: cwd=/ + SSL_CERT_FILE unset + NE_SCAN_E2E_NEG_TLS=1 ───
            neg_payload: dict[str, Any] | None = None
            if https_base:
                rep_neg = tmp / "report_neg.json"
                env_neg = _build_isolated_env(
                    home_dir=home_a,
                    ne_scan_home=ne_home_a,
                    ca_file=None,
                    https_base=https_base,
                    report_path=rep_neg,
                    neg_tls=True,
                )
                neg_payload = _invoke_probe(
                    exe_path,
                    cwd=ro_cwd,
                    env=env_neg,
                    extra_args=["--negative-tls"],
                    timeout=60,
                    label="Negative TLS Check",
                )
                neg_info = neg_payload.get("negative_tls") or {}
                if not neg_info.get("rejected") or "CERTIFICATE_VERIFY_FAILED" not in str(neg_info.get("error", "")):
                    raise AssertionError(f"Negative TLS check did not verify rejection: {neg_payload}")

            # ─── Scenario B: Bundle staged outside repo + NE_SCAN_HOME UNSET + cwd=/ ───
            stage_apps = tmp / "Applications"
            stage_apps.mkdir()
            chmod_restore: list[Path] = []
            try:
                if kind == "mac_app":
                    staged_bundle = stage_apps / bundle_root.name
                    shutil.copytree(bundle_root, staged_bundle, symlinks=True)
                    staged_exe = staged_bundle / "Contents" / "MacOS" / "NE_Scan"
                elif kind == "linux_dir":
                    staged_bundle = stage_apps / bundle_root.name
                    shutil.copytree(bundle_root, staged_bundle, symlinks=True)
                    staged_exe = staged_bundle / "NE_Scan"
                    if hasattr(os, "geteuid") and os.geteuid() != 0:
                        os.chmod(staged_bundle, 0o555)
                        chmod_restore.append(staged_bundle)
                else:
                    staged_exe = stage_apps / exe_path.name
                    shutil.copy2(exe_path, staged_exe)

                home_b = tmp / "home_b"
                rep_b = tmp / "report_b.json"
                env_b = _build_isolated_env(
                    home_dir=home_b,
                    ne_scan_home=None,
                    ca_file=ca_file,
                    https_base=https_base,
                    report_path=rep_b,
                    neg_tls=False,
                )
                payload_b = _invoke_probe(staged_exe, cwd=ro_cwd, env=env_b, label="Scenario B")
                base_b = Path(payload_b["paths"]["base_dir"]).resolve()
                if base_b.is_relative_to(REPO_ROOT.resolve()):
                    raise AssertionError(f"Scenario B base_dir unexpectedly inside repo: {base_b}")
                if not base_b.is_relative_to(tmp.resolve()):
                    raise AssertionError(f"Scenario B base_dir escaped test temp dir: {base_b}")
                _assert_expected_artifacts(payload_b, base_b, expect_https=bool(https_base))
            finally:
                for p in chmod_restore:
                    try:
                        os.chmod(p, 0o755)
                    except OSError:
                        pass

            if os.name == "nt" and any(ro_cwd_dir.iterdir()):
                raise AssertionError(f"Read-only CWD was written to: {list(ro_cwd_dir.iterdir())}")

            return {
                "ok": True,
                "executable": str(exe_path),
                "bundle_kind": kind,
                "https_tested": bool(https_base),
                "scenario_a_base": payload_a["paths"]["base_dir"],
                "scenario_b_base": payload_b["paths"]["base_dir"],
                "negative_tls_rejected": bool(neg_payload and neg_payload.get("negative_tls", {}).get("rejected")),
            }
        finally:
            if os.name == "nt":
                try:
                    os.chmod(ro_cwd_dir, 0o755)
                except OSError:
                    pass
            if server is not None:
                server.shutdown()
                server.server_close()
            if srv_thread is not None:
                srv_thread.join(timeout=2.0)


class TestPackagedAppE2E(unittest.TestCase):
    """Unittest wrapper so `e2e_packaged_app.py` can also run via unittest."""

    def test_packaged_app_e2e_scenarios(self) -> None:
        try:
            resolve_packaged_target()
        except FileNotFoundError as exc:
            self.skipTest(str(exc))
        summary = run_e2e_suite()
        self.assertTrue(summary["ok"])
        if summary["https_tested"]:
            self.assertTrue(summary["negative_tls_rejected"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NE_Scan Real-Binary Packaged App E2E Runner")
    parser.add_argument(
        "--app",
        "--binary",
        dest="app",
        default=None,
        help="Path to built NE_Scan.app, .exe, or Linux NE_Scan binary",
    )
    args = parser.parse_args(argv)
    try:
        summary = run_e2e_suite(app_or_bin=args.app)
    except Exception as exc:
        print(f"❌ PACKAGED APP E2E FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        f"✅ PACKAGED APP E2E PASSED ({summary['bundle_kind']}: {summary['executable']}, "
        f"https={summary['https_tested']}, neg_tls_rejected={summary['negative_tls_rejected']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
