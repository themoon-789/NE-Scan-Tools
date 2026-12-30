"""Unit and loopback HTTPS tests for ne_sources.py (100% AST coverage)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import shutil
import ssl
import subprocess
import threading
import unittest
import urllib.error
from unittest import mock

from tests.helpers import FakeHTTPResponse, ensure_repo_on_path, suppress_output, temp_cwd

ensure_repo_on_path()

import ne_sources  # noqa: E402
import ne_tls  # noqa: E402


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


def _generate_ephemeral_ca_and_server_cert(tmpdir):
    """Generate a throwaway local CA + localhost/127.0.0.1 leaf cert using OpenSSL."""
    openssl = _find_openssl()
    if not openssl:
        return None

    ca_key = tmpdir / "ca.key"
    ca_crt = tmpdir / "ca.crt"
    srv_key = tmpdir / "srv.key"
    srv_csr = tmpdir / "srv.csr"
    srv_crt = tmpdir / "srv.crt"
    ca_cfg = tmpdir / "ca.cnf"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=NE-Scan Test CA\n"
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


class _LoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_HEAD(self):
        if self.path == "/head-405.csv":
            self.send_response(405)
            self.end_headers()
            return
        if self.path == "/head-403.csv":
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        if self.path in ("/head-405.csv", "/head-403.csv"):
            payload = b"Assignment,Organization Name\n00000C,Cisco Systems, Inc\n"
            self.send_response(206)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/ok.json":
            payload = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/rate-limit":
            payload = b'{"message": "API rate limit exceeded"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-RateLimit-Remaining", "0")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(500)
        self.end_headers()


class TestNeSources(unittest.TestCase):
    def test_registry_getters_and_url_builders(self):
        all_eps = ne_sources.list_endpoints()
        self.assertGreaterEqual(len(all_eps), 17)
        self.assertEqual(len(all_eps), len({ep.id for ep in all_eps}))
        for ep in all_eps:
            self.assertTrue(ep.url.startswith("https://"), msg=f"Non-HTTPS URL: {ep.id}")
            self.assertTrue(ep.probe_url.startswith("https://"), msg=f"Non-HTTPS probe URL: {ep.id}")
        db_eps = ne_sources.get_database_sources()
        upd_eps = ne_sources.get_app_update_sources()
        net_eps = ne_sources.get_network_intel_sources()
        self.assertEqual(len(db_eps) + len(upd_eps) + len(net_eps), len(all_eps))

        ep_oui = ne_sources.get_endpoint("ieee_oui_csv")
        self.assertEqual(ep_oui.url, ne_sources.IEEE_OUI_CSV_URL)
        with self.assertRaises(KeyError):
            ne_sources.get_endpoint("missing_endpoint")

        self.assertIn("/releases/latest", ne_sources.github_releases_url("o/r", latest=True))
        self.assertIn("per_page=10", ne_sources.github_releases_url("o/r", latest=False, per_page=10))
        self.assertIn("/tags?per_page=15", ne_sources.github_tags_url("o/r", per_page=15))
        self.assertTrue(ne_sources.github_commits_url("o/r", "main").endswith("/repos/o/r/commits/main"))
        self.assertEqual(ne_sources.github_releases_web_url("o/r"), "https://github.com/o/r/releases")

    def test_headers_rate_limit_and_payload_validation(self):
        self.assertIsNone(ne_sources._header_ci(None, "X-Test"))
        self.assertEqual(ne_sources._header_ci({"x-ratelimit-remaining": "0"}, "X-RateLimit-Remaining"), "0")
        self.assertIsNone(ne_sources._header_ci({"Content-Type": "text/plain"}, "X-Missing"))

        self.assertTrue(
            ne_sources._is_verified_github_rate_limit(
                "https://api.github.com/repos/a/b/releases",
                403,
                {"X-RateLimit-Remaining": "0"},
            )
        )
        self.assertTrue(
            ne_sources._is_verified_github_rate_limit(
                "https://api.github.com/repos/a/b/commits/main",
                429,
                {"x-ratelimit-remaining": "0"},
            )
        )
        self.assertFalse(
            ne_sources._is_verified_github_rate_limit(
                "https://api.github.com/repos/a/b/releases",
                403,
                {"X-RateLimit-Remaining": "5"},
            )
        )
        self.assertFalse(
            ne_sources._is_verified_github_rate_limit(
                "https://example.com/api",
                403,
                {"X-RateLimit-Remaining": "0"},
            )
        )

        # _build_request attaches GITHUB_TOKEN only for api.github.com
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_token_123"}):
            gh_req = ne_sources._build_request(
                "https://api.github.com/repos/a/b", "GET", extra_headers={"Range": "bytes=0-10"}
            )
            self.assertEqual(gh_req.get_header("Authorization"), "Bearer ghp_test_token_123")
            self.assertEqual(gh_req.get_header("Range"), "bytes=0-10")

            ext_req = ne_sources._build_request("https://ipinfo.io/json", "GET")
            self.assertIsNone(ext_req.get_header("Authorization"))

        # _validate_payload across payload types
        ep_json = ne_sources.get_endpoint("github_api_releases")
        self.assertEqual(ne_sources._validate_payload(ep_json, b"", False), (False, "Empty response body"))
        self.assertTrue(ne_sources._validate_payload(ep_json, b"[]", False)[0])
        self.assertFalse(ne_sources._validate_payload(ep_json, b"{bad", False)[0])
        self.assertFalse(ne_sources._validate_payload(ep_json, b"123", False)[0])
        self.assertTrue(ne_sources._validate_payload(ep_json, b'{"partial":', True)[0])
        self.assertFalse(ne_sources._validate_payload(ep_json, b"<html>", True)[0])

        ep_oui = ne_sources.get_endpoint("ieee_oui_csv")
        self.assertTrue(ne_sources._validate_payload(ep_oui, b"Registry,Assignment,Organization Name\n", True)[0])
        self.assertFalse(ne_sources._validate_payload(ep_oui, b"BadHeader,Col\n", True)[0])
        ep_iana = ne_sources.get_endpoint("iana_ipv4_special")
        self.assertFalse(ne_sources._validate_payload(ep_iana, b"no_commas_here", True)[0])

        ep_html = ne_sources.get_endpoint("github_releases_web")
        self.assertTrue(ne_sources._validate_payload(ep_html, b"<html>ok</html>", False)[0])
        self.assertFalse(ne_sources._validate_payload(ep_html, b"plain text", False)[0])

        ep_mv = ne_sources.get_endpoint("macvendors_api")
        self.assertTrue(ne_sources._validate_payload(ep_mv, b"Cisco Systems, Inc", False)[0])
        self.assertFalse(ne_sources._validate_payload(ep_mv, b"Unknown", False)[0])

        ep_ipify = ne_sources.get_endpoint("ipify_api")
        self.assertTrue(ne_sources._validate_payload(ep_ipify, b"203.0.113.10", False)[0])
        self.assertFalse(ne_sources._validate_payload(ep_ipify, b"not-an-ip", False)[0])

        ep_any = ne_sources.SourceEndpoint(
            id="custom", category="reference", name="Custom",
            url="https://example.com", probe_url="https://example.com", payload_type="any",
        )
        self.assertTrue(ne_sources._validate_payload(ep_any, b"anything", False)[0])

    def test_verify_endpoints_loopback_https_and_tls_enforcement(self):
        with temp_cwd() as tmp:
            certs = _generate_ephemeral_ca_and_server_cert(tmp)
            if certs is None:
                self.skipTest("OpenSSL binary unavailable for loopback HTTPS cert test")
            ca_crt, srv_crt, srv_key = certs

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
            server = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
            server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()

            try:
                base = f"https://127.0.0.1:{port}"
                eps = (
                    ne_sources.SourceEndpoint(
                        id="json_ok", category="app_update", name="JSON OK",
                        url=f"{base}/ok.json", probe_url=f"{base}/ok.json",
                        method="GET", expected_status=(200,), payload_type="json",
                    ),
                    ne_sources.SourceEndpoint(
                        id="ieee_oui_csv", category="database", name="HEAD 405 Fallback",
                        url=f"{base}/head-405.csv", probe_url=f"{base}/head-405.csv",
                        method="HEAD", expected_status=(200, 206), payload_type="csv",
                    ),
                    ne_sources.SourceEndpoint(
                        id="head_403_fb", category="database", name="HEAD 403 Fallback",
                        url=f"{base}/head-403.csv", probe_url=f"{base}/head-403.csv",
                        method="HEAD", expected_status=(200, 206), payload_type="csv",
                    ),
                )

                with mock.patch.object(ne_sources, "SOURCE_ENDPOINTS", eps):
                    # 1. Valid CA passes (and exercises HEAD->GET Range 206 fallback)
                    trusted_ctx = ne_tls.create_ssl_context(cafile=ca_crt)
                    res_ok = ne_sources.verify_endpoints(ssl_context=trusted_ctx, timeout=4.0)
                    self.assertTrue(res_ok["ok"], msg=res_ok)
                    self.assertEqual(res_ok["passed_count"], 3)
                    by_id = {r["id"]: r for r in res_ok["results"]}
                    self.assertEqual(by_id["ieee_oui_csv"]["method_used"], "GET")
                    self.assertEqual(by_id["ieee_oui_csv"]["status"], 206)
                    self.assertEqual(by_id["head_403_fb"]["method_used"], "GET")

                    # 2. Untrusted CA fails strictly with SSLCertVerificationError even with allow_rate_limit=True
                    untrusted_ctx = ssl.create_default_context()
                    res_bad = ne_sources.verify_endpoints(
                        ssl_context=untrusted_ctx, timeout=4.0, allow_rate_limit=True
                    )
                    self.assertFalse(res_bad["ok"])
                    self.assertEqual(res_bad["required_failed_count"], 3)
                    for item in res_bad["results"]:
                        self.assertIn("CERTIFICATE_VERIFY_FAILED", item["error"])
            finally:
                server.shutdown()
                server.server_close()

    def test_verify_endpoints_mocked_edge_cases_and_cli(self):
        gh_ep = ne_sources.get_endpoint("github_api_releases")
        head_ep = ne_sources.get_endpoint("ieee_oui_csv")
        adv_ep = ne_sources.get_endpoint("ipinfo_json")

        def fake_opener_rate_limit(req, timeout=8.0, context=None):
            if req.full_url == gh_ep.probe_url:
                raise urllib.error.HTTPError(
                    req.full_url, 403, "Forbidden", {"X-RateLimit-Remaining": "0"}, io.BytesIO(b"rate")
                )
            if req.full_url == head_ep.probe_url:
                if req.get_method() == "HEAD":
                    # Non-exception 405 return triggers fallback
                    return FakeHTTPResponse(405, {}, b"")
                raise urllib.error.HTTPError(
                    req.full_url, 503, "Unavailable", {}, io.BytesIO(b"down")
                )
            return FakeHTTPResponse(200, {}, b'{"ip": "203.0.113.5"}')

        with mock.patch.object(ne_sources, "SOURCE_ENDPOINTS", (gh_ep, head_ep, adv_ep)):
            # Without allow_rate_limit -> GitHub 403 fails
            r_strict = ne_sources.verify_endpoints(
                urlopen_fn=fake_opener_rate_limit,
                ssl_context=ne_tls.create_ssl_context(),
                allow_rate_limit=False,
            )
            self.assertFalse(r_strict["ok"])

            # With allow_rate_limit -> GitHub 403 rate-limit passes, head_ep 503 still fails
            r_rl = ne_sources.verify_endpoints(
                urlopen_fn=fake_opener_rate_limit,
                ssl_context=ne_tls.create_ssl_context(),
                allow_rate_limit=True,
            )
            self.assertFalse(r_rl["ok"])
            by_id = {r["id"]: r for r in r_rl["results"]}
            self.assertTrue(by_id["github_api_releases"]["ok"])
            self.assertTrue(by_id["github_api_releases"]["rate_limited"])
            self.assertFalse(by_id["ieee_oui_csv"]["ok"])
            self.assertTrue(by_id["ipinfo_json"]["ok"])

            # Non-GitHub 403 with X-RateLimit-Remaining: 0 MUST NOT pass under allow_rate_limit=True
            def fake_non_gh_403(req, timeout=8.0, context=None):
                raise urllib.error.HTTPError(
                    req.full_url, 403, "Forbidden", {"X-RateLimit-Remaining": "0"}, io.BytesIO(b"nope")
                )

            r_non_gh = ne_sources.verify_endpoints(
                categories=["database"],
                urlopen_fn=fake_non_gh_403,
                ssl_context=ne_tls.create_ssl_context(),
                allow_rate_limit=True,
            )
            self.assertFalse(r_non_gh["ok"])

            # Unexpected HTTP status & bad payload
            def fake_bad_status_and_payload(req, timeout=8.0, context=None):
                if req.full_url == gh_ep.probe_url:
                    return FakeHTTPResponse(201, {}, b"{}")
                return FakeHTTPResponse(200, {}, b"not-json")

            r_bad_stat = ne_sources.verify_endpoints(
                categories="app_update,network_intel",
                urlopen_fn=fake_bad_status_and_payload,
                ssl_context=ne_tls.create_ssl_context(),
            )
            self.assertFalse(r_bad_stat["ok"])
            self.assertIn("Unexpected HTTP status", r_bad_stat["results"][0]["error"])
            self.assertIn("Invalid JSON", r_bad_stat["results"][1]["error"])

        # CLI --list and --check formatting & exit codes
        with suppress_output() as (out_l, _):
            self.assertEqual(ne_sources.main(["--list"]), 0)
            self.assertIn("ieee_oui_csv", out_l.getvalue())

        with suppress_output() as (out_lj, _):
            self.assertEqual(ne_sources.main(["--list", "--category", "app_update", "--json"]), 0)
            parsed = json.loads(out_lj.getvalue())
            self.assertTrue(all(x["category"] == "app_update" for x in parsed))

        ok_summary = {
            "ok": True,
            "checked_count": 2,
            "passed_count": 2,
            "failed_count": 0,
            "required_failed_count": 0,
            "allow_rate_limit": True,
            "results": [
                {
                    "id": "github_api_releases", "category": "app_update", "name": "GH",
                    "url": "u", "probe_url": "u", "method_used": "GET", "status": 403,
                    "ok": True, "required_in_gate": True, "rate_limited": True,
                    "elapsed_ms": 12.3, "payload_ok": True, "error": None,
                },
                {
                    "id": "github_releases_web", "category": "app_update", "name": "Web",
                    "url": "u2", "probe_url": "u2", "method_used": "HEAD", "status": 200,
                    "ok": True, "required_in_gate": True, "rate_limited": False,
                    "elapsed_ms": 5.0, "payload_ok": True, "error": None,
                },
            ],
        }
        fail_summary = {
            "ok": False,
            "checked_count": 2,
            "passed_count": 0,
            "failed_count": 2,
            "required_failed_count": 1,
            "allow_rate_limit": False,
            "results": [
                {
                    "id": "ieee_oui_csv", "category": "database", "name": "IEEE",
                    "url": "u", "probe_url": "u", "method_used": "HEAD", "status": None,
                    "ok": False, "required_in_gate": True, "rate_limited": False,
                    "elapsed_ms": 10.0, "payload_ok": True, "error": "DNS fail",
                },
                {
                    "id": "ipinfo_json", "category": "network_intel", "name": "IPinfo",
                    "url": "u2", "probe_url": "u2", "method_used": "GET", "status": 500,
                    "ok": False, "required_in_gate": False, "rate_limited": False,
                    "elapsed_ms": 10.0, "payload_ok": True, "error": "HTTP 500",
                },
            ],
        }

        with mock.patch("ne_sources.verify_endpoints", return_value=ok_summary), \
             suppress_output() as (out_ok, _):
            self.assertEqual(ne_sources.main(["--check", "--allow-rate-limit"]), 0)
            self.assertIn("RATE-LIMIT(OK)", out_ok.getvalue())
            self.assertIn("PASS", out_ok.getvalue())

        with mock.patch("ne_sources.verify_endpoints", return_value=fail_summary), \
             suppress_output() as (out_fail, _):
            self.assertEqual(ne_sources.main(["--check"]), 1)
            self.assertIn("FAIL", out_fail.getvalue())
            self.assertIn("WARN", out_fail.getvalue())

        with mock.patch("ne_sources.verify_endpoints", return_value=ok_summary), \
             suppress_output() as (out_json, _):
            self.assertEqual(ne_sources.main(["--check", "--json"]), 0)
            self.assertTrue(json.loads(out_json.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
