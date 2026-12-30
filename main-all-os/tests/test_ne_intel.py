"""Mocked unit tests for ne_intel.py (100% AST function coverage)."""

import io
import json
import os
import stat
import unittest
import urllib.error
from unittest import mock

from tests.helpers import ensure_repo_on_path, temp_cwd

ensure_repo_on_path()
import ne_intel  # noqa: E402


class _FakeResp:
    def __init__(self, body: bytes | str):
        self._data = body.encode("utf-8") if isinstance(body, str) else body

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


class TestNeIntel(unittest.TestCase):
    def test_api_keys_mask_load_save_and_env(self):
        self.assertEqual(ne_intel.mask_secret(""), "")
        self.assertEqual(ne_intel.mask_secret("short"), "****")
        self.assertEqual(ne_intel.mask_secret("abcd1234wxyz"), "abcd...wxyz")

        with temp_cwd() as tmp:
            data_dir = tmp / "data"
            data_dir.mkdir()
            with mock.patch.object(ne_intel.ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NE_SCAN_IPINFO_TOKEN", None)
                os.environ.pop("NE_SCAN_VT_API_KEY", None)

                # Missing file returns blanks
                self.assertEqual(ne_intel.load_api_keys(), {"ipinfo_token": "", "virustotal_api_key": ""})

                path = ne_intel.save_api_keys(ipinfo_token="tok_1234567890", virustotal_api_key="vt_abcdefghij")
                self.assertTrue(os.path.isfile(path))
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

                st = ne_intel.get_api_key_status()
                self.assertTrue(st["ipinfo_configured"])
                self.assertEqual(st["ipinfo_masked"], "tok_...7890")
                self.assertTrue(st["virustotal_configured"])

                # Env var overrides file
                with mock.patch.dict(os.environ, {"NE_SCAN_IPINFO_TOKEN": "env_tok_9999"}):
                    self.assertEqual(ne_intel.load_api_keys()["ipinfo_token"], "env_tok_9999")

                # Corrupt file / non-dict JSON falls back cleanly
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("[]")
                self.assertEqual(ne_intel._read_api_keys_file(), {"ipinfo_token": "", "virustotal_api_key": ""})
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("{bad json")
                self.assertEqual(ne_intel._read_api_keys_file(), {"ipinfo_token": "", "virustotal_api_key": ""})

    def test_ipinfo_download_stats_and_offline_lookup(self):
        fake_csvs = {
            "location": "network,city,region,country_code,timezone\n1.0.0.0/24,Sydney,NSW,AU,Australia/Sydney\nbad_cidr,X,Y,Z,UTC\n\n",
            "asn": "network,asn,name,type\n1.0.0.0/24,AS13335,Cloudflare,hosting\n",
            "privacy": "network,hosting,proxy,tor,relay,vpn,service\n1.0.0.1,true,false,false,false,true,TestVPN\n",
            "company": "start_ip,end_ip,name,domain,type\n1.0.0.0,1.0.0.255,Cloudflare,cloudflare.com,hosting\nbad,row,x,y,z\n",
        }

        def _fake_urlopen(req, timeout=15.0, context=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "location" in url:
                return _FakeResp(fake_csvs["location"])
            if "asn" in url:
                return _FakeResp(fake_csvs["asn"])
            if "privacy" in url:
                return _FakeResp(fake_csvs["privacy"])
            return _FakeResp(fake_csvs["company"])

        with temp_cwd() as tmp:
            data_dir = tmp / "data"
            data_dir.mkdir()
            ne_intel.clear_ipinfo_cache()
            with mock.patch.object(ne_intel.ne_paths, "DATA_DIR", str(data_dir)), \
                 mock.patch.object(ne_intel.urllib.request, "urlopen", side_effect=_fake_urlopen):
                empty_stats = ne_intel.get_ipinfo_db_stats()
                self.assertEqual(empty_stats["installed_count"], 0)
                self.assertFalse(ne_intel.lookup_ipinfo_offline("1.0.0.1")["matched"])

                dl = ne_intel.download_ipinfo_databases(token="fake_tok")
                self.assertTrue(dl["ok"])
                self.assertGreaterEqual(dl["total_rows"], 4)

                stats = ne_intel.get_ipinfo_db_stats()
                self.assertEqual(stats["installed_count"], 4)

                # Invalid IP
                self.assertFalse(ne_intel.lookup_ipinfo_offline("not-an-ip")["matched"])

                # Hit across all 4 CSVs + cache reuse on second call
                hit = ne_intel.lookup_ipinfo_offline("1.0.0.1")
                self.assertTrue(hit["matched"])
                self.assertEqual(hit["location"]["city"], "Sydney")
                self.assertEqual(hit["asn"]["asn"], "AS13335")
                self.assertEqual(hit["privacy"]["vpn"], "true")
                self.assertEqual(hit["company"]["name"], "Cloudflare")
                hit2 = ne_intel.lookup_ipinfo_offline("1.0.0.1")
                self.assertTrue(hit2["matched"])

    def test_online_ipinfo_virustotal_enrich_and_display(self):
        ipinfo_body = json.dumps({
            "ip": "8.8.8.8",
            "hostname": "dns.google",
            "city": "Mountain View",
            "region": "California",
            "country": "US",
            "loc": "37.4056,-122.0775",
            "org": "AS15169 Google LLC",
            "postal": "94043",
            "timezone": "America/Los_Angeles",
            "anycast": True,
            "privacy": {"vpn": False, "proxy": False, "tor": False, "relay": False, "hosting": True, "service": ""},
            "company": {"name": "Google LLC"},
        })
        vt_body = json.dumps({
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 58, "undetected": 34},
                    "reputation": 568,
                    "as_owner": "Google LLC",
                    "asn": 15169,
                    "country": "US",
                    "continent": "NA",
                    "network": "8.8.8.0/24",
                    "regional_internet_registry": "ARIN",
                    "jarm": "abc123",
                    "tags": ["dns", "public"],
                    "total_votes": {"harmless": 100, "malicious": 1},
                }
            }
        })

        with mock.patch.object(ne_intel.urllib.request, "urlopen", return_value=_FakeResp(ipinfo_body)):
            r_ip = ne_intel.lookup_ipinfo_online("8.8.8.8", token="tok")
            self.assertTrue(r_ip["ok"])
            self.assertTrue(r_ip["anycast"])

        with mock.patch.object(ne_intel.urllib.request, "urlopen", return_value=_FakeResp("[]")):
            self.assertFalse(ne_intel.lookup_ipinfo_online("8.8.8.8", token="")["ok"])

        http_429 = urllib.error.HTTPError("https://ipinfo.io", 429, "Too Many", {}, io.BytesIO(b""))
        with mock.patch.object(ne_intel.urllib.request, "urlopen", side_effect=http_429):
            self.assertIn("429", ne_intel.lookup_ipinfo_online("8.8.8.8")["error"])
        with mock.patch.object(ne_intel.urllib.request, "urlopen", side_effect=OSError("net down")):
            self.assertFalse(ne_intel.lookup_ipinfo_online("8.8.8.8")["ok"])

        # VirusTotal paths
        self.assertFalse(ne_intel.lookup_virustotal_ip("bad-ip", api_key="k")["ok"])
        self.assertTrue(ne_intel.lookup_virustotal_ip("192.168.1.1", api_key="k")["skipped"])
        self.assertFalse(ne_intel.lookup_virustotal_ip("8.8.8.8", api_key="")["configured"])

        with mock.patch.object(ne_intel.urllib.request, "urlopen", return_value=_FakeResp(vt_body)):
            r_vt = ne_intel.lookup_virustotal_ip("8.8.8.8", api_key="k")
            self.assertTrue(r_vt["ok"])
            self.assertEqual(r_vt["verdict"], "CLEAN")

        # Malicious & Suspicious verdicts
        for stats, expected in (
            ({"malicious": 2, "suspicious": 0, "harmless": 10, "undetected": 0}, "MALICIOUS"),
            ({"malicious": 0, "suspicious": 1, "harmless": 10, "undetected": 0}, "SUSPICIOUS"),
        ):
            body = json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}})
            with mock.patch.object(ne_intel.urllib.request, "urlopen", return_value=_FakeResp(body)):
                self.assertEqual(ne_intel.lookup_virustotal_ip("8.8.8.8", api_key="k")["verdict"], expected)

        http_401 = urllib.error.HTTPError("https://vt", 401, "Unauth", {}, io.BytesIO(b""))
        with mock.patch.object(ne_intel.urllib.request, "urlopen", side_effect=http_401):
            self.assertIn("401", ne_intel.lookup_virustotal_ip("8.8.8.8", api_key="k")["error"])
        with mock.patch.object(ne_intel.urllib.request, "urlopen", side_effect=OSError("timeout")):
            self.assertFalse(ne_intel.lookup_virustotal_ip("8.8.8.8", api_key="k")["ok"])

        # enrich_ip invalid + full online + PTR error
        self.assertFalse(ne_intel.enrich_ip("not-an-ip")["valid"])
        with mock.patch.object(ne_intel.socket, "gethostbyaddr", side_effect=OSError("no ptr")), \
             mock.patch.object(ne_intel, "lookup_ipinfo_offline", return_value={"matched": True, "location": {"network": "8.8.8.0/24", "city": "MV", "timezone": "UTC"}, "asn": {"asn": "AS15169", "name": "Google", "type": "hosting"}, "privacy": {"vpn": "true", "service": "Warp"}, "company": {"name": "Google", "domain": "google.com", "type": "hosting"}}), \
             mock.patch.object(ne_intel, "lookup_ipinfo_online", return_value={"ok": True, "hostname": "dns.google", "city": "Mountain View", "region": "CA", "country": "US", "loc": "37,-122", "postal": "94043", "timezone": "America/LA", "org": "AS15169 Google", "anycast": True, "privacy": {"vpn": False, "hosting": True, "service": "Google"}}), \
             mock.patch.object(ne_intel, "lookup_virustotal_ip", return_value={"ok": True, "verdict": "CLEAN", "malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 10, "total_engines": 60, "reputation": 10, "votes_harmless": 5, "votes_malicious": 0, "as_owner": "Google", "asn": 15169, "network": "8.8.8.0/24", "rir": "ARIN", "jarm": "jj", "tags": ["dns"]}):
            enriched = ne_intel.enrich_ip("8.8.8.8", include_online=True, resolve_ptr=True)
            enriched["ptr_hostname"] = "dns.google"
            disp = ne_intel.format_lookup_display({"type": "ip", "data": enriched})
            self.assertEqual(len(disp["cards"]), 4)
            self.assertTrue(any(r["category"] == "IPinfo Live" for r in disp["detail_rows"]))
            self.assertTrue(any(r["source"] == "VirusTotal" for r in disp["intel_rows"]))

        # Offline private IP display + vt/ipinfo error display branches
        err_disp = ne_intel.format_lookup_display({
            "type": "ip",
            "data": {
                "ip": "1.1.1.1",
                "version": 4,
                "is_public": True,
                "is_bogon": False,
                "ipinfo_online": {"ok": False, "error": "rate limit"},
                "virustotal": {"ok": False, "error": "no key"},
            },
        })
        self.assertEqual(err_disp["cards"][3]["value"], "N/A")

        plain_disp = ne_intel.format_lookup_display({"type": "ip", "data": {"ip": "192.168.1.1", "version": 4, "is_public": False, "is_bogon": True}})
        self.assertEqual(plain_disp["cards"][3]["value"], "Offline")
        self.assertTrue(plain_disp["intel_rows"])

        # CIDR / MAC / Vendor displays
        cidr_d = ne_intel.format_lookup_display({"type": "cidr", "data": {"network": "192.168.1.0/24", "prefixlen": 24, "netmask": "255.255.255.0", "usable_hosts": 254, "total_addresses": 256, "wildcard_mask": "0.0.0.255", "ptr_hostname": "gw"}})
        self.assertEqual(len(cidr_d["cards"]), 4)
        mac_d = ne_intel.format_lookup_display({"type": "mac", "data": {"normalized": "00:00:0C:01:02:03", "oui": "00:00:0C", "vendor": "Cisco"}})
        self.assertEqual(len(mac_d["cards"]), 4)
        vend_d = ne_intel.format_lookup_display({"type": "vendor", "data": {"keyword": "cisco", "total": 1, "matches": [{"oui": "00:00:0C", "vendor": "Cisco"}]}})
        self.assertEqual(len(vend_d["detail_rows"]), 1)


if __name__ == "__main__":
    unittest.main()
