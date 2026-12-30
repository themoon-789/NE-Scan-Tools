"""Mocked unit tests for mac_ip_db.py (100% function coverage)."""

import json
import ssl
import unittest
from unittest import mock

import mac_ip_db as db
import ne_sources
from tests.helpers import FakeHTTPResponse, temp_cwd


class TestMacIpDb(unittest.TestCase):
    def test_normalize_mac_and_flags(self):
        self.assertEqual(db.normalize_mac(""), "N/A")
        self.assertEqual(db.normalize_mac("N/A"), "N/A")
        self.assertEqual(db.normalize_mac("not-a-mac"), "N/A")
        self.assertEqual(db.normalize_mac("0050.56ab.cdef"), "00:50:56:AB:CD:EF")
        self.assertEqual(db.normalize_mac("bc2411010203"), "BC:24:11:01:02:03")
        self.assertEqual(db.normalize_mac("a:b:c:d:e:f"), "0A:0B:0C:0D:0E:0F")
        self.assertEqual(db.normalize_mac("aa-bb-cc-11-22-33"), "AA:BB:CC:11:22:33")

        self.assertTrue(db.is_multicast_mac("01:00:5E:00:00:01"))
        self.assertTrue(db.is_multicast_mac("FF:FF:FF:FF:FF:FF"))
        self.assertFalse(db.is_multicast_mac("00:50:56:11:22:33"))
        self.assertFalse(db.is_multicast_mac("invalid"))

        self.assertTrue(db.is_locally_administered("AA:BB:CC:11:22:33"))
        self.assertTrue(db.is_locally_administered("02:11:22:33:44:55"))
        self.assertFalse(db.is_locally_administered("FF:EE:DD:CC:BB:AA"))
        self.assertFalse(db.is_locally_administered("00:50:56:11:22:33"))
        self.assertFalse(db.is_locally_administered("invalid"))

    def test_oui_cache_and_lookup_vendor(self):
        with temp_cwd() as tmp:
            missing = str(tmp / "missing.json")
            self.assertEqual(db.load_oui_cache(missing), {})

            bad = tmp / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            self.assertEqual(db.load_oui_cache(str(bad)), {})

            non_dict = tmp / "list.json"
            non_dict.write_text("[1,2,3]", encoding="utf-8")
            self.assertEqual(db.load_oui_cache(str(non_dict)), {})

            good = tmp / "oui_cache.json"
            good.write_text(json.dumps({"de:ad:be": "CachedCorp"}), encoding="utf-8")
            self.assertEqual(db.load_oui_cache(str(good)), {"DE:AD:BE": "CachedCorp"})

            with mock.patch.object(db, "OUI_CACHE_PATH", str(good)):
                db._OUI_CACHE_META = (None, None)
                self.assertEqual(db.lookup_vendor("DE:AD:BE:11:22:33"), "CachedCorp")
                # second read hits in-memory mtime cache
                self.assertEqual(db.lookup_vendor("DE:AD:BE:44:55:66"), "CachedCorp")

            # missing default path resets memory cache
            with mock.patch.object(db, "OUI_CACHE_PATH", missing):
                db._OUI_CACHE_META = (None, None)
                self.assertEqual(db.lookup_vendor("N/A"), "Unknown")
                self.assertEqual(db.lookup_vendor("BC:24:11:01:02:03"), "Proxmox")
                self.assertEqual(db.lookup_vendor("CC:2D:E0:11:22:33"), "MikroTik")
                self.assertEqual(db.lookup_vendor("00:18:0A:11:22:33"), "Cisco Meraki")
                self.assertEqual(db.lookup_vendor("84:F3:EB:11:22:33"), "Espressif")
                self.assertEqual(db.lookup_vendor("AA:BB:CC:11:22:33"), "Private/Randomized MAC")
                self.assertEqual(db.lookup_vendor("AA:BB:CC:11:22:33", include_laa=False), "Unknown")
                self.assertEqual(db.lookup_vendor("FF:EE:DD:CC:BB:AA"), "Unknown")

            # Custom db with 4 / 3.5 / 2 octet prefixes
            custom = {"11:22:33:44": "Four", "22:33:44:5": "ThreeHalf", "02:42": "Docker"}
            self.assertEqual(db.lookup_vendor("11:22:33:44:55:66", db=custom), "Four")
            self.assertEqual(db.lookup_vendor("22:33:44:55:66:77", db=custom), "ThreeHalf")
            self.assertEqual(db.lookup_vendor("02:42:AC:11:00:02", db=custom), "Docker")

    def test_analyze_mac_search_and_update_cache(self):
        self.assertEqual(db.DB_UPDATED, "2026-12")
        self.assertEqual(db.IEEE_OUI_CSV_URL, ne_sources.IEEE_OUI_CSV_URL)
        self.assertEqual(db.ONLINE_OUI_API_URL, ne_sources.ONLINE_OUI_API_URL)
        self.assertEqual(list(db.OUI_DATABASE.keys()), sorted(db.OUI_DATABASE.keys()))
        self.assertGreaterEqual(len(db.OUI_DATABASE), 2070)
        self.assertTrue(all(str(v).strip() for v in db.OUI_DATABASE.values()))
        self.assertEqual(len(db.SPECIAL_IP_RANGES), len({str(r[0]) for r in db.SPECIAL_IP_RANGES}))
        self.assertEqual(len(db.KNOWN_IP_SERVICES), len({str(s[0]) for s in db.KNOWN_IP_SERVICES}))
        self.assertEqual(db.lookup_vendor("AC:8B:A9:11:22:33"), "Ubiquiti")
        self.assertEqual(db.lookup_vendor("94:E6:86:11:22:33"), "Espressif")
        self.assertEqual(db.lookup_vendor("BC:D0:74:11:22:33"), "Apple")
        self.assertEqual(db.lookup_vendor("98:FE:54:11:22:33"), "Raspberry Pi")
        self.assertEqual(db.lookup_vendor("AC:71:2E:11:22:33"), "Fortinet")
        self.assertEqual(db.lookup_vendor("E0:CB:BC:11:22:33"), "Cisco Meraki")
        self.assertEqual(db.lookup_vendor("F4:1E:57:11:22:33"), "MikroTik")

        self.assertFalse(db.analyze_mac("bad")["valid"])
        info_uni = db.analyze_mac("0050.56ab.cdef")
        self.assertTrue(info_uni["valid"])
        self.assertEqual(info_uni["vendor"], "VMware")
        self.assertIn("IEEE", info_uni["address_type"])
        self.assertEqual(db.analyze_mac("FF:FF:FF:FF:FF:FF")["address_type"], "Broadcast")
        self.assertEqual(db.analyze_mac("01:00:5E:00:00:01")["address_type"], "Multicast")
        self.assertIn("Private", db.analyze_mac("06:11:22:33:44:55")["address_type"])

        self.assertEqual(db.search_oui_by_vendor(""), ([], 0))
        matches, total = db.search_oui_by_vendor("ubiquiti", limit=5)
        self.assertGreaterEqual(total, 10)
        self.assertEqual(len(matches), 5)

        csv_body = (
            "Registry,Assignment,Organization Name,Organization Address\n"
            "MA-L,AABBCC,Ignored,Addr\n"
            "MA-L,001122,TestVendor Corp,Addr\n"
            "MA-L,BAD,SkipMe,Addr\n"
        ).encode("utf-8")
        with temp_cwd() as tmp, \
             mock.patch("mac_ip_db.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {}, csv_body)) as m_oui_open:
            target = str(tmp / "sub" / "oui_cache.json")
            count, path = db.update_oui_cache(cache_path=target)
            self.assertEqual(count, 2)
            self.assertEqual(path, target)
            ctx_oui = m_oui_open.call_args.kwargs.get("context")
            self.assertIsInstance(ctx_oui, ssl.SSLContext)
            self.assertEqual(ctx_oui.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx_oui.check_hostname)

            # Also verify default cache path updates in-memory cache
            default_target = str(tmp / "default_oui.json")
            with mock.patch.object(db, "OUI_CACHE_PATH", default_target):
                count2, _ = db.update_oui_cache()
                self.assertEqual(count2, 2)
                self.assertEqual(db.lookup_vendor("00:11:22:33:44:55"), "TestVendor Corp")
                stats = db.get_db_stats()
                self.assertEqual(stats["cached_oui_count"], 2)
                self.assertEqual(stats["app_version"], db.APP_VERSION)

            # lookup_vendor_online: invalid, multicast, local hit, online hit, and failure
            self.assertEqual(db.lookup_vendor_online("bad"), "Unknown")
            self.assertEqual(db.lookup_vendor_online("01:00:5E:00:00:01"), "Unknown")
            self.assertEqual(db.lookup_vendor_online("00:50:56:11:22:33"), "VMware")

            temp_cache = str(tmp / "online_oui.json")
            with mock.patch.object(db, "OUI_CACHE_PATH", temp_cache):
                db._OUI_CACHE_META = (None, None)
                with mock.patch("mac_ip_db.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {}, b"Acme Network Corp")) as m_onl:
                    self.assertEqual(db.lookup_vendor_online("00:DE:AD:01:02:03"), "Acme Network Corp")
                    self.assertEqual(db.lookup_vendor("00:DE:AD:99:88:77"), "Acme Network Corp")
                    ctx_onl = m_onl.call_args.kwargs.get("context")
                    self.assertIsInstance(ctx_onl, ssl.SSLContext)
                    self.assertEqual(ctx_onl.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(ctx_onl.check_hostname)
                with mock.patch("mac_ip_db.urllib.request.urlopen", return_value=FakeHTTPResponse(200, {}, b"Not Found")):
                    self.assertEqual(db.lookup_vendor_online("00:CA:FE:01:02:03"), "Unknown")
                with mock.patch("mac_ip_db.urllib.request.urlopen", side_effect=OSError("offline")):
                    self.assertEqual(db.lookup_vendor_online("00:CA:FE:01:02:03"), "Unknown")

    def test_classify_ip_and_calculate_subnet(self):
        self.assertFalse(db.classify_ip("not-an-ip")["valid"])

        self.assertEqual(db.classify_ip("8.8.8.8")["service"], "Google Public DNS")
        self.assertTrue(db.classify_ip("8.8.8.8")["is_public"])
        self.assertEqual(db.classify_ip("10.1.2.3")["rfc"], "RFC 1918")
        self.assertEqual(db.classify_ip("100.64.1.5")["rfc"], "RFC 6598")
        self.assertEqual(db.classify_ip("169.254.1.1")["rfc"], "RFC 3927")
        self.assertEqual(db.classify_ip("172.16.0.1")["legacy_class"], "B")
        self.assertEqual(db.classify_ip("192.168.1.1")["legacy_class"], "C")
        self.assertEqual(db.classify_ip("224.0.0.5")["service"], "OSPF AllSPFRouters")
        self.assertEqual(db.classify_ip("240.0.0.1")["legacy_class"], "E (Reserved)")
        self.assertEqual(db.classify_ip("2001:db8::1")["rfc"], "RFC 3849")
        self.assertEqual(db.classify_ip("3fff::1")["rfc"], "RFC 9637")
        self.assertEqual(db.classify_ip("fe80::1")["rfc"], "RFC 4291")
        self.assertEqual(db.classify_ip("2606:4700:4700::1111")["service"], "Cloudflare DNS (IPv6)")
        self.assertEqual(db.classify_ip("2620:fe::fe")["service"], "Quad9 DNS (IPv6 Security)")
        self.assertEqual(db.classify_ip("fd7a:115c:a1e0::1")["service"], "Tailscale IPv6 Mesh (ULA)")

        self.assertFalse(db.calculate_subnet("bad/cidr")["valid"])
        s26 = db.calculate_subnet("192.168.10.5/26")
        self.assertEqual(s26["network"], "192.168.10.0/26")
        self.assertEqual(s26["wildcard_mask"], "0.0.0.63")
        self.assertEqual(s26["usable_hosts"], 62)

        s31 = db.calculate_subnet("10.0.0.0/31")
        self.assertEqual(s31["usable_hosts"], 2)

        s32 = db.calculate_subnet("8.8.8.8/32")
        self.assertEqual(s32["usable_hosts"], 1)
        self.assertEqual(s32["service"], "Google Public DNS")

        s6 = db.calculate_subnet("2001:db8::1/64")
        self.assertEqual(s6["version"], 6)
        self.assertEqual(s6["broadcast"], "-")

        # Separate subnet_mask, binary/hex, VLSM, and mocked PTR
        with mock.patch("mac_ip_db.socket.gethostbyaddr", return_value=("gw.local", [], ["192.168.10.1"])):
            s_vlsm = db.calculate_subnet("192.168.10.1", subnet_mask="255.255.255.0", include_subnets=4, resolve_ptr=True)
        self.assertTrue(s_vlsm["valid"])
        self.assertEqual(s_vlsm["ip_class"], "Class C")
        self.assertEqual(s_vlsm["ptr_hostname"], "gw.local")
        self.assertEqual(len(s_vlsm["vlsm_subnets"]), 4)
        self.assertEqual(s_vlsm["vlsm_subnets"][0]["cidr"], "192.168.10.0/26")


if __name__ == "__main__":
    unittest.main()
