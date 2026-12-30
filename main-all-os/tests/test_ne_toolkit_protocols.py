#!/usr/bin/env python3
"""
Unit Tests for `ne_toolkit` Core Protocols, MIBs, Storage & Cross-OS Utilities
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

MAIN_DIR = Path(__file__).resolve().parent.parent
if str(MAIN_DIR) not in sys.path:
    sys.path.insert(0, str(MAIN_DIR))

from ne_toolkit import db as tk_db  # noqa: E402
from ne_toolkit import dns_whois  # noqa: E402
from ne_toolkit import mibs  # noqa: E402
from ne_toolkit import models  # noqa: E402
from ne_toolkit import net_utils  # noqa: E402
from ne_toolkit import netflow  # noqa: E402
from ne_toolkit import snmp  # noqa: E402
from ne_toolkit import syslog  # noqa: E402
from ne_toolkit import tftp  # noqa: E402


class TestModelsAndDatabase(unittest.TestCase):
    """ทดสอบ models.py และ db.py (SQLite Thread-Safe Store)"""

    def test_models_validation_and_csv_safe(self):
        self.assertRegex(models.utc_timestamp(), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        err = models.ToolkitValidationError("bad port", param_name="port")
        self.assertEqual(err.to_dict()["details"]["param"], "port")
        ex_err = models.ToolkitExecutionError("timeout", reason="timeout")
        self.assertEqual(ex_err.to_dict()["reason"], "timeout")

        self.assertTrue(models.is_ip_address("192.168.1.1"))
        self.assertTrue(models.is_ip_address("::1"))
        self.assertFalse(models.is_ip_address("not-an-ip"))

        self.assertEqual(models.validate_port("161"), 161)
        for bad_port in (True, "abc", 0, 70000):
            with self.assertRaises(models.ToolkitValidationError):
                models.validate_port(bad_port)

        self.assertEqual(models.validate_host_or_ip(" router-01 "), "router-01")
        for bad_host in ("", "   ", "host name"):
            with self.assertRaises(models.ToolkitValidationError):
                models.validate_host_or_ip(bad_host)

        self.assertEqual(models.csv_safe(None), "")
        self.assertEqual(models.csv_safe("=cmd|'/C calc'!A0"), "'=cmd|'/C calc'!A0")
        self.assertEqual(models.csv_safe("  +123"), "'  +123")
        self.assertEqual(models.csv_safe("\t@SUM"), "'\t@SUM")
        self.assertEqual(models.csv_safe("normal-text"), "normal-text")

        self.assertEqual(models.rows_to_csv([], ["a"]), "")
        csv_text = models.rows_to_csv([{"a": "=1+1", "b": "ok"}], ["a", "b"])
        self.assertIn("'=1+1", csv_text)
        self.assertIn("a,b", csv_text)

    def test_database_crud_and_context_manager(self):
        default_p = tk_db.get_default_db_path()
        self.assertTrue(str(default_p).endswith("ne_scan.sqlite"))

        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "test.sqlite"
            with tk_db.ToolkitDatabase(db_file) as database:
                self.assertTrue(bool(database.sqlite_version))
                # Config archives
                snap = database.save_config_snapshot(
                    device_name="rtr1",
                    device_ip="10.0.0.1",
                    config_type="running",
                    content="hostname rtr1\n",
                    tags=["core"],
                    notes="initial",
                )
                self.assertEqual(snap["device_name"], "rtr1")
                fetched = database.get_config_snapshot(snap["id"])
                self.assertIsNotNone(fetched)
                self.assertEqual(len(database.list_config_snapshots("rtr1", tag="core")), 1)
                self.assertEqual(len(database.list_config_snapshots()), 1)
                upd_snap = database.update_config_snapshot(snap["id"], content="hostname rtr2\n", tags=["edge"], notes="updated")
                self.assertEqual(upd_snap["device_name"], "rtr1")
                self.assertTrue(database.delete_config_snapshot(snap["id"]))

                # Subnets & IPAM
                sub = database.upsert_ipam_subnet("10.0.0.0/24", name="LAN", description="Main")
                self.assertEqual(sub["name"], "LAN")
                self.assertEqual(len(database.list_ipam_subnets()), 1)

                old_ts = "2020-01-01T00:00:00Z"
                self.assertGreater(tk_db.compute_days_unused(old_ts), 100)
                self.assertEqual(tk_db.compute_days_unused("bad-ts"), 0)

                ip_row = database.upsert_ipam_entry(
                    "10.0.0.10",
                    subnet_cidr="10.0.0.0/24",
                    mac_address="aa:bb:cc:dd:ee:ff",
                    hostname="pc1",
                    vendor="Cisco",
                    status="used",
                    last_seen=old_ts,
                )
                self.assertEqual(ip_row["ip_address"], "10.0.0.10")
                self.assertIsNotNone(database.get_ipam_entry("10.0.0.10"))
                self.assertEqual(
                    len(database.list_ipam_entries(subnet_cidr="10.0.0.0/24", status="used")),
                    1,
                )
                self.assertTrue(database.delete_ipam_entry("10.0.0.10"))
                self.assertTrue(database.delete_ipam_subnet("10.0.0.0/24"))

                # Syslog
                sl = database.insert_syslog(
                    source_ip="10.0.0.1",
                    message="Interface down",
                    facility=16,
                    severity=3,
                    hostname="rtr1",
                    tag="%LINK-3-UPDOWN",
                )
                self.assertEqual(sl["hostname"], "rtr1")
                self.assertEqual(len(database.query_syslog(search="Interface")), 1)
                self.assertEqual(database.clear_syslog(), 1)

                # SNMP traps
                tr = database.insert_snmp_trap(
                    source_ip="10.0.0.1",
                    snmp_version="v2c",
                    community="public",
                    enterprise_oid="1.3.6.1.4.1.9",
                    trap_oid="1.3.6.1.6.3.1.1.5.3",
                    severity="critical",
                    varbinds=[{"oid": "1.3.6.1.2.1.2.2.1.1.1", "value": 1}],
                )
                self.assertEqual(tr["severity"], "critical")
                self.assertEqual(len(database.query_snmp_traps(community="public")), 1)
                self.assertEqual(database.clear_snmp_traps(), 1)

                # NetFlow
                database.insert_netflow_record("10.0.0.10", "10.0.0.20", src_port=12345, dst_port=443, protocol=6, packets=5, octets=1500)
                inserted_nf = database.insert_netflow_batch(
                    [
                        {
                            "exporter_ip": "10.0.0.1",
                            "src_ip": "10.0.0.10",
                            "dst_ip": "10.0.0.20",
                            "src_port": 12345,
                            "dst_port": 443,
                            "protocol": 6,
                            "packets": 5,
                            "octets": 1500,
                        }
                    ]
                )
                self.assertEqual(inserted_nf, 1)
                self.assertEqual(len(database.query_netflow()), 2)
                self.assertEqual(database.summarize_netflow_top_talkers()[0]["total_octets"], 3000)
                self.assertEqual(database.clear_netflow(), 2)

                # Availability
                ev = database.insert_availability_event(
                    "10.0.0.1", status="up", check_method="icmp", latency_ms=2.5
                )
                self.assertEqual(ev["status"], "up")
                self.assertEqual(len(database.query_availability_events("10.0.0.1")), 1)
                self.assertEqual(database.compute_availability_stats("10.0.0.1")["uptime_pct"], 100.0)
                self.assertEqual(database.clear_availability_events("10.0.0.1"), 1)
                self.assertIsNone(database.get_config_snapshot(9999))


class TestSnmpAndMibs(unittest.TestCase):
    """ทดสอบ snmp.py (BER Codec + Agent + Client + TrapReceiver) และ mibs.py"""

    def test_snmp_primitives_ber_and_v3_cli(self):
        self.assertEqual(snmp.parse_oid("1.3.6.1.2.1.1.1.0"), (1, 3, 6, 1, 2, 1, 1, 1, 0))
        self.assertEqual(snmp.format_oid((1, 3, 6), leading_dot=True), ".1.3.6")
        self.assertEqual(snmp.oid_cmp("1.3.6", "1.3.7"), -1)
        self.assertEqual(snmp.oid_cmp("1.3.7", "1.3.6"), 1)
        self.assertEqual(snmp.oid_cmp("1.3.6", "1.3.6"), 0)
        self.assertTrue(snmp.is_oid_prefix("1.3.6.1", "1.3.6.1.2.1"))
        self.assertEqual(snmp.snmp_wire_version("v1"), 0)
        self.assertEqual(snmp.snmp_wire_version(2), 1)
        self.assertEqual(snmp.normalize_snmp_version("3"), "v3")

        with self.assertRaises(models.ToolkitValidationError):
            snmp.normalize_snmp_version(True)
        with self.assertRaises(models.ToolkitValidationError):
            snmp.snmp_wire_version("v3")
        for bad_oid in ("", "1", "1.a", [1, -1], 123):
            with self.assertRaises(snmp.SnmpCodecError):
                snmp.parse_oid(bad_oid)

        # BER values roundtrip
        vals = [
            snmp.Integer(-42),
            snmp.Integer(0),
            snmp.OctetString("hello"),
            snmp.Null(),
            snmp.ObjectIdentifier("1.3.6.1.4.1.2021.1"),
            snmp.IpAddress("10.1.2.3"),
            snmp.Counter32(0x90000001),
            snmp.Gauge32(12345),
            snmp.TimeTicks(54321),
            snmp.Opaque(b"\xde\xad\xbe\xef"),
            snmp.Counter64(1 << 40),
            snmp.NoSuchObject(),
            snmp.NoSuchInstance(),
            snmp.EndOfMibView(),
        ]
        for v in vals:
            wire = snmp.encode_snmp_value(v)
            tag, raw, _ = snmp.decode_tlv(wire, 0)
            decoded = snmp.decode_snmp_value(tag, raw)
            self.assertEqual(decoded.to_python(), v.to_python())
        self.assertEqual(snmp.OctetString(b"\xaa\xbb").as_hex(), "aabb")
        self.assertEqual(snmp.ObjectIdentifier("1.3.6").dotted, "1.3.6")
        self.assertEqual(snmp.SnmpVarBind("1.3.6.1", snmp.Integer(5)).to_dict()["value"], 5)

        # Long BER length
        long_bytes = b"A" * 200
        tlv = snmp.encode_tlv(snmp.TAG_OCTET_STRING, long_bytes)
        _, out_b, _ = snmp.decode_tlv(tlv, 0)
        self.assertEqual(out_b, long_bytes)

        # Validation/codec error paths
        for fn in (
            lambda: snmp.encode_ber_length(-1),
            lambda: snmp.decode_ber_length(b"", 0),
            lambda: snmp.decode_ber_length(b"\x80", 0),
            lambda: snmp.decode_tlv(b"", 0),
            lambda: snmp.encode_oid_value("5.1"),
            lambda: snmp.encode_oid_value("1.99"),
            lambda: snmp.decode_oid_value(b""),
            lambda: snmp.decode_signed_int_value(b""),
            lambda: snmp.decode_unsigned_int_value(b""),
            lambda: snmp.decode_snmp_value(snmp.TAG_IP_ADDRESS, b"\x01\x02"),
            lambda: snmp.decode_snmp_value(0x99, b""),
            lambda: snmp.decode_snmp_message(b"\x04\x01a"),
        ):
            with self.assertRaises(snmp.SnmpCodecError):
                fn()

        # SNMPv3 CLI argv & output parser
        creds = snmp.SnmpV3Credentials(
            username="netops",
            security_level="authPriv",
            auth_protocol="SHA",
            auth_passphrase="authpass12",
            priv_protocol="AES",
            priv_passphrase="privpass12",
            context_name="ctx",
            engine_id="8000",
        )
        argv = snmp.build_snmpv3_argv(
            "snmpget",
            "10.0.0.1",
            ["1.3.6.1.2.1.1.1.0"],
            creds,
            non_repeaters=0,
            max_repetitions=5,
        )
        self.assertIn("authPriv", argv)
        set_argv = snmp.build_snmpv3_argv(
            "snmpset",
            "10.0.0.1",
            [],
            creds,
            set_varbinds=[
                snmp.SnmpVarBind("1.3.6.1.2.1.1.5.0", snmp.OctetString("sw1")),
                snmp.SnmpVarBind("1.3.6.1.2.1.1.7.0", snmp.Integer(1)),
                snmp.SnmpVarBind("1.3.6.1.2.1.2.2.1.5.1", snmp.Gauge32(100)),
                snmp.SnmpVarBind("1.3.6.1.2.1.2.2.1.10.1", snmp.Counter32(200)),
                snmp.SnmpVarBind("1.3.6.1.2.1.1.3.0", snmp.TimeTicks(300)),
                snmp.SnmpVarBind("1.3.6.1.2.1.4.20.1.1", snmp.IpAddress("10.0.0.1")),
                snmp.SnmpVarBind("1.3.6.1.2.1.1.2.0", snmp.ObjectIdentifier("1.3.6.1")),
            ],
        )
        self.assertIn("10.0.0.1", set_argv)

        cli_out = (
            '.1.3.6.1.2.1.1.1.0 = STRING: "Cisco IOS"\n'
            '.1.3.6.1.2.1.1.3.0 = Timeticks: (12345) 0:02:03.45\n'
            '.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)\n'
            '.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 500\n'
            '.1.3.6.1.2.1.2.2.1.5.1 = Gauge32: 1000000\n'
            '.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 999999\n'
            '.1.3.6.1.2.1.4.20.1.1 = IpAddress: 10.0.0.1\n'
            '.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.9\n'
            '.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: AA BB CC DD EE FF\n'
            '.1.3.6.1.2.1.1.99.0 = No Such Object available\n'
        )
        parsed_cli = snmp.parse_snmp_cli_output(cli_out)
        self.assertEqual(len(parsed_cli), 10)

        with mock.patch("ne_toolkit.snmp.shutil.which", return_value="/usr/bin/snmpget"), mock.patch(
            "ne_toolkit.snmp.subprocess.run",
            return_value=subprocess.CompletedProcess(["snmpget"], 0, stdout=cli_out, stderr=""),
        ):
            v3_res = snmp.SnmpClient().get("10.0.0.1", "public", ["1.3.6.1.2.1.1.1.0"], version="v3", v3=creds)
            self.assertEqual(len(v3_res), 10)

        with mock.patch("ne_toolkit.snmp.shutil.which", return_value=None):
            with self.assertRaises(models.ToolkitExecutionError):
                snmp.SnmpClient().get("10.0.0.1", "public", ["1.3.6.1.2.1.1.1.0"], version="v3", v3=creds)

    def test_snmp_agent_client_and_trap_receiver_loopback(self):
        agent = snmp.SnmpAgent(
            ro_communities=("public",),
            rw_communities=("private",),
            mib={
                (1, 3, 6, 1, 2, 1, 1, 1, 0): snmp.OctetString("NE_Scan Router"),
                (1, 3, 6, 1, 2, 1, 1, 3, 0): snmp.TimeTicks(5000),
                (1, 3, 6, 1, 2, 1, 1, 5, 0): snmp.OctetString("core-rtr"),
                (1, 3, 6, 1, 2, 1, 1, 6, 0): snmp.OctetString("BKK-DC"),
            },
        )
        agent.set_oid("1.3.6.1.2.1.1.4.0", snmp.OctetString("noc@example.com"))
        self.assertIsNotNone(agent.get_oid("1.3.6.1.2.1.1.4.0"))
        agent.set_oid("1.3.6.1.2.1.1.99.0", snmp.Integer(1))
        self.assertTrue(agent.delete_oid("1.3.6.1.2.1.1.99.0"))

        with agent, snmp.SnmpTrapReceiver(listen_ip="127.0.0.1", port=0) as trap_rx:
            client = snmp.SnmpClient(timeout=1.0, retries=0)
            ap = agent.bound_port
            tp = trap_rx.bound_port
            assert ap is not None and tp is not None

            vbs = client.get("127.0.0.1", "public", ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"], port=ap)
            self.assertEqual(vbs[0].value.to_python(), "NE_Scan Router")
            self.assertEqual(vbs[1].value.to_python(), "core-rtr")

            nxt = client.get_next("127.0.0.1", "public", ["1.3.6.1.2.1.1.1.0"], port=ap)
            self.assertEqual(nxt[0].oid_str, "1.3.6.1.2.1.1.3.0")

            walked = client.walk("127.0.0.1", "public", "1.3.6.1.2.1.1", port=ap)
            self.assertEqual(len(walked), 5)

            walked_v1 = client.walk("127.0.0.1", "public", "1.3.6.1.2.1.1", port=ap, version="v1")
            self.assertEqual(len(walked_v1), 5)

            set_res = client.set(
                "127.0.0.1",
                "private",
                [snmp.SnmpVarBind("1.3.6.1.2.1.1.5.0", snmp.OctetString("updated-rtr"))],
                port=ap,
            )
            self.assertEqual(set_res[0].value.to_python(), "updated-rtr")

            with self.assertRaises(snmp.SnmpCodecError):
                client.set(
                    "127.0.0.1",
                    "public",
                    [snmp.SnmpVarBind("1.3.6.1.2.1.1.5.0", snmp.OctetString("fail"))],
                    port=ap,
                )

            # Traps v1 + v2c
            client.send_trap_v1("127.0.0.1", "public", "1.3.6.1.4.1.9.1.1", "127.0.0.1", 6, 1, 999, port=tp)
            client.send_trap_v2c(
                "127.0.0.1",
                "public",
                "1.3.6.1.6.3.1.1.5.3",
                time_ticks=123,
                varbinds=[snmp.SnmpVarBind("1.3.6.1.2.1.2.2.1.1.1", snmp.Integer(1))],
                port=tp,
            )
            import time
            time.sleep(0.15)
            traps = trap_rx.get_traps(community_filter="public", limit=10)
            self.assertGreaterEqual(len(traps), 2)
            self.assertEqual(traps[0].to_db_dict()["community"], "public")
            self.assertGreaterEqual(trap_rx.clear(), 2)

    def test_mib_database_and_lookups(self):
        self.assertEqual(len(mibs._build_builtin_modules()), 20)
        self.assertEqual(len(mibs._build_builtin_nodes()), 282)
        db = mibs.get_default_mib_database()
        self.assertEqual(len(db._nodes), 318)
        self.assertEqual(len(db.list_modules()), 20)
        self.assertGreaterEqual(len(mibs.BUILTIN_MIB_NODES), 200)

        custom_db = mibs.MibDatabase()
        custom_db.register_module(
            mibs.MibModule(name="CUSTOM-MIB", enterprise="Test", root_oids=("1.3.6.1.4.1.99999",), description="Custom")
        )
        custom_db.register_node(
            mibs._node("1.3.6.1.4.1.99999.1", "customScalar", "CUSTOM-MIB", "DisplayString", "read-only", "Scalar", is_scalar=True)
        )
        self.assertEqual(custom_db.get_module("CUSTOM-MIB").enterprise, "Test")
        self.assertEqual(custom_db.get_module_root_oids("CUSTOM-MIB"), ("1.3.6.1.4.1.99999",))

        node = mibs.lookup_mib_node("1.3.6.1.2.1.1.1.0")
        self.assertIsNotNone(node)
        self.assertEqual(node.name, "sysDescr")
        self.assertEqual(mibs.resolve_oid_name("1.3.6.1.2.1.1.1.0", qualified=True), "SNMPv2-MIB::sysDescr.0")
        self.assertEqual(mibs.resolve_name_to_oid("SNMPv2-MIB::sysName"), "1.3.6.1.2.1.1.5")
        self.assertEqual(db.name_to_oid("sysName", scalar_instance=True), "1.3.6.1.2.1.1.5.0")
        self.assertIsNotNone(db.get_parent("1.3.6.1.2.1.1.1"))
        self.assertTrue(len(db.get_children("1.3.6.1.2.1.1")) > 0)
        self.assertTrue(len(db.get_subtree("1.3.6.1.2.1.1")) > 0)
        tree = db.get_tree("1.3.6.1.2.1.1", max_depth=1)
        self.assertEqual(tree["name"], "system")
        self.assertTrue(db.is_oid_in_module("1.3.6.1.2.1.1.1.0", "SNMPv2-MIB"))
        self.assertFalse(db.is_oid_in_module("1.3.6.1.4.1.9.9.109", "RFC1213-MIB"))
        self.assertIn("IF-MIB", db.infer_modules_for_oids(["1.3.6.1.2.1.2.2.1.1.1"]))
        self.assertGreater(len(mibs.search_mibs("ifInOctets", mib_name="IF-MIB")), 0)
        self.assertGreater(len(db.search("1.3.6.1.2.1.1", syntax="DisplayString", access="read-only")), 0)
        mib_stats = mibs.get_mib_stats()
        self.assertEqual(mib_stats["mib_db_updated"], "2026-12")
        self.assertEqual(mib_stats["module_count"], 20)
        self.assertEqual(mib_stats["node_count"], 318)
        self.assertFalse(any(n.parent_oid and n.parent_oid not in db._nodes_by_str for n in db._nodes.values()))


class TestDnsWhoisTftpSyslogNetflow(unittest.TestCase):
    """ทดสอบ dns_whois.py, tftp.py, syslog.py และ netflow.py"""

    def test_dns_whois_wire_and_parsers(self):
        self.assertEqual(dns_whois.parse_target("10.0.0.1").kind, "ip")
        self.assertEqual(dns_whois.parse_target("10.0.0.0/24").kind, "cidr")
        self.assertEqual(dns_whois.parse_target("user@example.com").domain, "example.com")
        self.assertEqual(dns_whois.parse_target("https://example.com:8443/path").port, 8443)
        self.assertEqual(dns_whois.parse_target("[::1]:5353").port, 5353)
        self.assertEqual(dns_whois.reverse_dns_name("8.8.8.8"), "8.8.8.8.in-addr.arpa")
        for bad in ("", "bad target", "[::1", "example.com:abc"):
            with self.assertRaises(models.ToolkitValidationError):
                dns_whois.parse_target(bad)

        tx, qpkt = dns_whois.encode_dns_query("example.com", "A", tx_id=42)
        self.assertEqual(tx, 42)
        # Craft valid DNS wire response with compression pointer 0xc00c
        import struct
        hdr = struct.pack("!HHHHHH", 42, 0x8180, 1, 1, 0, 0)
        question = qpkt[12:]
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + socket.inet_aton("93.184.216.34")
        resp = dns_whois.decode_dns_response(hdr + question + ans, expected_tx_id=42, server="127.0.0.1:53")
        self.assertEqual(resp.records[0].value, "93.184.216.34")

        dig_sample = (
            "example.com. 300 IN A 93.184.216.34\n"
            "example.com. 300 IN MX 10 mail.example.com.\n"
            "example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 202601 3600 600 86400 300\n"
            'example.com. 300 IN TXT "v=spf1 -all"\n'
        )
        dig_recs = dns_whois.parse_dig_output(dig_sample)
        self.assertEqual(len(dig_recs), 4)

        with mock.patch("ne_toolkit.dns_whois.shutil.which", return_value="/usr/bin/dig"), mock.patch(
            "ne_toolkit.dns_whois.subprocess.run",
            return_value=subprocess.CompletedProcess(["dig"], 0, stdout=dig_sample, stderr=""),
        ):
            r = dns_whois.resolve_dns("example.com", "A")
            self.assertEqual(r.source, "dig")

        with mock.patch("ne_toolkit.dns_whois.shutil.which", return_value=None), mock.patch(
            "ne_toolkit.dns_whois.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0))],
        ):
            r2 = dns_whois.resolve_dns("example.com", "A")
            self.assertEqual(r2.records[0].value, "1.2.3.4")

        # Loopback UDP wire query via resolve_dns(..., dns_server="127.0.0.1:PORT")
        dns_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dns_srv.bind(("127.0.0.1", 0))
        dport = dns_srv.getsockname()[1]

        def _dns_udp_srv():
            data, addr = dns_srv.recvfrom(4096)
            req_tx = data[:2]
            qpart = data[12:]
            r_hdr = req_tx + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            r_ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
            dns_srv.sendto(r_hdr + qpart + r_ans, addr)
            dns_srv.close()

        dth = threading.Thread(target=_dns_udp_srv, daemon=True)
        dth.start()
        r_wire = dns_whois.resolve_dns("example.com", "A", dns_server=f"127.0.0.1:{dport}", timeout=1.5)
        dth.join(timeout=2.0)
        self.assertEqual(r_wire.records[0].value, "93.184.216.34")

        # WHOIS loopback TCP/43 + referral + parser
        self.assertEqual(dns_whois.select_whois_server("8.8.8.8", "ip"), "whois.arin.net")
        self.assertEqual(dns_whois.select_whois_server("example.th", "domain"), "whois.thnic.co.th")
        w_text = (
            "Registrar: Example Registrar\n"
            "Registrant Organization: Example Org\n"
            "Country: TH\n"
            "Creation Date: 2020-01-01\n"
            "Updated Date: 2025-01-01\n"
            "Expiry Date: 2030-01-01\n"
            "Name Server: ns1.example.com\n"
            "CIDR: 93.184.216.0/24\n"
            "Domain Status: ok\n"
        )
        parsed_w = dns_whois.parse_whois_text(w_text, query="example.com", target_type="domain")
        self.assertEqual(parsed_w.country, "TH")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        wport = srv.getsockname()[1]

        def _whois_srv():
            conn, _ = srv.accept()
            with conn:
                conn.recv(1024)
                conn.sendall(w_text.encode("utf-8"))
            srv.close()

        th = threading.Thread(target=_whois_srv, daemon=True)
        th.start()
        w_res = dns_whois.lookup_whois("example.com", whois_server=f"127.0.0.1:{wport}")
        th.join(timeout=2.0)
        self.assertEqual(w_res.registrar, "Example Registrar")

    def test_tftp_loopback_and_security(self):
        self.assertEqual(tftp.from_netascii(tftp.to_netascii(b"a\nb\rc")), b"a\nb\rc")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_path in ("", "../secret", "/etc/passwd", "a\\b", "C:file"):
                with self.assertRaises(tftp.TftpProtocolError):
                    tftp.safe_tftp_path(root, bad_path)

            pkt = tftp.decode_tftp_packet(tftp.encode_oack({"blksize": "1024"}))
            self.assertEqual(pkt.options["blksize"], "1024")

            with tftp.TftpServer(root_dir=root, listen_ip="127.0.0.1", port=0) as srv:
                tp = srv.bound_port
                assert tp is not None
                cli = tftp.TftpClient(timeout=1.5, retries=2)
                payload = b"Router config line 1\n" * 40
                put_res = cli.put("127.0.0.1", "cfg.txt", payload, port=tp, blksize=256)
                self.assertEqual(put_res.bytes_transferred, len(payload))
                get_res = cli.get("127.0.0.1", "cfg.txt", port=tp, blksize=256)
                self.assertEqual(get_res.data, payload)
                # Netascii roundtrip
                cli.put("127.0.0.1", "ascii.txt", b"line1\nline2", port=tp, transfer_mode="netascii", negotiate_options=False)
                get_asc = cli.get("127.0.0.1", "ascii.txt", port=tp, transfer_mode="netascii", negotiate_options=False)
                self.assertEqual(get_asc.data, b"line1\nline2")
                import time
                time.sleep(0.05)
                self.assertGreaterEqual(len(srv.get_transfers()), 4)
                with self.assertRaises(tftp.TftpProtocolError):
                    cli.get("127.0.0.1", "missing.txt", port=tp)
                srv.clear_transfers()

    def test_syslog_and_netflow_loopback(self):
        m5424 = syslog.format_rfc5424(
            "Link down",
            facility="local0",
            severity="err",
            hostname="sw1",
            structured_data={"meta@1": {"if": "Gi0/1"}},
        )
        p1 = syslog.parse_syslog_message(m5424)
        self.assertEqual(p1.rfc_version, "5424")
        self.assertEqual(p1.structured_data["meta@1"]["if"], "Gi0/1")

        m3164 = syslog.format_rfc3164("Test msg", proc_id="123")
        p2 = syslog.parse_syslog_message(m3164)
        self.assertEqual(p2.proc_id, "123")

        p_cisco = syslog.parse_syslog_message("<189>42: *Mar  1 00:00:01.000: %SYS-5-CONFIG_I: Configured")
        self.assertEqual(p_cisco.tag, "%SYS-5-CONFIG_I")

        with syslog.SyslogReceiver(listen_ip="127.0.0.1", port=0, protocol="udp") as rx_udp, syslog.SyslogReceiver(
            listen_ip="127.0.0.1", port=0, protocol="tcp"
        ) as rx_tcp:
            sender = syslog.SyslogSender()
            sender.send("127.0.0.1", "udp event", port=rx_udp.bound_port, protocol="udp", rfc="5424")
            sender.send("127.0.0.1", "tcp event", port=rx_tcp.bound_port, protocol="tcp", framing="octet", rfc="3164")
            import time
            time.sleep(0.15)
            self.assertEqual(len(rx_udp.get_messages(search="udp")), 1)
            self.assertEqual(len(rx_tcp.get_messages(search="tcp")), 1)
            rx_udp.clear()

        hdr = netflow.NetFlowHeader(sys_uptime=5000, unix_secs=1700000000)
        recs = [
            netflow.NetFlowRecord(
                src_ip="10.0.0.10",
                dst_ip="10.0.0.20",
                src_port=51000,
                dst_port=443,
                protocol=6,
                packets=10,
                octets=12000,
                first_ms=1000,
                last_ms=3000,
            )
        ]
        wire_nf = netflow.encode_netflow_v5_stream(hdr, recs)
        d_hdr, d_recs = netflow.decode_netflow_v5(wire_nf[0], exporter_ip="10.0.0.1")
        self.assertEqual(d_hdr.count, 1)
        self.assertEqual(d_recs[0].to_db_dict()["dst_port"], 443)

        with netflow.NetFlowCollector(listen_ip="127.0.0.1", port=0) as nf_rx:
            netflow.NetFlowExporter().export("127.0.0.1", hdr, recs, port=nf_rx.bound_port)
            import time
            time.sleep(0.15)
            summary = nf_rx.aggregator.summarize(filter_ip="10.0.0.10", filter_protocol="TCP")
            self.assertEqual(summary["total_octets"], 12000)
            self.assertGreater(nf_rx.aggregator.clear(), 0)

        with self.assertRaises(netflow.NetFlowCodecError):
            netflow.decode_netflow_v5(b"\x00\x01")


class TestCrossOsNetUtils(unittest.TestCase):
    """ทดสอบ net_utils.py (Ping, Traceroute, ARP, Interfaces, TCP, CPU/Mem, WoL, Type-7)"""

    def test_cross_os_ping_and_traceroute_parsers_and_commands(self):
        mac_ping = (
            "PING 8.8.8.8 (8.8.8.8): 56 data bytes\n"
            "64 bytes from 8.8.8.8: icmp_seq=0 ttl=118 time=10.0 ms\n"
            "64 bytes from 8.8.8.8: icmp_seq=1 ttl=118 time=14.0 ms\n"
            "2 packets transmitted, 2 received, 0.0% packet loss\n"
            "round-trip min/avg/max/stddev = 10.0/12.0/14.0/2.0 ms\n"
        )
        r_mac = net_utils.parse_ping_output(mac_ping)
        self.assertEqual(r_mac.avg_ms, 12.0)
        self.assertEqual(r_mac.jitter_ms, 4.0)

        win_ping = (
            "Pinging 8.8.8.8 [8.8.8.8] with 32 bytes of data:\n"
            "Reply from 8.8.8.8: bytes=32 time=11ms TTL=118\n"
            "Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n"
            "Minimum = 11ms, Maximum = 11ms, Average = 11ms\n"
        )
        r_win = net_utils.parse_ping_output(win_ping)
        self.assertEqual(r_win.received, 1)
        self.assertEqual(r_win.jitter_ms, 0.0)

        self.assertIn("-n", net_utils._build_ping_command("ping", "1.1.1.1", platform_name="win32", count=2, interval_sec=0.2, packet_size=32, timeout_sec=1.0, ttl=64))
        self.assertIn("-t", net_utils._build_ping_command("ping", "1.1.1.1", platform_name="linux", count=2, interval_sec=0.2, packet_size=56, timeout_sec=1.0, ttl=64))
        self.assertIn("-m", net_utils._build_ping_command("ping", "1.1.1.1", platform_name="darwin", count=2, interval_sec=0.2, packet_size=56, timeout_sec=1.0, ttl=64))

        with mock.patch("ne_toolkit.net_utils._find_binary", return_value="/sbin/ping"), mock.patch(
            "ne_toolkit.net_utils._run_cmd",
            return_value=subprocess.CompletedProcess(["ping"], 0, stdout=mac_ping, stderr=""),
        ):
            self.assertEqual(net_utils.ping_host("8.8.8.8").received, 2)

        win_trace = (
            "Tracing route to dns.google [8.8.8.8] over a maximum of 30 hops:\n"
            "  1     1 ms     2 ms     1 ms  192.168.1.1\n"
            "  2     *        *        *     Request timed out.\n"
            "  3    10 ms    11 ms    10 ms  dns.google [8.8.8.8]\n"
        )
        tr = net_utils.parse_traceroute_output(win_trace)
        self.assertTrue(tr.reached)
        self.assertEqual(len(tr.hops), 3)
        self.assertIn("tracert", net_utils._build_traceroute_command("tracert", "8.8.8.8", platform_name="win32", max_hops=15, probes=3, timeout_sec=1.0, protocol="icmp", numeric=True))
        self.assertIn("-I", net_utils._build_traceroute_command("traceroute", "8.8.8.8", platform_name="linux", max_hops=15, probes=3, timeout_sec=1.0, protocol="icmp", numeric=True))
        with mock.patch("ne_toolkit.net_utils._find_binary", return_value="/usr/sbin/traceroute"), mock.patch(
            "ne_toolkit.net_utils._run_cmd",
            return_value=subprocess.CompletedProcess(["traceroute"], 0, stdout=win_trace, stderr=""),
        ):
            self.assertTrue(net_utils.traceroute_host("8.8.8.8").reached)

    def test_wol_type7_arp_interfaces_cpu_mem(self):
        # Type-7
        enc = net_utils.encrypt_cisco_type7("cisco123", salt=5)
        self.assertEqual(net_utils.decrypt_cisco_type7(enc), "cisco123")
        with self.assertRaises(models.ToolkitValidationError):
            net_utils.decrypt_cisco_type7("ZZ")

        # WoL over real loopback UDP socket
        pkt = net_utils.build_wol_magic_packet("AA-BB-CC-DD-EE-FF")
        self.assertEqual(len(pkt), 102)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(1.0)
            wres = net_utils.send_wake_on_lan("aa:bb:cc:dd:ee:ff", broadcast_ip="127.0.0.1", port=rx.getsockname()[1])
            got, _ = rx.recvfrom(256)
            self.assertEqual(got, pkt)
            self.assertEqual(wres.mac, "aa:bb:cc:dd:ee:ff")

        # ARP cross-OS parsers
        arp_mix = (
            "? (192.168.1.1) at aa:bb:cc:dd:ee:01 on en0 ifscope [ethernet]\n"
            "Interface: 192.168.1.50 --- 0x2\n"
            "192.168.1.2           aa-bb-cc-dd-ee-02     dynamic\n"
            "192.168.1.3 dev eth0 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n"
        )
        parsed_arp = net_utils.parse_arp_output(arp_mix)
        self.assertEqual(len(parsed_arp), 3)
        with mock.patch("ne_toolkit.net_utils.sys.platform", "darwin"), mock.patch(
            "ne_toolkit.net_utils._find_binary", return_value="/usr/sbin/arp"
        ), mock.patch(
            "ne_toolkit.net_utils._run_cmd",
            return_value=subprocess.CompletedProcess(["arp"], 0, stdout=arp_mix, stderr=""),
        ):
            self.assertEqual(len(net_utils.get_arp_table()), 3)

        # Interfaces parsers (macOS + Windows + Linux /proc/net/dev)
        ifconfig_txt = (
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether aa:bb:cc:dd:ee:ff\n"
            "\tinet 192.168.1.50 netmask 0xffffff00 broadcast 192.168.1.255\n"
            "\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x4\n"
            "\tstatus: active\n"
        )
        netstat_if_txt = "Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\nen0   1500  <Link#4>      aa:bb:cc:dd:ee:ff    100    0      50000      200     1      60000     0\n"
        self.assertEqual(net_utils.parse_ifconfig_output(ifconfig_txt)[0].netmask, "255.255.255.0")
        self.assertEqual(net_utils.parse_netstat_interfaces(netstat_if_txt)["en0"]["tx_errors"], 1)

        proc_dev_txt = "Inter-|   Receive\n face |bytes packets errs\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 1 0\n"
        self.assertEqual(net_utils._parse_proc_net_dev(proc_dev_txt)["eth0"]["tx_bytes"], 2000)

        ipcfg_txt = (
            "Ethernet adapter Ethernet:\n"
            "   Physical Address. . . . . . . . . : AA-BB-CC-DD-EE-11\n"
            "   IPv4 Address. . . . . . . . . . . : 10.0.0.5(Preferred)\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
        )
        self.assertEqual(net_utils.parse_windows_ipconfig(ipcfg_txt)[0].ipv4, "10.0.0.5")

        ns_tcp_txt = (
            "tcp4  0  0  127.0.0.1.8765   *.*            LISTEN\n"
            "TCP    10.0.0.5:50001   1.1.1.1:443   ESTABLISHED   1234\n"
        )
        parsed_tcp = net_utils.parse_netstat_tcp_output(ns_tcp_txt)
        self.assertEqual(len(parsed_tcp), 2)
        self.assertEqual(parsed_tcp[1].pid, 1234)

        with mock.patch("ne_toolkit.net_utils._find_binary", return_value="/usr/sbin/netstat"), mock.patch(
            "ne_toolkit.net_utils._run_cmd",
            return_value=subprocess.CompletedProcess(["netstat"], 0, stdout=ns_tcp_txt, stderr=""),
        ):
            self.assertEqual(len(net_utils.get_local_tcp_connections()), 2)

        cpu_pct, loads, cores = net_utils.poll_local_cpu()
        self.assertGreaterEqual(cores, 1)
        self.assertGreaterEqual(cpu_pct, 0.0)
        self.assertEqual(len(loads), 3)

        used_m, tot_m, pct_m = net_utils._parse_proc_meminfo("MemTotal: 1000 kB\nMemAvailable: 250 kB\n")
        self.assertEqual(pct_m, 75.0)
        self.assertEqual(tot_m, 1024000)
        self.assertGreater(used_m, 0)

        self.assertTrue(net_utils.can_bind_udp("127.0.0.1", 0))
        self.assertTrue(net_utils.can_bind_tcp("127.0.0.1", 0))

    def test_linux_and_windows_parsers_and_cpu_mock(self):
        # 1. parse_linux_ip_output
        link_out = (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n"
            "3: eth1: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN link/ether 11:22:33:44:55:66 brd ff:ff:ff:ff:ff:ff\n"
            "badline_no_colon\n"
        )
        addr_out = (
            "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\n"
            "2: eth0    inet6 fe80::1/64 scope link\n"
            "4: tun0@none    inet 10.8.0.2/24 scope global tun0\n"
            "short line\n"
        )
        ifaces = {i.name: i for i in net_utils.parse_linux_ip_output(link_out, addr_out)}
        self.assertEqual(ifaces["eth0"].ipv4, "192.168.1.10")
        self.assertEqual(ifaces["eth0"].netmask, "255.255.255.0")
        self.assertEqual(ifaces["eth0"].ipv6, "fe80::1")
        self.assertEqual(ifaces["eth0"].mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(ifaces["eth0"].mtu, 1500)
        self.assertEqual(ifaces["eth0"].status, "active")
        self.assertEqual(ifaces["eth1"].status, "inactive")
        self.assertEqual(ifaces["tun0"].ipv4, "10.8.0.2")

        # 2. parse_ss_tcp_output
        ss_out = (
            "State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port\n"
            "LISTEN  0       128     0.0.0.0:22           0.0.0.0:*\n"
            "ESTAB   0       0       [::1]:8765           [::1]:54321\n"
            "BAD LINE\n"
        )
        sockets = net_utils.parse_ss_tcp_output(ss_out)
        self.assertEqual(len(sockets), 2)
        self.assertEqual(sockets[0].state, "LISTEN")
        self.assertEqual(sockets[0].local_addr, "0.0.0.0")
        self.assertEqual(sockets[0].local_port, 22)
        self.assertEqual(sockets[0].remote_addr, "0.0.0.0")
        self.assertIsNone(sockets[0].remote_port)
        self.assertEqual(sockets[1].state, "ESTAB")
        self.assertEqual(sockets[1].local_addr, "::1")
        self.assertEqual(sockets[1].local_port, 8765)
        self.assertEqual(sockets[1].remote_addr, "::1")
        self.assertEqual(sockets[1].remote_port, 54321)

        # 3. _poll_windows_cpu_pct and nested _read_times
        with mock.patch("ne_toolkit.net_utils.sys.platform", "darwin"):
            self.assertIsNone(net_utils._poll_windows_cpu_pct())

        import types

        def make_fake_windll(snapshots):
            it = iter(snapshots)

            def get_system_times(idle_ref, kernel_ref, user_ref):
                snap = next(it, None)
                if snap is None:
                    return 0
                idle_v, kernel_v, user_v = snap
                idle_ref._obj.dwLowDateTime = idle_v
                idle_ref._obj.dwHighDateTime = 0
                kernel_ref._obj.dwLowDateTime = kernel_v
                kernel_ref._obj.dwHighDateTime = 0
                user_ref._obj.dwLowDateTime = user_v
                user_ref._obj.dwHighDateTime = 0
                return 1

            return types.SimpleNamespace(
                kernel32=types.SimpleNamespace(GetSystemTimes=get_system_times)
            )

        with mock.patch("ne_toolkit.net_utils.sys.platform", "win32"), mock.patch(
            "ne_toolkit.net_utils.time.sleep", return_value=None
        ):
            with mock.patch.object(
                net_utils.ctypes,
                "windll",
                make_fake_windll([(100, 200, 100), (120, 250, 150)]),
                create=True,
            ):
                self.assertEqual(net_utils._poll_windows_cpu_pct(), 80.0)

            with mock.patch.object(
                net_utils.ctypes, "windll", make_fake_windll([]), create=True
            ):
                self.assertIsNone(net_utils._poll_windows_cpu_pct())

            with mock.patch.object(
                net_utils.ctypes,
                "windll",
                make_fake_windll([(100, 200, 100), (100, 200, 100)]),
                create=True,
            ):
                self.assertEqual(net_utils._poll_windows_cpu_pct(), 0.0)


if __name__ == "__main__":
    unittest.main()
