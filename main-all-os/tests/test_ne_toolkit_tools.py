#!/usr/bin/env python3
"""
Unit Tests for `ne_toolkit` Functional Tools (`tools_snmp`, `tools_ipam_dns`, `tools_ops`)
"""

from __future__ import annotations

import ipaddress
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MAIN_DIR = Path(__file__).resolve().parent.parent
if str(MAIN_DIR) not in sys.path:
    sys.path.insert(0, str(MAIN_DIR))

from ne_toolkit import db as tk_db  # noqa: E402
from ne_toolkit import dns_whois  # noqa: E402
from ne_toolkit import models  # noqa: E402
from ne_toolkit import net_utils  # noqa: E402
from ne_toolkit import netflow  # noqa: E402
from ne_toolkit import snmp  # noqa: E402
from ne_toolkit import syslog  # noqa: E402
from ne_toolkit import tools_ipam_dns  # noqa: E402
from ne_toolkit import tools_ops  # noqa: E402
from ne_toolkit import tools_snmp  # noqa: E402


def _build_rich_snmp_mib(*, include_qbridge: bool = True) -> dict[tuple[int, ...], snmp.SnmpValue]:
    mib: dict[tuple[int, ...], snmp.SnmpValue] = {
        (1, 3, 6, 1, 2, 1, 1, 1, 0): snmp.OctetString("Cisco IOS Switch/Router"),
        (1, 3, 6, 1, 2, 1, 1, 2, 0): snmp.ObjectIdentifier("1.3.6.1.4.1.9.1.1"),
        (1, 3, 6, 1, 2, 1, 1, 3, 0): snmp.TimeTicks(123456),
        (1, 3, 6, 1, 2, 1, 1, 4, 0): snmp.OctetString("noc@local"),
        (1, 3, 6, 1, 2, 1, 1, 5, 0): snmp.OctetString("core-sw1"),
        (1, 3, 6, 1, 2, 1, 1, 6, 0): snmp.OctetString("Rack-A"),
        (1, 3, 6, 1, 2, 1, 1, 7, 0): snmp.Integer(6),
        # IF-MIB
        (1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 10101): snmp.OctetString("GigabitEthernet0/1"),
        (1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 10101): snmp.Gauge32(1000000000),
        (1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 10101): snmp.Integer(1),
        (1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 10101): snmp.Counter32(4000),
        (1, 3, 6, 1, 2, 1, 2, 2, 1, 16, 10101): snmp.Counter32(8000),
        (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, 10101): snmp.OctetString("Gi0/1"),
        # BRIDGE-MIB: bridge port 1 -> ifIndex 10101, MAC 00:0c:29:11:22:33 -> port 1
        (1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2, 1): snmp.Integer(10101),
        (1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2, 0, 12, 41, 17, 34, 51): snmp.Integer(1),
        # IP-MIB ARP table: 192.168.10.50 -> 00:0c:29:11:22:33 (VMware)
        (1, 3, 6, 1, 2, 1, 4, 22, 1, 2, 10101, 192, 168, 10, 50): snmp.OctetString(b"\x00\x0c\x29\x11\x22\x33"),
        # IP-FORWARD-MIB ipCidrRouteTable
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 1, 192, 168, 10, 0): snmp.IpAddress("192.168.10.0"),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 2, 192, 168, 10, 0): snmp.IpAddress("255.255.255.0"),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 4, 192, 168, 10, 0): snmp.IpAddress("0.0.0.0"),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 5, 192, 168, 10, 0): snmp.Integer(10101),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 6, 192, 168, 10, 0): snmp.Integer(3),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 7, 192, 168, 10, 0): snmp.Integer(2),
        (1, 3, 6, 1, 2, 1, 4, 24, 4, 1, 11, 192, 168, 10, 0): snmp.Integer(0),
        # TCP-MIB connection entry
        (1, 3, 6, 1, 2, 1, 6, 13, 1, 1, 10, 0, 0, 1, 22, 10, 0, 0, 50, 51000): snmp.Integer(5),
        # CISCO-PROCESS & MEMORY
        (1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 7, 1): snmp.Gauge32(42),
        (1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 5, 1): snmp.Gauge32(400),
        (1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 6, 1): snmp.Gauge32(600),
        # CISCO-PING-MIB results serial 301
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 9, 301): snmp.Counter32(5),
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 10, 301): snmp.Counter32(5),
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 11, 301): snmp.Integer(2),
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 12, 301): snmp.Integer(3),
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 13, 301): snmp.Integer(5),
        (1, 3, 6, 1, 4, 1, 9, 9, 16, 1, 1, 1, 14, 301): snmp.Integer(1),
        # CISCO-VTP-MIB VLAN 10 name
        (1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 3, 1, 1, 4, 1, 10): snmp.OctetString("CORP_DATA"),
    }
    if include_qbridge:
        mib.update({
            (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1, 10): snmp.OctetString("CORP_DATA"),
            (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1, 1): snmp.Gauge32(10),
            (1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2, 10, 0, 12, 41, 17, 34, 51): snmp.Integer(1),
        })
    return mib


class TestToolsSnmp(unittest.TestCase):
    """ทดสอบ tools_snmp.py บน UDP Loopback SnmpAgent"""

    def test_snmp_tools_end_to_end(self):
        # 1. Offline MIB Viewer
        mv = tools_snmp.mib_viewer("sysDescr")
        self.assertEqual(mv["status"], "ok")
        self.assertEqual(mv["module_count"], 20)

        # 2. Live SnmpAgent w/ Q-BRIDGE-MIB
        agent = snmp.SnmpAgent(ro_communities=("public", "public@10"), rw_communities=("private",), mib=_build_rich_snmp_mib(include_qbridge=True))
        with agent:
            p = agent.bound_port
            assert p is not None

            walk_res = tools_snmp.mib_walk("127.0.0.1", community="public", root_oid="1.3.6.1.2.1.1", port=p)
            self.assertEqual(walk_res["status"], "ok")
            self.assertIn("SNMPv2-MIB", walk_res["mib_counts"])

            for op, oid, val, vt in (
                ("get", "sysName", "", "str"),
                ("getnext", "1.3.6.1.2.1.1.1", "", "str"),
                ("walk", "1.3.6.1.2.1.1", "", "str"),
                ("set", "1.3.6.1.2.1.1.5.0", "new-sw", "str"),
                ("set", "1.3.6.1.2.1.1.90.0", "10", "int"),
                ("set", "1.3.6.1.2.1.1.91.0", "20", "gauge32"),
                ("set", "1.3.6.1.2.1.1.92.0", "30", "counter32"),
                ("set", "1.3.6.1.2.1.1.93.0", "40", "timeticks"),
                ("set", "1.3.6.1.2.1.1.94.0", "10.0.0.1", "ip"),
                ("set", "1.3.6.1.2.1.1.95.0", "1.3.6.1", "oid"),
            ):
                br = tools_snmp.snmp_mib_browser(
                    "127.0.0.1",
                    oid,
                    community="private" if op == "set" else "public",
                    operation=op,
                    set_value=val,
                    value_type=vt,
                    port=p,
                )
                self.assertEqual(br["status"], "ok")

            scan_res = tools_snmp.mib_scanner(["127.0.0.1"], ["SNMPv2-MIB", "1.3.6.1.2.1.2", "UNKNOWN-MIB"], port=p)
            self.assertGreaterEqual(scan_res["supported_count"], 2)

            upd = tools_snmp.update_system_mibs(
                "127.0.0.1", community="private", action="set", sys_contact="ops", sys_name="sw-updated", sys_location="TH", port=p
            )
            self.assertEqual(upd["sys_location"], "TH")

            swp = tools_snmp.snmp_sweep("127.0.0.1", communities=["public"], port=p)
            self.assertEqual(swp["responders_count"], 1)

            spm = tools_snmp.switch_port_mapper("127.0.0.1", router_ip="127.0.0.1", port=p)
            self.assertEqual(spm["mapped_entries"], 1)
            self.assertEqual(spm["rows"][0]["ip"], "192.168.10.50")
            self.assertIn("VMware", spm["rows"][0]["vendor"])
            self.assertIn("CORP_DATA", spm["rows"][0]["vlan"])

            subn = tools_snmp.subnet_list("127.0.0.1", port=p)
            self.assertEqual(subn["subnet_count"], 1)

            tcp_list = tools_snmp.remote_tcp_reset("127.0.0.1", port=p, action="list")
            self.assertEqual(tcp_list["session_count"], 1)
            tcp_rst = tools_snmp.remote_tcp_reset(
                "127.0.0.1",
                community="private",
                action="reset",
                local_ip="10.0.0.1",
                local_port=22,
                remote_ip="10.0.0.50",
                remote_port=51000,
                port=p,
            )
            self.assertEqual(tcp_rst["rows"][0]["state"], "DELETE_TCB (12)")

            pp = tools_snmp.proxy_ping("127.0.0.1", "10.0.0.2", community="private", count=5, port=p)
            self.assertEqual(pp["rows"][0]["received"], 5)

            hm = tools_snmp.snmp_health_monitor(["127.0.0.1"], port=p, client=snmp.SnmpClient(timeout=1.0, retries=0))
            self.assertEqual(hm["rows"][0]["cpu_pct"], 42.0)

            hm_local = tools_snmp.snmp_health_monitor(["127.0.0.1"])
            self.assertEqual(hm_local["rows"][0]["source"], "local")

            og = tools_snmp.snmp_oid_graph("127.0.0.1", "1.3.6.1.2.1.1.3.0", samples=2, interval_sec=0.0, port=p)
            self.assertEqual(len(og["series"][0]["points"]), 2)

        # 3. Cisco community@vlan fallback (without Q-BRIDGE-MIB) & RFC1213/ipAddrTable fallbacks
        agent_cisco = snmp.SnmpAgent(
            ro_communities=("public", "public@10"),
            rw_communities=("private",),
            mib=_build_rich_snmp_mib(include_qbridge=False),
        )
        with agent_cisco:
            p2 = agent_cisco.bound_port
            assert p2 is not None
            spm_cisco = tools_snmp.switch_port_mapper("127.0.0.1", port=p2, cisco_vlan_indexing=True)
            self.assertEqual(spm_cisco["mapped_entries"], 1)
            self.assertIn("10 (CORP_DATA)", spm_cisco["rows"][0]["vlan"])

        # Fallback subnet_list on ipAddrTable & RFC1213 ipRouteTable
        addr_agent = snmp.SnmpAgent(
            mib={
                (1, 3, 6, 1, 2, 1, 1, 5, 0): snmp.OctetString("legacy-rtr"),
                (1, 3, 6, 1, 2, 1, 4, 20, 1, 1, 10, 1, 1, 1): snmp.IpAddress("10.1.1.1"),
                (1, 3, 6, 1, 2, 1, 4, 20, 1, 2, 10, 1, 1, 1): snmp.Integer(1),
                (1, 3, 6, 1, 2, 1, 4, 20, 1, 3, 10, 1, 1, 1): snmp.IpAddress("255.255.255.0"),
            }
        )
        with addr_agent:
            subn_fb = tools_snmp.subnet_list("127.0.0.1", port=addr_agent.bound_port)
            self.assertEqual(subn_fb["rows"][0]["cidr"], "10.1.1.0/24")

        route_agent = snmp.SnmpAgent(
            mib={
                (1, 3, 6, 1, 2, 1, 1, 5, 0): snmp.OctetString("route-rtr"),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 1, 172, 16, 0, 0): snmp.IpAddress("172.16.0.0"),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 2, 172, 16, 0, 0): snmp.Integer(2),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 7, 172, 16, 0, 0): snmp.IpAddress("10.0.0.1"),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 8, 172, 16, 0, 0): snmp.Integer(4),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 9, 172, 16, 0, 0): snmp.Integer(13),
                (1, 3, 6, 1, 2, 1, 4, 21, 1, 11, 172, 16, 0, 0): snmp.IpAddress("255.255.0.0"),
            }
        )
        with route_agent:
            subn_rt = tools_snmp.subnet_list("127.0.0.1", port=route_agent.bound_port)
            self.assertEqual(subn_rt["rows"][0]["cidr"], "172.16.0.0/16")

        # Local loopback fallback on remote_tcp_reset
        with mock.patch("ne_toolkit.tools_snmp.get_local_tcp_connections", return_value=[]):
            loc_tcp = tools_snmp.remote_tcp_reset("127.0.0.1", action="list", port=65432)
            self.assertEqual(loc_tcp["session_count"], 0)


class TestToolsIpamDnsAndOps(unittest.TestCase):
    """ทดสอบ tools_ipam_dns.py และ tools_ops.py"""

    def test_ping_trace_dns_and_ipam_with_bugfix(self):
        fake_ping = net_utils.PingResult(
            target="1.1.1.1",
            resolved_ip="1.1.1.1",
            transmitted=2,
            received=2,
            packet_loss_pct=0.0,
            min_ms=5.0,
            avg_ms=6.0,
            max_ms=7.0,
            stddev_ms=1.0,
            jitter_ms=2.0,
            replies=[net_utils.PingReply(1, 56, 64, 5.0), net_utils.PingReply(2, 56, 64, 7.0)],
        )
        with mock.patch("ne_toolkit.tools_ipam_dns.ping_host", return_value=fake_ping):
            pm = tools_ipam_dns.ping_monitor(["1.1.1.1"], count=2)
            self.assertEqual(pm["status"], "ok")
            self.assertEqual(len(pm["series"]), 1)

        with mock.patch("ne_toolkit.tools_ipam_dns.ping_host", side_effect=models.ToolkitExecutionError("down")):
            pm_err = tools_ipam_dns.ping_monitor("1.1.1.1")
            self.assertEqual(pm_err["status"], "critical")

        fake_tr = net_utils.TraceRouteResult(
            target="1.1.1.1",
            resolved_ip="1.1.1.1",
            max_hops=10,
            hops=[net_utils.TraceHop(1, "1.1.1.1", "one.one.one.one", [5.0], 5.0, 0.0)],
            reached=True,
        )
        with mock.patch("ne_toolkit.tools_ipam_dns.traceroute_host", return_value=fake_tr):
            tr_res = tools_ipam_dns.traceroute_tool("1.1.1.1")
            self.assertTrue(tr_res["reached"])

        def _mock_dns(name, rtype="A", **_kwargs):
            map_data = {
                ("example.com", "SOA"): [dns_whois.DnsRecord("example.com", "SOA", 300, "ns1.example.com. hostmaster.example.com. 1")],
                ("example.com", "NS"): [dns_whois.DnsRecord("example.com", "NS", 300, "ns1.example.com")],
                ("example.com", "A"): [dns_whois.DnsRecord("example.com", "A", 300, "93.184.216.34")],
                ("example.com", "CNAME"): [dns_whois.DnsRecord("www.example.com", "CNAME", 300, "dangling.example.com")],
                ("example.com", "MX"): [dns_whois.DnsRecord("example.com", "MX", 300, "mail.example.com", 10, {"exchange": "mail.example.com"})],
                ("ns1.example.com", "A"): [dns_whois.DnsRecord("ns1.example.com", "A", 300, "198.51.100.1")],
                ("mail.example.com", "A"): [dns_whois.DnsRecord("mail.example.com", "A", 300, "198.51.100.2")],
                ("93.184.216.34", "PTR"): [dns_whois.DnsRecord("34.216.184.93.in-addr.arpa", "PTR", 300, "example.com")],
            }
            return dns_whois.DnsQueryResult(name, rtype, "mock", 0, "NOERROR", map_data.get((name, rtype), []))

        fake_whois = dns_whois.WhoisResult("example.com", "example.com", "domain", "whois.verisign-grs.com", "raw", registrar="ExReg")
        with mock.patch("ne_toolkit.tools_ipam_dns.resolve_dns", side_effect=_mock_dns), mock.patch(
            "ne_toolkit.tools_ipam_dns.lookup_whois", return_value=fake_whois
        ):
            dw = tools_ipam_dns.dns_whois_resolver("example.com", record_type="A")
            self.assertEqual(dw["whois"]["registrar"], "ExReg")
            ds = tools_ipam_dns.dns_structure_analyzer("example.com")
            self.assertGreaterEqual(ds["record_count"], 4)
            da = tools_ipam_dns.dns_audit("example.com")
            self.assertEqual(da["status"], "critical")  # Dangling CNAME

        # IPAM: explicitly verify ArpEntry.ip / ArpEntry.mac bugfix + no leaked DB connections
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ipam.sqlite"
            fake_arp = [net_utils.ArpEntry(ip="192.168.50.1", mac="00:0c:29:11:22:33", interface="en0", entry_type="dynamic")]
            with mock.patch("ne_toolkit.tools_ipam_dns.get_arp_table", return_value=fake_arp), mock.patch(
                "ne_toolkit.tools_ipam_dns.ping_host", return_value=fake_ping
            ), mock.patch("ne_toolkit.tools_ipam_dns.resolve_dns", side_effect=_mock_dns):
                scan_res = tools_ipam_dns.ip_address_manager("scan", subnet="192.168.50.0/30", db_path=db_path)
                self.assertEqual(scan_res["count"], 2)
                first = [r for r in scan_res["rows"] if r["ip_address"] == "192.168.50.1"][0]
                self.assertEqual(first["mac_address"], "00:0c:29:11:22:33")
                self.assertIn("VMware", first["vendor"])

            tools_ipam_dns.ip_address_manager("reserve", subnet="192.168.50.0/30", ip_address="192.168.50.2", hostname="gw", db_path=db_path)
            lst = tools_ipam_dns.ip_address_manager("list", subnet="192.168.50.0/30", db_path=db_path)
            self.assertEqual(lst["count"], 2)
            tools_ipam_dns.ip_address_manager("release", ip_address="192.168.50.2", db_path=db_path)
            tools_ipam_dns.ip_address_manager("detect_unused", db_path=db_path)

    def test_ops_tools_end_to_end(self):
        # Config compare & editor/archive
        diff = tools_ops.config_compare("hostname r1\ninterface Gi0/1\n", "hostname r1\n")
        self.assertTrue(diff["changed"])
        self.assertIn("+interface Gi0/1", diff["unified_diff"])

        enc = net_utils.encrypt_cisco_type7("secretpass", salt=3)
        cfg_sample = f"hostname r1\nusername admin password 7 {enc}\n"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ops.sqlite"
            insp = tools_ops.config_editor_viewer("inspect", config_text=cfg_sample)
            self.assertEqual(len(insp["type7_findings"]), 1)
            self.assertEqual(insp["type7_findings"][0]["decrypted"], "secretpass")

            sr = tools_ops.config_editor_viewer("search_replace", config_text=cfg_sample, find_text="r1", replace_text="r2")
            self.assertEqual(sr["replacements"], 1)

            arc = tools_ops.config_editor_viewer("archive", config_text=cfg_sample, device_name="r1", tag="prod", db_path=db_path)
            aid = arc["archive_id"]
            self.assertEqual(len(tools_ops.config_editor_viewer("list_archives", db_path=db_path)["rows"]), 1)
            self.assertEqual(tools_ops.config_editor_viewer("get_archive", archive_id=aid, db_path=db_path)["archive"]["device_name"], "r1")

            # Syslog send + query + clear + listen
            with syslog.SyslogReceiver(listen_ip="127.0.0.1", port=0) as srx:
                s_send = tools_ops.syslog_message_center("send", target="127.0.0.1", port=srx.bound_port, message="hello ops", db_path=db_path)
                self.assertEqual(s_send["status"], "ok")
            self.assertEqual(tools_ops.syslog_message_center("query", db_path=db_path)["count"], 1)
            self.assertEqual(tools_ops.syslog_message_center("clear", db_path=db_path)["deleted"], 1)
            tools_ops.syslog_message_center("listen", port=0, duration_sec=0.05, db_path=db_path)

            # Traps send + receiver
            with snmp.SnmpTrapReceiver(listen_ip="127.0.0.1", port=0) as trx:
                t1 = tools_ops.snmp_trap_editor("127.0.0.1", port=trx.bound_port, version="v1", template="cold_start")
                t2 = tools_ops.snmp_trap_editor("127.0.0.1", port=trx.bound_port, version="v2c", template="link_down", message="Gi0/1 down")
                self.assertGreater(t1["bytes_sent"], 0)
                self.assertGreater(t2["bytes_sent"], 0)
            tools_ops.snmp_trap_receiver_action("listen", port=0, duration_sec=0.05, db_path=db_path)
            tools_ops.snmp_trap_receiver_action("query", db_path=db_path)
            tools_ops.snmp_trap_receiver_action("clear", db_path=db_path)

            # NetFlow listen + query + clear
            with tk_db.ToolkitDatabase(db_path) as d:
                d.insert_netflow_batch([{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1111, "dst_port": 443, "protocol": 6, "packets": 3, "octets": 900}])
            nf_q = tools_ops.netflow_realtime("query", db_path=db_path)
            self.assertEqual(nf_q["stats"]["total_octets"], 900)
            tools_ops.netflow_realtime("clear", db_path=db_path)
            tools_ops.netflow_realtime("listen", port=0, duration_sec=0.05, db_path=db_path)

            # Availability monitor (TCP real loopback + mocked ICMP + mocked SNMP agent)
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(4)
            avail_port = srv_sock.getsockname()[1]
            try:
                av_tcp = tools_ops.availability_monitor(["127.0.0.1"], check_method="tcp", port=avail_port, checks=1, db_path=db_path)
                self.assertEqual(av_tcp["min_uptime_pct"], 100.0)
            finally:
                srv_sock.close()

            with snmp.SnmpAgent(mib={(1, 3, 6, 1, 2, 1, 1, 3, 0): snmp.TimeTicks(100)}) as ag:
                av_snmp = tools_ops.availability_monitor(["127.0.0.1"], check_method="snmp", port=ag.bound_port, checks=1, db_path=db_path)
                self.assertEqual(av_snmp["min_uptime_pct"], 100.0)

            with mock.patch("ne_toolkit.tools_ops.ping_host", side_effect=models.ToolkitExecutionError("no ping")):
                av_icmp = tools_ops.availability_monitor(["10.255.255.1"], check_method="icmp", checks=1, db_path=db_path)
                self.assertEqual(av_icmp["status"], "critical")

            # TFTP status, list_files, serve, put, get
            tftp_root = Path(tmp) / "tftp"
            self.assertTrue(tools_ops.tftp_server_action("status", port=0)["bind_ok"])
            tools_ops.tftp_server_action("serve", root_dir=tftp_root, port=0, duration_sec=0.05)
            from ne_toolkit.tftp import TftpServer
            with TftpServer(root_dir=tftp_root, listen_ip="127.0.0.1", port=0) as tsrv:
                tp = tsrv.bound_port
                assert tp is not None
                tools_ops.tftp_server_action("put", root_dir=tftp_root, host="127.0.0.1", port=tp, filename="a.txt", content="hello")
                g_res = tools_ops.tftp_server_action("get", root_dir=tftp_root, host="127.0.0.1", port=tp, filename="a.txt")
                self.assertEqual(g_res["text"], "hello")
            lst_t = tools_ops.tftp_server_action("list_files", root_dir=tftp_root)
            self.assertEqual(lst_t["count"], 1)

            # WoL + Type-7 tool
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wol_rx:
                wol_rx.bind(("127.0.0.1", 0))
                wres = tools_ops.wake_on_lan("00:0c:29:11:22:33", broadcast_ip="127.0.0.1", port=wol_rx.getsockname()[1])
                self.assertIn("VMware", wres["rows"][0]["vendor"])
            self.assertEqual(tools_ops.cisco_type7_tool(enc)["decrypted"], "secretpass")
            self.assertEqual(tools_ops.cisco_type7_tool(cfg_sample)["count"], 1)
            self.assertTrue(tools_ops.cisco_type7_tool("abc", action="encrypt")["encrypted"].startswith("02"))


if __name__ == "__main__":
    unittest.main()
