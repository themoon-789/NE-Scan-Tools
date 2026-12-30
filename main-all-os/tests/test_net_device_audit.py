"""Mocked unit tests for net_device_audit.py (100% function coverage)."""

import sys
import unittest
from unittest import mock

import net_device_audit
from tests.helpers import FakeSocket, suppress_output


class TestNetDeviceAudit(unittest.TestCase):
    def test_is_port_open(self):
        with mock.patch("net_device_audit.socket.socket", return_value=FakeSocket(connect_ex_result=0)):
            self.assertTrue(net_device_audit.is_port_open("192.168.1.1", 22))
        with mock.patch("net_device_audit.socket.socket", return_value=FakeSocket(connect_ex_result=1)):
            self.assertFalse(net_device_audit.is_port_open("192.168.1.1", 23))
        with mock.patch("net_device_audit.socket.socket", side_effect=OSError("err")):
            self.assertFalse(net_device_audit.is_port_open("192.168.1.1", 23))

    def test_check_snmp_community(self):
        sock = FakeSocket(recvfrom_result=(b"\x30\x10resp", ("192.168.1.1", 161)))
        with mock.patch("net_device_audit.socket.socket", return_value=sock):
            self.assertTrue(net_device_audit.check_snmp_community("192.168.1.1", "public"))

        sock_empty = FakeSocket(recvfrom_result=(b"", ("192.168.1.1", 161)))
        with mock.patch("net_device_audit.socket.socket", return_value=sock_empty):
            self.assertFalse(net_device_audit.check_snmp_community("192.168.1.1", "public"))

        with mock.patch("net_device_audit.socket.socket", side_effect=TimeoutError("timeout")):
            self.assertFalse(net_device_audit.check_snmp_community("192.168.1.1", "public"))

    def test_audit_network_device_findings_and_clean(self):
        with mock.patch("net_device_audit.is_port_open", side_effect=lambda ip, p: p in (23, 80, 8291, 22)), \
             mock.patch("net_device_audit.check_snmp_community", side_effect=lambda ip, c: c == "public"), \
             suppress_output():
            res = net_device_audit.audit_network_device("192.168.1.1")
            self.assertEqual(len(res), 5)

        with mock.patch("net_device_audit.is_port_open", return_value=False), \
             mock.patch("net_device_audit.check_snmp_community", return_value=False), \
             suppress_output() as (out, _):
            res = net_device_audit.audit_network_device("192.168.1.2")
            self.assertEqual(res, [])
            self.assertIn("ไม่พบ Default SNMP", out.getvalue())

    def test_main_cli(self):
        with mock.patch.object(sys, "argv", ["net_device_audit.py", "-t", "10.0.0.1"]), \
             mock.patch("net_device_audit.audit_network_device") as m_audit:
            net_device_audit.main()
            m_audit.assert_called_once_with("10.0.0.1")

    def test_snmp_dictionary_audit_and_extended_cli(self):
        from ne_toolkit import snmp
        cands = net_device_audit._build_dict_candidates(["admin", "admin"], permute=True)
        self.assertIn("ADMIN123", [x.upper() for x in cands])

        with snmp.SnmpAgent(
            ro_communities=("public",),
            rw_communities=("private",),
            mib={(1, 3, 6, 1, 2, 1, 1, 6, 0): snmp.OctetString("DC-1"), (1, 3, 6, 1, 2, 1, 1, 1, 0): snmp.OctetString("RTR")},
        ) as agent:
            port = agent.bound_port
            assert port is not None
            findings = net_device_audit.snmp_dictionary_audit(
                "127.0.0.1", wordlist=["public", "private"], port=port, test_rw=True, permute=False
            )
            self.assertEqual(len(findings), 2)
            by_comm = {f["community"]: f["access"] for f in findings}
            self.assertEqual(by_comm["public"], "RO")
            self.assertEqual(by_comm["private"], "RW")

            with suppress_output() as (out, _):
                net_device_audit.main(["-t", "127.0.0.1", "--dict", "--test-rw", "--port", str(port)])
                self.assertIn("SNMP Dictionary Audit", out.getvalue())

            with mock.patch("net_device_audit.snmp_sweep", return_value={"summary": "swept 1"}) as m_swp, suppress_output():
                net_device_audit.main(["-t", "127.0.0.1", "--sweep", "--port", str(port)])
                m_swp.assert_called_once()


if __name__ == "__main__":
    unittest.main()
