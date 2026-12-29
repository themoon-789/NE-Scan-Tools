"""Mocked unit tests for windows_audit.py (100% function coverage)."""

import json
import unittest
from unittest import mock

import windows_audit
from tests.helpers import FakeCompletedProcess, suppress_output, temp_cwd


class TestWindowsAudit(unittest.TestCase):
    def test_run_powershell(self):
        with mock.patch("windows_audit.subprocess.run", return_value=FakeCompletedProcess(0, stdout="  True  ")):
            self.assertEqual(windows_audit.run_powershell("Get-Date"), "True")
        with mock.patch("windows_audit.subprocess.run", side_effect=OSError("no ps")):
            self.assertIn("Error:", windows_audit.run_powershell("Get-Date"))

    def test_check_windows_version(self):
        with mock.patch("windows_audit.platform.system", return_value="Darwin"):
            res = windows_audit.check_windows_version()
            self.assertEqual(res["status"], "PASS")

        os_json = json.dumps({"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.22631", "BuildNumber": "22631", "OSArchitecture": "64-bit"})
        with mock.patch("windows_audit.platform.system", return_value="Windows"), \
             mock.patch("windows_audit.run_powershell", side_effect=[os_json, "23H2"]):
            res = windows_audit.check_windows_version()
            self.assertEqual(res["status"], "PASS")
            self.assertIn("23H2", res["detail"])

        eol_json = json.dumps({"Caption": "Microsoft Windows 7 Ultimate", "Version": "6.1", "BuildNumber": "7601", "OSArchitecture": "64-bit"})
        with mock.patch("windows_audit.platform.system", return_value="Windows"), \
             mock.patch("windows_audit.run_powershell", side_effect=[eol_json, ""]):
            res = windows_audit.check_windows_version()
            self.assertEqual(res["status"], "FAIL")

        with mock.patch("windows_audit.platform.system", return_value="Windows"), \
             mock.patch("windows_audit.run_powershell", return_value="bad json"), \
             mock.patch("windows_audit.platform.win32_ver", return_value=("11", "10.0", "SP0", "")):
            res = windows_audit.check_windows_version()
            self.assertEqual(res["status"], "PASS")

    def test_check_smbv1_uac_defender_rdp(self):
        with mock.patch("windows_audit.run_powershell", return_value="True"):
            self.assertEqual(windows_audit.check_smbv1()["status"], "FAIL")
        with mock.patch("windows_audit.run_powershell", return_value="False"):
            self.assertEqual(windows_audit.check_smbv1()["status"], "PASS")

        with mock.patch("windows_audit.run_powershell", return_value="0"):
            self.assertEqual(windows_audit.check_uac()["status"], "FAIL")
        with mock.patch("windows_audit.run_powershell", return_value="1"):
            self.assertEqual(windows_audit.check_uac()["status"], "PASS")

        with mock.patch("windows_audit.run_powershell", side_effect=["0", "0"]):
            self.assertEqual(windows_audit.check_rdp_nla()["status"], "FAIL")
        with mock.patch("windows_audit.run_powershell", side_effect=["0", "1"]):
            self.assertEqual(windows_audit.check_rdp_nla()["status"], "PASS")
        with mock.patch("windows_audit.run_powershell", return_value="1"):
            self.assertEqual(windows_audit.check_rdp_nla()["status"], "PASS")

        with mock.patch("windows_audit.run_powershell", return_value="False"):
            self.assertEqual(windows_audit.check_defender()["status"], "FAIL")
        with mock.patch("windows_audit.run_powershell", return_value="True"):
            self.assertEqual(windows_audit.check_defender()["status"], "PASS")
        with mock.patch("windows_audit.run_powershell", return_value=""):
            self.assertEqual(windows_audit.check_defender()["status"], "UNKNOWN")

    def test_check_firewall(self):
        with mock.patch("windows_audit.run_powershell", return_value=""):
            self.assertEqual(windows_audit.check_firewall()["status"], "UNKNOWN")

        with mock.patch("windows_audit.run_powershell", return_value=json.dumps([{"Name": "Domain", "Enabled": True}, {"Name": "Public", "Enabled": False}])):
            self.assertEqual(windows_audit.check_firewall()["status"], "FAIL")

        with mock.patch("windows_audit.run_powershell", return_value=json.dumps({"Name": "Public", "Enabled": True})):
            self.assertEqual(windows_audit.check_firewall()["status"], "PASS")

        with mock.patch("windows_audit.run_powershell", return_value=json.dumps({"Name": "Public", "Enabled": False})):
            self.assertEqual(windows_audit.check_firewall()["status"], "FAIL")

        with mock.patch("windows_audit.run_powershell", return_value="{bad"):
            self.assertEqual(windows_audit.check_firewall()["status"], "UNKNOWN")

    def test_main_writes_in_temp_dir(self):
        with temp_cwd() as tmp, \
             mock.patch("windows_audit.platform.system", return_value="Darwin"), \
             mock.patch("windows_audit.run_powershell", return_value="True"), \
             suppress_output():
            windows_audit.main()
            files = list(tmp.glob("windows_security_audit_*.json"))
            self.assertEqual(len(files), 1)
            data = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(len(data), 6)


if __name__ == "__main__":
    unittest.main()
