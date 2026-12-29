"""Mocked unit tests for security_monitor.py (100% function coverage)."""

import json
import unittest
from unittest import mock

import security_monitor
from tests.helpers import FakeCompletedProcess, suppress_output


class TestSecurityMonitor(unittest.TestCase):
    def test_run_powershell(self):
        with mock.patch("security_monitor.subprocess.run", return_value=FakeCompletedProcess(0, stdout=" ok ")):
            self.assertEqual(security_monitor.run_powershell("Get-Date"), "ok")
        with mock.patch("security_monitor.subprocess.run", side_effect=OSError("fail")):
            self.assertEqual(security_monitor.run_powershell("Get-Date"), "")

    def test_monitor_camera_mic_access(self):
        cam = json.dumps({"Device": "Webcam", "App": "zoom.exe", "Status": "ACTIVE"})
        mic = json.dumps([{"Device": "Microphone", "App": "teams.exe", "Status": "ACTIVE"}])
        with mock.patch("security_monitor.run_powershell", side_effect=[cam, mic]), suppress_output() as (out, _):
            security_monitor.monitor_camera_mic_access()
            self.assertIn("zoom.exe", out.getvalue())
            self.assertIn("teams.exe", out.getvalue())

        with mock.patch("security_monitor.run_powershell", side_effect=["[]", "{bad"]), suppress_output() as (out, _):
            security_monitor.monitor_camera_mic_access()
            self.assertIn("ไม่พบแอปพลิเคชัน", out.getvalue())

    def test_detect_brute_force_events(self):
        with mock.patch("security_monitor.run_powershell", return_value=""), suppress_output() as (out, _):
            security_monitor.detect_brute_force_events()
            self.assertIn("ไม่ประวัติพบ", out.getvalue())

        events = json.dumps([{"Name": "192.168.1.50", "Count": 10}, {"Name": "192.168.1.51", "Count": 1}])
        with mock.patch("security_monitor.run_powershell", return_value=events), suppress_output() as (out, _):
            security_monitor.detect_brute_force_events(threshold=5)
            self.assertIn("192.168.1.50", out.getvalue())

        with mock.patch("security_monitor.run_powershell", return_value=json.dumps({"Name": "10.0.0.1", "Count": 2})), suppress_output() as (out, _):
            security_monitor.detect_brute_force_events(threshold=5)
            self.assertIn("ต่ำกว่า Threshold", out.getvalue())

        with mock.patch("security_monitor.run_powershell", return_value="not-json"), suppress_output() as (out, _):
            security_monitor.detect_brute_force_events()
            self.assertIn("Administrator", out.getvalue())

    def test_main(self):
        with mock.patch("security_monitor.platform.system", return_value="Linux"), \
             mock.patch("security_monitor.monitor_camera_mic_access") as m_cam, \
             mock.patch("security_monitor.detect_brute_force_events") as m_bf, \
             suppress_output():
            security_monitor.main()
            m_cam.assert_called_once()
            m_bf.assert_called_once()


if __name__ == "__main__":
    unittest.main()
