# tests/test_cisco_devices_and_config.py
# -*- coding: utf-8 -*-
"""Mocked tests covering 100% of device & configuration modules under functions/."""

import builtins
import os
import threading
import unittest
from unittest.mock import patch

from tests.cisco_test_helpers import (
    FakeSSHChannel,
    ensure_cisco_path,
    isolated_cisco_env,
    make_device_entry,
)

ensure_cisco_path()
import functions.show_current_version as show_ver  # noqa: E402
import functions.show_license_usage as show_lic  # noqa: E402
import functions.show_inventory as show_inv  # noqa: E402
import functions.check_device_storage as check_sto  # noqa: E402
import functions.check_image_file as check_img  # noqa: E402
import functions.baseline as baseline  # noqa: E402
import functions.check_acl as check_acl  # noqa: E402
import functions.check_acl_snmp as check_acl_snmp  # noqa: E402
import functions.config as cfg_mod  # noqa: E402
import functions.reset_interfaces as rst_iface  # noqa: E402
import functions.reload as reload_mod  # noqa: E402


class TestCiscoDeviceModules(unittest.TestCase):
    """Cover 100% of functions in the 5 device inspection modules."""

    def test_show_current_version(self):
        with isolated_cisco_env([show_ver]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common,
                "show_version",
                return_value=(
                    True,
                    {
                        "release": "15.2.7",
                        "bootvar": "c2960.bin",
                        "mode": "Bundle",
                        "rom": "15.2",
                        "uptime": "1d",
                        "last_reset": "01/01/2024",
                    },
                ),
            ):
                show_ver.main()

            # Also cover co_work=True, empty table_data, and show_version failure branch
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            show_ver.render_grouped_tables([done_t])
            show_ver.table_data = []
            show_ver.build_footer_table()
            show_ver.table_data = [["10.0.0.1", "SW1", "", "", "", "", "", ""]]
            with patch.object(common, "show_version", return_value=(False, {})):
                show_ver.execute_show_version(0, "10.0.0.1", "SW1", conn)

    def test_show_license_usage(self):
        with isolated_cisco_env([show_lic]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Auth failed"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common,
                "show_license",
                return_value=(
                    True,
                    {
                        "udi_pid_sn": "C9200:SN1",
                        "smart_license": "Enabled",
                        "feature": ["network-advantage"],
                        "status": ["IN USE"],
                        "type": ["Perpetual"],
                    },
                ),
            ):
                show_lic.main()

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            show_lic.render_grouped_tables([done_t])
            show_lic.table_data = []
            show_lic.build_footer_table()

    def test_show_inventory(self):
        with isolated_cisco_env([show_inv]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common,
                "get_pid_sn",
                return_value=(["1 (Active)", "2 (Standby)"], ["15", "10"], ["C9200", "C9200"], ["SN1", "SN2"]),
            ):
                show_inv.main()

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            show_inv.render_grouped_tables([done_t])
            show_inv.table_data = []
            show_inv.build_footer_table()

    def test_check_device_storage(self):
        with isolated_cisco_env([check_sto]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(storage_name="flash:"),
                "10.0.0.2": make_device_entry(
                    stack_switch=True,
                    switch_number={"1": {"storage_name": "flash:"}, "2": {"storage_name": "flash-2:"}},
                ),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"
            ), patch.object(common, "check_stack"), patch.object(
                common, "get_pid_sn", return_value=(["1 (Active)", "2 (Standby)"], ["15", "10"], ["P1", "P2"], ["S1", "S2"])
            ), patch.object(common, "type_storage"), patch.object(
                common, "get_storage_info", return_value=(["100.00"], ["40.00"], ["60.00"])
            ):
                check_sto.main()

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            check_sto.render_grouped_tables([done_t])
            check_sto.table_data = []
            check_sto.build_footer_table()

    def test_check_image_file(self):
        with isolated_cisco_env([check_img]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(storage_name="flash:"),
                "10.0.0.2": make_device_entry(
                    stack_switch=True,
                    switch_number={"1": {"storage_name": "flash:"}, "2": {"storage_name": "flash-2:"}},
                ),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                return ("1 -rw- 16000000 c2960l-universalk9-mz.152-7.E12.bin", True, "")

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"
            ), patch.object(common, "check_stack"), patch.object(
                common, "get_pid_sn", return_value=(["1 (Active)", "2 (Standby)"], ["15", "10"], ["P1", "P2"], ["S1", "S2"])
            ), patch.object(common, "type_storage"), patch.object(
                common, "send_command", side_effect=fake_send
            ):
                check_img.main()

            # Non-stack failure path + co_work render + empty footer
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            check_img.render_grouped_tables([done_t])
            with patch.object(common, "check_stack"), patch.object(common, "type_storage"), patch.object(
                common, "send_command", return_value=("", False, "err")
            ):
                check_img.table_data = [["10.0.0.1", "SW1", "", "", ""]]
                with self.assertRaises(UnboundLocalError):
                    check_img.execute_check_image_file(0, "10.0.0.1", "SW1", conn)
            check_img.table_data = []
            check_img.build_footer_table()


class TestCiscoConfigurationModules(unittest.TestCase):
    """Cover 100% of functions in the 6 configuration modules."""

    def test_baseline_collect_and_export(self):
        with isolated_cisco_env([baseline]) as (tmpdir, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
            }
            common.show_commands = [
                "[concern]show ip route",
                "[concern]show ip arp",
                "show version",
            ]
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "show vrf" in command:
                    return ("Mgmt-vrf ipv4\n", True, "")
                return (f"{command}\noutput\n{hostname}#", True, "")

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(common, "save_config", return_value=True), patch.object(
                common, "send_command", side_effect=fake_send
            ), patch.object(
                common, "actionConfirm", side_effect=[True, True]
            ), patch.object(
                baseline, "timedInput", return_value=("before", False)
            ):
                baseline.main()

            self.assertTrue(
                os.path.isfile(os.path.join(tmpdir, "baseline", "SW1_10.0.0.1", "00-baseline-before.txt"))
            )

            # co_work + Export + save_config fail + timedInput timeout
            common.co_work = True
            common.device_ip = {"10.0.0.1": make_device_entry()}
            with patch.object(common, "secure_ssh", return_value=(conn, True, "")), patch.object(
                common, "get_hostname", return_value="../../SW1"
            ), patch.object(common, "save_config", return_value=False), patch.object(
                common, "send_command", return_value=("cfg — UTF8", True, "")
            ):
                baseline.collect_baseline(task="Export", filename_summon="after-upgrade", write_mem=True)
            self.assertTrue(os.path.isdir(os.path.join(tmpdir, "baseline", "SW1_10.0.0.1")))
            # Also verify UTF-8 baseline file + split_files with '/' command (e.g. show interface Gi0/1)
            baseline.saveconfig = False
            baseline.export = False
            baseline.running_include = True
            baseline.split_files = True
            common.show_commands = ["show interface Gi0/1"]
            baseline.table_data = [["10.0.0.1", "SW1", "", ""]]
            with patch.object(common, "send_command", return_value=("cfg — UTF8\nSW1#", True, "")):
                baseline.run_command_show(0, conn, "../../SW1", "10.0.0.1", "utf8test")
            run_file = os.path.join(tmpdir, "baseline", "SW1_10.0.0.1", "00-running-utf8test.txt")
            self.assertTrue(os.path.isfile(run_file))
            with open(run_file, "r", encoding="utf-8") as fh:
                self.assertIn("cfg — UTF8", fh.read())
            split_dir = os.path.join(tmpdir, "baseline", "SW1_10.0.0.1", "utf8test-splitfiles")
            self.assertTrue(os.path.isfile(os.path.join(split_dir, "00-show interface Gi0_1.txt")))

            common.co_work = False
            with patch.object(common, "actionConfirm", return_value=False), patch.object(
                baseline, "timedInput", return_value=("", True)
            ):
                with self.assertRaises(SystemExit):
                    baseline.collect_baseline()

    def test_check_acl_and_compress(self):
        with isolated_cisco_env([check_acl]) as (tmpdir, common, _):
            txt_path = os.path.join(tmpdir, "acl_test.txt")
            with open(txt_path, "w", encoding="utf-8") as fh:
                fh.write("acl content")
            check_acl.compress_and_cleanup(txt_path)
            self.assertFalse(os.path.exists(txt_path))
            self.assertTrue(os.path.isfile(txt_path.replace(".txt", ".zip")))

            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_host(ip, c):
                return "SW1" if ip == "10.0.0.1" else ""

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=fake_host
            ), patch.object(
                common,
                "send_command",
                side_effect=[
                    ("Extended IP access list TEST_ISENAC", True, ""),
                    ("snmp-server community PUBLIC RO", True, ""),
                ],
            ):
                check_acl.main()

    def test_check_acl_snmp(self):
        with isolated_cisco_env([check_acl_snmp]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                common.device_ip[ip]["error"] = "Timeout"
                return None, False, f"{ip}: Timeout"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "snmp" in command:
                    return ("snmp-server community COM1 RO ACL_SNMP\nsnmp-server community COM2 RO 10\n", True, "")
                return ("Standard IP access list STD_ACL\nExtended IP access list EXT_ACL\n", True, "")

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: "SW1" if ip == "10.0.0.1" else ""
            ), patch.object(common, "send_command", side_effect=fake_send):
                check_acl_snmp.main()

            # Verify 6-column table_data is compatible with build_main_table()
            self.assertTrue(all(len(r) == 6 for r in check_acl_snmp.table_data))
            check_acl_snmp.build_main_table()

            # Error branches of execute_snmp_com_check and execute_acl_check + co_work
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            check_acl_snmp.render_grouped_tables([done_t])
            check_acl_snmp.table_data = [
                ["10.0.0.1", "SW1", "", "", "", ""],
                ["10.0.0.2", "SW2", "", "", "", ""],
            ]
            # Verify index parameter is not shadowed by loop counter in execute_snmp_com_check (QA-13)
            with patch.object(
                common,
                "send_command",
                return_value=("snmp-server community COM1 RO ACL1\nsnmp-server community COM2 RO 10\n", True, ""),
            ):
                comms, acls = check_acl_snmp.execute_snmp_com_check(1, "10.0.0.2", conn, "SW2")
                self.assertEqual(comms, ["COM1", "COM2"])
                self.assertEqual(acls, ["<- ACL1", "-"])
            with patch.object(common, "send_command", return_value=("", False, "err")):
                err_snmp = check_acl_snmp.execute_snmp_com_check(1, "10.0.0.2", conn, "SW2")
                self.assertIsInstance(err_snmp, tuple)
                self.assertEqual(len(err_snmp), 2)
                self.assertEqual(check_acl_snmp.table_data[0][2], "")
                self.assertIn("Error", check_acl_snmp.table_data[1][2])
                err_acl = check_acl_snmp.execute_acl_check(0, "10.0.0.1", conn, "SW1")
                self.assertIsInstance(err_acl, tuple)
                self.assertEqual(len(err_acl), 2)
            check_acl_snmp.build_main_table()

    def test_config_deploy(self):
        with isolated_cisco_env([cfg_mod]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
                "10.0.0.3": make_device_entry(status=False, on_progress=False, last_execution="Baseline", hostname="SW3"),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common, "send_command", return_value=("SW1#", True, "")
            ), patch.object(common, "actionConfirm", return_value=True):
                cfg_mod.main()

            # co_work + command error + declined confirm
            common.co_work = True
            common.device_ip = {"10.0.0.1": make_device_entry()}
            with patch.object(common, "secure_ssh", return_value=(conn, True, "")), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(common, "send_command", return_value=("% Invalid input", False, "err")):
                cfg_mod.deploy(cli_config=["bad cmd"])

            common.co_work = False
            with patch.object(common, "actionConfirm", return_value=False):
                cfg_mod.deploy()

    def test_reset_interfaces(self):
        with isolated_cisco_env([rst_iface]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                return None, False, f"{ip}: Timeout"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "Gi0/0/2" in command:
                    return ("% Invalid", False, "err")
                return ("SW1#", True, "")

            with patch.object(builtins, "input", return_value="Gi0/0/1-2"), patch.object(
                common, "actionConfirm", return_value=True
            ), patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: "SW1" if ip == "10.0.0.1" else ""
            ), patch.object(common, "send_command", side_effect=fake_send):
                rst_iface.main()

            with patch.object(builtins, "input", side_effect=KeyboardInterrupt):
                with self.assertRaises(SystemExit):
                    rst_iface.reset_interfaces()

    def test_reload_device(self):
        with isolated_cisco_env([reload_mod]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(),
                "10.0.0.2": make_device_entry(),
                "10.0.0.3": make_device_entry(),
            }
            common.telnet_enable = True
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: "SW1" if ip == "10.0.0.1" else ""
            ), patch.object(common, "telnet_func"), patch.object(
                common, "save_config", return_value=True
            ), patch.object(
                common,
                "send_command",
                side_effect=[("Save? [yes/no]:", True, ""), ("Proceed with reload? [confirm]", True, "")],
            ):
                reload_mod.main()

            # Error & co_work paths of execute_reload
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.telnet_enable = False
            common.co_work = True
            reload_mod.render_grouped_tables([done_t])
            with patch.object(common, "save_config", return_value=False):
                self.assertFalse(reload_mod.execute_reload(0, "10.0.0.1", conn, "SW1", save=True))
            common.co_work = False
            reload_mod.table_data = [["10.0.0.1", "SW1", "", ""]]
            with patch.object(common, "send_command", return_value=("", False, "fail")):
                self.assertFalse(reload_mod.execute_reload(0, "10.0.0.1", conn, "SW1", save=False))
            with patch.object(common, "send_command", return_value=("Error SW1#", True, "")):
                self.assertFalse(reload_mod.execute_reload(0, "10.0.0.1", conn, "SW1", save=False))


if __name__ == "__main__":
    unittest.main()
