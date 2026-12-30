# tests/test_cisco_software_files_monitoring_support.py
# -*- coding: utf-8 -*-
"""Mocked tests covering software, file, monitoring, and support modules under functions/."""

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
import functions.software_install as sw_inst  # noqa: E402
import functions.software_activate as sw_act  # noqa: E402
import functions.software_upgrade_confirm as sw_conf  # noqa: E402
import functions.clean_unused_software as clean_sw  # noqa: E402
import functions.upload_file as up_file  # noqa: E402
import functions.md5_check as md5_mod  # noqa: E402
import functions.monitor_ping as mon_ping  # noqa: E402
import functions.monitor_ssh as mon_ssh  # noqa: E402
import functions.monitor_telnet as mon_tel  # noqa: E402
import functions.monitoring as mon_all  # noqa: E402
import functions.routing as routing_mod  # noqa: E402
import functions.tech_support as tech_mod  # noqa: E402
import functions.summary as sum_mod  # noqa: E402


class TestCiscoSoftwareModules(unittest.TestCase):
    """Cover 100% of functions in the 4 software modules."""

    def test_software_install_all_paths_and_nested_helpers(self):
        with isolated_cisco_env([sw_inst]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(pid="2960L", storage_name="flash:"),
                "10.0.0.2": make_device_entry(pid="9200", storage_name="flash:"),
                "10.0.0.3": make_device_entry(),
                "10.0.0.4": make_device_entry(status=False, on_progress=False, last_execution="Baseline", hostname="SW4"),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_pid_sn(ip, c, h):
                common.device_ip[ip]["pid"] = "2960L" if ip == "10.0.0.1" else "9200"
                return "-", "-", common.device_ip[ip]["pid"], "SN1"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "dir" in command:
                    return ("c2960l-universalk9-mz.152-7.E12.bin cat9k_lite_iosxe.17.12.05.SPA.bin", True, "")
                if "show install summary" in command:
                    if ip == "10.0.0.2":
                        return ("IMG 17.12.5" if "install add" in getattr(fake_send, "last_cmd", "") else "IMG 17.09.1", True, "")
                fake_send.last_cmd = command
                return ("SUCCESS", True, "")

            fake_send.last_cmd = ""

            # Test Install & Activate (covers nested step_log, verify, result_install, check_image_file_upload)
            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"
            ), patch.object(common, "get_pid_sn", side_effect=fake_pid_sn), patch.object(
                common, "type_storage"
            ), patch.object(
                common, "get_storage_info", return_value=(["2000.00"], ["1500.00"], ["500.00"])
            ), patch.object(
                common, "send_command", side_effect=fake_send
            ), patch.object(
                sw_inst.shareIOS, "install", return_value=(True, "None")
            ), patch.object(
                common, "actionConfirm", return_value=True
            ), patch.object(
                sw_inst, "collect_baseline"
            ), patch.object(
                sw_inst, "export_routing"
            ), patch.object(
                sw_inst, "activate"
            ), patch.object(
                sw_inst, "monitor"
            ), patch.object(
                sw_inst, "upgrade_confirm"
            ), patch.object(
                sw_inst, "current_version"
            ), patch.object(
                sw_inst, "deploy"
            ), patch.object(
                sw_inst, "summary"
            ):
                common.reload_flag = True
                sw_inst.install_image(task="Install & Activate")

                # Also cover reload_flag == False branch in Install & Activate
                common.reload_flag = False
                common.device_ip = {"10.0.0.1": make_device_entry(pid="2960L", storage_name="flash:")}
                sw_inst.install_image(task="Install & Activate")

            # Cover main() -> install_image(task="Install") + build_footer_table()
            common.device_ip = {"10.0.0.1": make_device_entry(pid="2960L", storage_name="flash:")}
            with patch.object(common, "secure_ssh", return_value=(conn, True, "")), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(common, "get_pid_sn", side_effect=fake_pid_sn), patch.object(
                common, "type_storage"
            ), patch.object(common, "send_command", return_value=("missing.bin", True, "")), patch.object(
                common, "actionConfirm", return_value=True
            ):
                sw_inst.main()

            # Cover build_footer_table (pre-existing bug uses `threads` inside build_footer_table)
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            sw_inst.table_data = [["10.0.0.1", "SW1", "Invalid", "IOS", "err", "Failed"]]
            common.device_ip = {"10.0.0.1": make_device_entry(hostname="SW1")}
            with patch.object(sw_inst, "threads", [done_t], create=True):
                sw_inst.build_footer_table()
                sw_inst.render_grouped_tables([done_t])
            common.co_work = False

    def test_software_activate(self):
        with isolated_cisco_env([sw_act]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(pid="2960L"),
                "10.0.0.2": make_device_entry(pid="9200"),
                "10.0.0.3": make_device_entry(),
                "10.0.0.4": make_device_entry(status=False, on_progress=False, last_execution="Install", hostname="SW4"),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_pid_sn(ip, c, h):
                common.device_ip[ip]["pid"] = "2960L" if ip == "10.0.0.1" else "9200"
                return "-", "-", common.device_ip[ip]["pid"], "SN1"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "show version" in command:
                    return ("other.bin", True, "")
                return ("Device Reloading", True, "")

            with patch.object(common, "actionConfirm", return_value=True), patch.object(
                common, "secure_ssh", side_effect=fake_ssh
            ), patch.object(common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"), patch.object(
                common, "get_pid_sn", side_effect=fake_pid_sn
            ), patch.object(
                common, "show_version", return_value=(True, {"release": "17.09.1", "mode": "Install"})
            ), patch.object(
                common, "send_command", side_effect=fake_send
            ), patch.object(
                sw_act, "execute_reload", return_value=True
            ):
                sw_act.main()

            # Cover manual release entry + IOS-XE ping fallback loop + co_work=True render
            common.device_ip = {"10.0.0.2": make_device_entry(hostname="SW2")}
            common.telnet_enable = True
            with patch.object(common, "actionConfirm", return_value=False), patch.object(
                builtins, "input", return_value="17.12.5"
            ), patch.object(common, "secure_ssh", return_value=(conn, True, "")), patch.object(
                common, "get_hostname", return_value="SW2"
            ), patch.object(
                common, "show_version", return_value=(True, {"release": "17.09.1", "mode": "Install"})
            ), patch.object(
                common, "telnet_func"
            ), patch.object(
                common, "save_config", return_value=True
            ), patch.object(
                common, "send_command", return_value=("done", True, "")
            ), patch.object(
                sw_act, "ping", side_effect=[0.01, None, None, None, None]
            ):
                sw_act.activate()
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            sw_act.render_grouped_tables([done_t])

    def test_software_upgrade_confirm(self):
        with isolated_cisco_env([sw_conf]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(target_version="17.12.5"),
                "10.0.0.2": make_device_entry(target_version="15.2.7"),
                "10.0.0.3": make_device_entry(),
                "10.0.0.4": make_device_entry(status=False, on_progress=False, last_execution="Activate", hostname="SW4"),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_ver(ip, hostname, remote_conn):
                mode = "Install" if ip == "10.0.0.1" else "Bundle"
                return True, {"mode": mode, "release": "17.12.5"}

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"
            ), patch.object(common, "show_version", side_effect=fake_ver), patch.object(
                common, "send_command", return_value=("IMG 17.12.5 C", True, "")
            ):
                # co_work=False calls nested verify()
                sw_conf.main()

            # co_work=True branches of execute_upgrade_confirm
            common.co_work = True
            sw_conf.table_data = [["10.0.0.1", "SW1", "IOS-XE", "", ""]]
            with patch.object(common, "send_command", return_value=("IMG 17.12.5 C", True, "")):
                sw_conf.execute_upgrade_confirm(0, "10.0.0.1", conn, "SW1", "17.12.5")
                sw_conf.execute_upgrade_confirm(0, "10.0.0.1", conn, "SW1", "17.99.1")
                sw_conf.execute_upgrade_confirm(0, "10.0.0.1", conn, "SW1", "")
            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            sw_conf.render_grouped_tables([done_t])

    def test_clean_unused_software(self):
        with isolated_cisco_env([clean_sw]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(storage_name="flash:"),
                "10.0.0.2": make_device_entry(storage_name="flash:"),
                "10.0.0.3": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip in ("10.0.0.1", "10.0.0.2"):
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_ver(ip, hostname, remote_conn):
                return True, {"mode": "Bundle" if ip == "10.0.0.1" else "Install"}

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "include .bin" in command:
                    return ("flash:active-universalk9.bin", True, "")
                if "dir " in command:
                    return ("old-universalk9.bin\nactive-universalk9.bin", True, "")
                if "install remove inactive" in command:
                    return ("Do you want to remove? [y/n]", True, "")
                return (f"{hostname}#", True, "")

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: f"SW-{ip[-1]}"
            ), patch.object(common, "show_version", side_effect=fake_ver), patch.object(
                common, "type_storage"
            ), patch.object(
                common, "send_command", side_effect=fake_send
            ):
                clean_sw.main()

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            clean_sw.render_grouped_tables([done_t])


class TestCiscoFileModules(unittest.TestCase):
    """Cover 100% of functions in upload_file.py and md5_check.py."""

    def test_upload_file_both_modes(self):
        with isolated_cisco_env([up_file]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(pid="2960L", storage_name="flash:"),
                "10.0.0.2": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_pid_sn(ip, c, h):
                common.device_ip[ip]["pid"] = "2960L"
                return "-", "-", "2960L", "SN1"

            # Mode 1: Upload file via main()
            up_file.choice = "Upload file"
            with patch.object(
                builtins, "input", side_effect=["", "", "test.bin", "", ""]
            ), patch.object(
                up_file.getpass, "getpass", return_value=""
            ), patch.object(common, "actionConfirm", return_value=True), patch.object(
                common, "ftp_check_file_exists", return_value=(True, "")
            ), patch.object(
                common, "secure_ssh", side_effect=fake_ssh
            ), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common, "get_pid_sn", side_effect=fake_pid_sn
            ), patch.object(
                common, "type_storage"
            ), patch.object(
                common, "process_upload", return_value=(True, "None")
            ):
                up_file.main()

            # Mode 2: Upload new image (SEC-08: password via getpass + masked **** in summary)
            common.device_ip = {"10.0.0.1": make_device_entry(pid="2960L", storage_name="flash:")}
            printed_rows = []
            orig_rprint = common.rprint

            def spy_rprint(items, newline=True):
                printed_rows.append("".join(str(txt) for txt, _ in items))
                return orig_rprint(items, newline=newline)

            with patch.object(
                builtins, "input", side_effect=["10.0.0.51", "u", "Mgmt", "2121"]
            ), patch.object(
                up_file.getpass, "getpass", return_value="SuperSecretFTP"
            ) as m_getpass, patch.object(
                common, "rprint", side_effect=spy_rprint
            ), patch.object(common, "actionConfirm", return_value=True), patch.object(
                common, "secure_ssh", return_value=(conn, True, "")
            ), patch.object(common, "get_hostname", return_value="SW1"), patch.object(
                common, "get_pid_sn", side_effect=fake_pid_sn
            ), patch.object(
                common, "type_storage"
            ), patch.object(
                common, "get_storage_info", return_value=(["500.00"], ["400.00"], ["100.00"])
            ), patch.object(
                common, "process_upload", return_value=(True, "None")
            ), patch.object(
                common,
                "send_command",
                side_effect=[("", True, ""), ("c2960l-universalk9-mz.152-7.E12.bin", True, "")],
            ):
                up_file.upload(task="Upload new image")
                m_getpass.assert_called_once()
                self.assertTrue(any("****" in row for row in printed_rows))
                self.assertFalse(any("SuperSecretFTP" in row for row in printed_rows))

            # QA-12: execute_upload handles non-numeric free_space="-" and empty free=[] cleanly without ValueError/IndexError
            up_file.choice = "Upload new image"
            up_file.ftpvrf = "Mgmt"
            for bad_free in (["-"], []):
                with self.subTest(free=bad_free):
                    up_file.table_data = [["10.0.0.1", "SW1", "2960L", "test.bin", "flash:", "Pending"]]
                    with patch.object(common, "type_storage"), patch.object(
                        common, "send_command", return_value=("", True, "")
                    ), patch.object(common, "get_storage_info", return_value=(["500.00"], bad_free, ["-"])):
                        up_file.execute_upload(0, "10.0.0.1", conn, "SW1", "2960L", "test.bin", "IOS", "1000")
                    self.assertIn("Error checking free space", up_file.table_data[0][3])

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            up_file.render_grouped_tables([done_t])

    def test_md5_check_both_modes(self):
        with isolated_cisco_env([md5_mod]) as (_, common, _):
            common.device_ip = {
                "10.0.0.1": make_device_entry(pid="2960L"),
                "10.0.0.2": make_device_entry(),
            }
            conn = FakeSSHChannel()

            def fake_ssh(ip):
                if ip == "10.0.0.1":
                    return conn, True, ""
                common.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Timeout"

            def fake_send(ip, hostname, remote_conn, command, *args, **kwargs):
                if "dir" in command:
                    return ("ios.bin c2960l-universalk9-mz.152-7.E12.bin", True, "")
                return ("Done! verify /md5 (flash:/ios.bin) = aabbccdd", True, "")

            # Mode 1: Check MD5 via main() (invalid 3-char hash then blank hash)
            with patch.object(builtins, "input", side_effect=["ios.bin", "bad", ""]), patch.object(
                common, "secure_ssh", side_effect=fake_ssh
            ), patch.object(common, "get_hostname", return_value="SW1"), patch.object(
                common, "send_command", side_effect=fake_send
            ):
                md5_mod.main()

            # Mode 2: Check MD5 new image with signature match
            common.device_ip = {"10.0.0.1": make_device_entry(pid="2960L")}
            with patch.object(common, "secure_ssh", return_value=(conn, True, "")), patch.object(
                common, "get_hostname", return_value="SW1"
            ), patch.object(
                common, "get_pid_sn", return_value=("-", "-", "2960L", "SN1")
            ), patch.object(
                common, "send_command", side_effect=fake_send
            ):
                common.device_ip["10.0.0.1"]["pid"] = "2960L"
                md5_mod.md5_verify(task="Check MD5 new image")

            done_t = threading.Thread(target=lambda: None)
            done_t.start()
            done_t.join()
            common.co_work = True
            md5_mod.render_grouped_tables([done_t])


class TestCiscoMonitoringAndSupportModules(unittest.TestCase):
    """Cover 100% of functions in monitor_*, monitoring, routing, tech_support, summary."""

    def test_monitoring_modules_on_demand_and_always_on(self):
        for mod, fn_name in [
            (mon_ping, "monitor_ping"),
            (mon_ssh, "monitor_ssh"),
            (mon_tel, "monitor_telnet"),
            (mon_all, "monitor"),
        ]:
            with isolated_cisco_env([mod]) as (_, common, _):
                common.device_ip = {"10.0.0.1": make_device_entry(), "10.0.0.2": make_device_entry()}
                with patch.object(common, "icmp_ping", return_value="⬆"), patch.object(
                    common, "check_ssh", return_value="⬆"
                ), patch.object(common, "check_telnet", return_value="⬆"):
                    getattr(mod, fn_name)(task="OnDemand")

                # Exercise error/down/skip branches in build_main_table & build_summary_table
                if mod is mon_all:
                    sample = [
                        ("10.0.0.1", "⬆", "⬆", "⬆"),
                        ("10.0.0.2", "-", "-", "-"),
                        ("10.0.0.3", "▇ skip ▇", "-", "-"),
                        ("10.0.0.4", "⬆", "-", "-"),
                        ("10.0.0.5", "error", "error", "error"),
                    ]
                else:
                    sample = [
                        ("10.0.0.1", "⬆"),
                        ("10.0.0.2", "-"),
                        ("10.0.0.3", "▇ skip ▇"),
                        ("10.0.0.4", "error"),
                    ]
                mod.build_main_table(sample)
                mod.build_summary_table(sample)

                # AlwaysOn via main() stops cleanly on KeyboardInterrupt during sleep
                with patch.object(common, "icmp_ping", return_value="-"), patch.object(
                    common, "check_ssh", return_value="-"
                ), patch.object(common, "check_telnet", return_value="-"), patch.object(
                    mod, "sleep", side_effect=KeyboardInterrupt
                ):
                    mod.main()

    def test_routing_module(self):
        with isolated_cisco_env([routing_mod]) as (tmpdir, common, _):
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

            routes = {
                "10.0.0.0/24": {
                    "Cost": "-",
                    "AD": "-",
                    "Type": "connected",
                    "Next-hop": "-",
                    "Uptime": "-",
                    "Interface": "Gi0/1",
                    "VRF": "default",
                },
                "10.1.0.0/24": {
                    "Cost": "1",
                    "AD": "1",
                    "Type": "static",
                    "Next-hop": "10.0.0.2",
                    "Uptime": "-",
                    "Interface": "-",
                    "VRF": "default",
                },
                "10.2.0.0/24": {
                    "Cost": "20",
                    "AD": "110",
                    "Type": "OSPF-E2",
                    "Next-hop": "10.0.0.3",
                    "Uptime": "01:00",
                    "Interface": "Gi0/2",
                    "VRF": "default",
                },
                "10.3.0.0/24": {
                    "Cost": "0",
                    "AD": "20",
                    "Type": "BGP",
                    "Next-hop": "10.0.0.4",
                    "Uptime": "02:00",
                    "Interface": "-",
                    "VRF": "default",
                },
                "10.4.0.0/24": {
                    "Cost": "-",
                    "AD": "-",
                    "Type": "-",
                    "Next-hop": "-",
                    "Uptime": "-",
                    "Interface": "-",
                    "VRF": "default",
                },
            }

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", return_value="../../R1"
            ), patch.object(common, "query_route", return_value=(True, routes)):
                routing_mod.main()

            route_file = os.path.join(tmpdir, "baseline", "R1_10.0.0.1", "00-route_table.txt")
            self.assertTrue(os.path.isfile(route_file))
            with open(route_file, "r", encoding="utf-8") as fh:
                self.assertIn("10.0.0.0/24", fh.read())
            routing_mod.print_summary(None)

    def test_tech_support_module(self):
        with isolated_cisco_env([tech_mod]) as (tmpdir, common, _):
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

            with patch.object(common, "secure_ssh", side_effect=fake_ssh), patch.object(
                common, "get_hostname", side_effect=lambda ip, c: "../../SW1" if ip == "10.0.0.1" else ""
            ), patch.object(common, "send_command", return_value=("tech data — UTF8", True, "")):
                tech_mod.main()

            folder = os.path.join(tmpdir, "baseline", "SW1_10.0.0.1")
            zips = [f for f in os.listdir(folder) if f.endswith(".zip")]
            self.assertEqual(len(zips), 1)
            self.assertTrue(zips[0].startswith("tech_support_SW1_10.0.0.1_"))

    def test_summary_module(self):
        with isolated_cisco_env([sum_mod]) as (_, common, _):
            common.target_release = ["17.12.5"]
            common.device_ip = {
                "10.0.0.1": make_device_entry(
                    hostname="SW1",
                    baseline_before=True,
                    baseline_after=True,
                    installed="17.12.5",
                    activated="17.12.5",
                    confirmed=True,
                ),
                "10.0.0.2": make_device_entry(status=False, error="Timeout"),
            }
            sum_mod.summary(task="Install and Activate")


if __name__ == "__main__":
    unittest.main()
