# tests/test_cisco_menu_and_tasks.py
# -*- coding: utf-8 -*-
"""Mocked tests covering 100% of functions/menu.py and functions/execute_task.py."""

import unittest
from unittest.mock import patch

from tests.cisco_test_helpers import (
    FakeQuestionary,
    ensure_cisco_path,
    isolated_cisco_env,
)

ensure_cisco_path()
import utilities.deps as deps  # noqa: E402
import functions.menu as menu_mod  # noqa: E402
import functions.execute_task as exec_mod  # noqa: E402


class TestCiscoMenu(unittest.TestCase):
    """Cover all 8 static methods in functions/menu.py."""

    def test_all_menus_return_selected_choice(self):
        answers = [
            "Devices",
            "Display Software (Release, Bootvar, Mode, ROM, etc..)",
            "Collect Baseline",
            "Install",
            "Upload file",
            "ICMP",
            "Check Routing",
            "Sessions Number (Threads)",
        ]
        fake_q = FakeQuestionary(answers)
        with isolated_cisco_env([menu_mod]) as (_, common, _):
            with patch.object(menu_mod, "questionary", fake_q), patch.object(common, "get_header"):
                self.assertEqual(menu_mod.Menu.main_menu(), "Devices")
                self.assertEqual(menu_mod.Menu.devices_menu(), answers[1])
                self.assertEqual(menu_mod.Menu.configuration_menu(), answers[2])
                self.assertEqual(menu_mod.Menu.software_menu(), answers[3])
                self.assertEqual(menu_mod.Menu.file_menu(), answers[4])
                self.assertEqual(menu_mod.Menu.monitoring_menu(), answers[5])
                self.assertEqual(menu_mod.Menu.support_menu(), answers[6])
                self.assertEqual(menu_mod.Menu.setting_menu(), answers[7])

    def test_menu_missing_questionary_raises_missing_dependency(self):
        with isolated_cisco_env([menu_mod]):
            with patch.object(menu_mod, "questionary", None), patch(
                "utilities.deps.require_dependency",
                side_effect=deps.MissingDependencyError("questionary missing"),
            ):
                with self.assertRaises(deps.MissingDependencyError):
                    menu_mod.Menu.main_menu()


class TestCiscoExecuteTask(unittest.TestCase):
    """Cover all 7 static dispatch methods and branches in functions/execute_task.py."""

    def test_devices_execute_all_tasks(self):
        with isolated_cisco_env([exec_mod]) as (_, common, _):
            with patch.object(common, "initialize", return_value=True), patch(
                "functions.show_current_version.current_version"
            ) as m_ver, patch(
                "functions.show_license_usage.license_usage"
            ) as m_lic, patch(
                "functions.show_inventory.inventory"
            ) as m_inv, patch(
                "functions.check_device_storage.check_storage_info"
            ) as m_sto, patch(
                "functions.check_image_file.check_image_file"
            ) as m_img:
                exec_mod.Task.devices_execute("Display Software (Release, Bootvar, Mode, ROM, etc..)")
                exec_mod.Task.devices_execute("Display License (UDI, Type, Level, Status, etc..)")
                exec_mod.Task.devices_execute("Display Stack and Inventory (PID, Serial)")
                exec_mod.Task.devices_execute("Display Storage (Total, Used and Free)")
                exec_mod.Task.devices_execute("Display image files in flash:")

                m_ver.assert_called_once()
                m_lic.assert_called_once()
                m_inv.assert_called_once()
                m_sto.assert_called_once()
                m_img.assert_called_once()

    def test_configuration_execute_all_tasks(self):
        with isolated_cisco_env([exec_mod]) as (_, common, _):
            with patch.object(exec_mod, "system"), patch.object(
                common, "get_baseline_commands"
            ), patch.object(common, "actionConfirm", return_value=True), patch.object(
                common, "initialize", return_value=True
            ), patch(
                "functions.baseline.collect_baseline"
            ) as m_base, patch(
                "functions.check_acl_snmp.check_acl_snmp"
            ) as m_acl, patch(
                "functions.config.deploy"
            ) as m_dep, patch(
                "functions.reset_interfaces.reset_interfaces"
            ) as m_rst, patch(
                "functions.reload.reload_device"
            ) as m_rel:
                exec_mod.Task.configuration_execute("Collect Baseline")
                exec_mod.Task.configuration_execute("Export Configuration")
                exec_mod.Task.configuration_execute("Display ACL and Community Configuration")
                exec_mod.Task.configuration_execute("Deploy")
                exec_mod.Task.configuration_execute("Reset Interfaces")
                exec_mod.Task.configuration_execute("Reload")

                self.assertEqual(m_base.call_count, 2)
                m_acl.assert_called_once()
                m_dep.assert_called_once()
                m_rst.assert_called_once()
                m_rel.assert_called_once()

    def test_software_execute_all_tasks(self):
        with isolated_cisco_env([exec_mod]) as (_, common, _):
            with patch.object(common, "initialize", return_value=True), patch(
                "functions.software_install.install_image"
            ) as m_inst, patch(
                "functions.software_activate.activate"
            ) as m_act, patch(
                "functions.software_upgrade_confirm.upgrade_confirm"
            ) as m_conf, patch(
                "functions.clean_unused_software.remove_install"
            ) as m_clean:
                exec_mod.Task.software_execute("Install & Activate")
                exec_mod.Task.software_execute("Install")
                exec_mod.Task.software_execute("Set default-image")
                exec_mod.Task.software_execute("Activate")
                exec_mod.Task.software_execute("Commit (upgrade-confirm)")
                exec_mod.Task.software_execute("Remove unused software")

                self.assertEqual(m_inst.call_count, 2)
                m_act.assert_called_once()
                m_conf.assert_called_once()
                m_clean.assert_called_once()

    def test_file_monitoring_support_setting_execute(self):
        with isolated_cisco_env([exec_mod]) as (_, common, _):
            with patch.object(common, "initialize", return_value=True), patch(
                "functions.upload_file.upload"
            ) as m_up, patch(
                "functions.md5_check.md5_verify"
            ) as m_md5, patch(
                "functions.monitor_ping.monitor_ping"
            ) as m_ping, patch(
                "functions.monitor_ssh.monitor_ssh"
            ) as m_ssh, patch(
                "functions.monitor_telnet.monitor_telnet"
            ) as m_tel, patch(
                "functions.monitoring.monitor"
            ) as m_mon, patch(
                "functions.routing.get_route"
            ) as m_route, patch(
                "functions.tech_support.collect_tech_support"
            ) as m_tech:
                exec_mod.Task.file_execute("Upload file")
                exec_mod.Task.file_execute("Upload new image")
                exec_mod.Task.file_execute("Delete file")
                exec_mod.Task.file_execute("Check MD5")
                exec_mod.Task.file_execute("Check MD5 new image")

                exec_mod.Task.monitoring_execute("ICMP")
                exec_mod.Task.monitoring_execute("SSH")
                exec_mod.Task.monitoring_execute("Telnet")
                exec_mod.Task.monitoring_execute("All Checking")

                exec_mod.Task.support_execute("Check spanning-tree")
                exec_mod.Task.support_execute("Check Routing")
                exec_mod.Task.support_execute("Check Top3 processes CPU (Interval)")
                exec_mod.Task.support_execute("Check BUM interface (Interval)")
                exec_mod.Task.support_execute("Generate Tech-Support")

                exec_mod.Task.setting_execute("Sessions Number (Threads)")
                exec_mod.Task.setting_execute("SSH confiure")
                exec_mod.Task.setting_execute("Telnet configure")

                self.assertEqual(m_up.call_count, 2)
                self.assertEqual(m_md5.call_count, 2)
                m_ping.assert_called_once_with(task="AlwaysOn")
                m_ssh.assert_called_once_with(task="AlwaysOn")
                m_tel.assert_called_once_with(task="AlwaysOn")
                m_mon.assert_called_once_with(task="AlwaysOn")
                m_route.assert_called_once()
                m_tech.assert_called_once()


if __name__ == "__main__":
    unittest.main()
