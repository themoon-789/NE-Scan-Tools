# tests/test_cisco_deps_and_main.py
# -*- coding: utf-8 -*-
"""Mocked tests for extras/CiscoIOS_v0.6/utilities/deps.py and main.py."""

import builtins
import io
import sys
import types
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import MagicMock, patch

from tests.cisco_test_helpers import (
    ensure_cisco_path,
    isolated_cisco_env,
    load_cisco_main,
    make_device_entry,
)

ensure_cisco_path()
import utilities.deps as deps  # noqa: E402

cisco_main = load_cisco_main()


class TestCiscoDeps(unittest.TestCase):
    """Cover every function and method in utilities/deps.py."""

    def test_check_missing_and_format_message(self):
        self.assertEqual(deps.format_missing_dependencies_message([]), "")
        msg = deps.format_missing_dependencies_message(["paramiko", "rich"])
        self.assertIn("paramiko, rich", msg)
        self.assertIn(deps.REQUIREMENTS_PATH, msg)

        with patch("importlib.util.find_spec", return_value=None):
            missing = deps.check_missing_dependencies(("nonexistent_pkg_x",))
        self.assertEqual(missing, ["nonexistent_pkg_x"])

        fake_mod = types.ModuleType("stub_pkg")
        with patch.dict(sys.modules, {"stub_pkg": fake_mod}), patch(
            "importlib.util.find_spec", side_effect=ValueError("bad spec")
        ):
            missing_stub = deps.check_missing_dependencies(("stub_pkg", "absent_pkg"))
        self.assertEqual(missing_stub, ["absent_pkg"])

    def test_require_dependency_success_and_failures(self):
        fake_mod = types.ModuleType("fake_pkg")
        with patch("importlib.import_module", return_value=fake_mod):
            self.assertIs(deps.require_dependency("fake_pkg.sub"), fake_mod)

        with patch("importlib.import_module", side_effect=ImportError("no module")):
            with self.assertRaises(deps.MissingDependencyError) as ctx:
                deps.require_dependency("paramiko")
        self.assertIn("paramiko", str(ctx.exception))

        with patch("importlib.import_module", return_value=None):
            with self.assertRaises(deps.MissingDependencyError):
                deps.require_dependency("rich")

    def test_get_console_lazy_console_and_unwrap(self):
        created = []

        class StubRichConsole:
            def __init__(self, *args, **kwargs):
                self.args = args
                self.kwargs = kwargs
                created.append(self)

            def print(self, msg):
                return f"printed:{msg}"

        fake_rich_console = types.SimpleNamespace(Console=StubRichConsole)

        with patch("utilities.deps.require_dependency", return_value=fake_rich_console):
            con = deps.get_console(record=True)
            self.assertIsInstance(con, StubRichConsole)
            self.assertTrue(con.kwargs["record"])

            lazy = deps.LazyConsole(record=True)
            with self.assertRaises(AttributeError):
                _ = lazy._private
            self.assertEqual(lazy.print("hi"), "printed:hi")
            self.assertIs(deps.unwrap_console(lazy), created[-1])
            self.assertIs(deps.unwrap_console("plain"), "plain")

        with patch("importlib.import_module", side_effect=ImportError("no rich")):
            lazy_fail = deps.LazyConsole()
            with self.assertRaises(deps.MissingDependencyError):
                lazy_fail.unwrap()

    def test_resolve_symbol(self):
        sentinel = object()
        self.assertIs(deps.resolve_symbol(sentinel, "rich"), sentinel)

        fake_mod = types.SimpleNamespace(Table="FakeTableCls")
        with patch("utilities.deps.require_dependency", return_value=fake_mod):
            self.assertIs(deps.resolve_symbol(None, "rich.table"), fake_mod)
            self.assertEqual(deps.resolve_symbol(None, "rich.table", "Table"), "FakeTableCls")


class TestCiscoMain(unittest.TestCase):
    """Cover every function and class method in extras/CiscoIOS_v0.6/main.py."""

    def test_check_dependencies_true_and_false(self):
        with patch.object(cisco_main, "check_missing_dependencies", return_value=[]):
            self.assertTrue(cisco_main.check_dependencies())

        buf = io.StringIO()
        with patch.object(cisco_main, "check_missing_dependencies", return_value=["rich"]), redirect_stdout(buf):
            self.assertFalse(cisco_main.check_dependencies())
        self.assertIn("rich", buf.getvalue())

    def test_main_exits_when_dependencies_missing(self):
        with patch.object(cisco_main, "check_dependencies", return_value=False):
            with self.assertRaises(SystemExit) as ctx:
                cisco_main.main()
            self.assertEqual(ctx.exception.code, 1)

    def test_exception_classes_init(self):
        with isolated_cisco_env([cisco_main]) as (_, common, _):
            common.device_ip = {"1.1.1.1": make_device_entry(status=False, error="err")}
            cisco_main.ReturnMenu()
            self.assertTrue(common.device_ip["1.1.1.1"]["status"])

            sys_calls = []
            with patch.object(cisco_main, "system", side_effect=lambda cmd: sys_calls.append(cmd) or 0):
                cisco_main.HelpPrograms()
                cisco_main.NotAvailable()
                cisco_main.InformationPrograms()
            self.assertEqual(len(sys_calls), 3)

    def test_main_all_menu_categories_and_subpaths(self):
        with isolated_cisco_env([cisco_main]) as (_, common, _):
            with ExitStack() as stack:
                stack.enter_context(patch.object(cisco_main, "check_dependencies", return_value=True))
                stack.enter_context(patch.object(common, "get_header"))
                stack.enter_context(patch.object(common, "get_device_ip"))
                stack.enter_context(patch.object(common, "rprint"))
                stack.enter_context(patch.object(builtins, "input", return_value=""))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "main_menu",
                    side_effect=[
                        "About",
                        "Help (Guide Menus)",
                        "Devices",
                        "Configuration",
                        "Software Maintenance",
                        "File Utilities",
                        "Monitoring",
                        "Support Utilities",
                        "Setting",
                        "Quit",
                    ],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "devices_menu",
                    side_effect=["Display Software (Release, Bootvar, Mode, ROM, etc..)", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "configuration_menu",
                    side_effect=["Collect Baseline", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "software_menu",
                    side_effect=["Install", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "file_menu",
                    side_effect=["Upload file", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "monitoring_menu",
                    side_effect=["ICMP", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "support_menu",
                    side_effect=["Check Routing", "Return to main menu"],
                ))
                stack.enter_context(patch.object(
                    cisco_main.menu,
                    "setting_menu",
                    side_effect=["SSH confiure"],
                ))
                stack.enter_context(patch.object(common, "actionConfirm", return_value=True))
                m_dev = stack.enter_context(patch.object(cisco_main.task, "devices_execute"))
                m_cfg = stack.enter_context(patch.object(cisco_main.task, "configuration_execute"))
                m_sw = stack.enter_context(patch.object(cisco_main.task, "software_execute"))
                m_file = stack.enter_context(patch.object(cisco_main.task, "file_execute"))
                m_mon = stack.enter_context(patch.object(cisco_main.task, "monitoring_execute"))
                m_sup = stack.enter_context(patch.object(cisco_main.task, "support_execute"))
                cisco_main.main()

            m_dev.assert_called_once()
            m_cfg.assert_called_once()
            m_sw.assert_called_once()
            m_file.assert_called_once()
            m_mon.assert_called_once()
            m_sup.assert_called_once()

    def test_main_setting_threads_and_sub_quit_branches(self):
        with isolated_cisco_env([cisco_main]) as (_, common, _):
            with patch.object(cisco_main, "check_dependencies", return_value=True), patch.object(
                common, "get_header"
            ), patch.object(common, "rprint"), patch.object(
                cisco_main.menu,
                "main_menu",
                side_effect=["Setting", "Setting", "Devices"],
            ), patch.object(
                cisco_main.menu,
                "setting_menu",
                side_effect=["Sessions Number (Threads)", "Telnet confiure"],
            ), patch.object(
                cisco_main.menu,
                "devices_menu",
                side_effect=["Quit"],
            ), patch.object(
                builtins, "input", side_effect=["abc", "12", ""]
            ), patch.object(
                common, "actionConfirm", return_value=True
            ):
                cisco_main.main()
            self.assertEqual(common.sessions_limit, "12")

        # Also cover sub-menu Quit / confirm-exit branches across categories
        for menu_choice, sub_method in [
            ("Configuration", "configuration_menu"),
            ("Software Maintenance", "software_menu"),
            ("File Utilities", "file_menu"),
            ("Monitoring", "monitoring_menu"),
            ("Support Utilities", "support_menu"),
            ("Setting", "setting_menu"),
        ]:
            with isolated_cisco_env([cisco_main]) as (_, common, _):
                with patch.object(cisco_main, "check_dependencies", return_value=True), patch.object(
                    common, "rprint"
                ), patch.object(
                    cisco_main.menu, "main_menu", return_value=menu_choice
                ), patch.object(
                    cisco_main.menu, sub_method, return_value="Quit"
                ):
                    cisco_main.main()

        # Cover "Would you like to return to the menu" == False exit path
        for menu_choice, sub_method, exec_method in [
            ("Devices", "devices_menu", "devices_execute"),
            ("Configuration", "configuration_menu", "configuration_execute"),
            ("Software Maintenance", "software_menu", "software_execute"),
            ("File Utilities", "file_menu", "file_execute"),
            ("Monitoring", "monitoring_menu", "monitoring_execute"),
            ("Support Utilities", "support_menu", "support_execute"),
        ]:
            with isolated_cisco_env([cisco_main]) as (_, common, _):
                with patch.object(cisco_main, "check_dependencies", return_value=True), patch.object(
                    common, "get_device_ip"
                ), patch.object(common, "rprint"), patch.object(
                    cisco_main.menu, "main_menu", return_value=menu_choice
                ), patch.object(
                    cisco_main.menu, sub_method, return_value="TaskX"
                ), patch.object(
                    common, "actionConfirm", side_effect=[False, False]
                ), patch.object(
                    cisco_main.task, exec_method
                ):
                    cisco_main.main()

        # Cover Setting -> Sessions Number KeyboardInterrupt -> ReturnMenu
        with isolated_cisco_env([cisco_main]) as (_, common, _):
            with patch.object(cisco_main, "check_dependencies", return_value=True), patch.object(
                common, "rprint"
            ), patch.object(
                cisco_main.menu, "main_menu", side_effect=["Setting", "Quit"]
            ), patch.object(
                cisco_main.menu, "setting_menu", side_effect=["Sessions Number (Threads)", "Return to main menu"]
            ), patch.object(
                builtins, "input", side_effect=KeyboardInterrupt
            ):
                cisco_main.main()


if __name__ == "__main__":
    unittest.main()
