# functions/menu.py
# -*- coding: utf-8 -*-

from os import path, sys

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
if parentdir not in sys.path:
    sys.path.insert(0, parentdir)

from utilities.deps import resolve_symbol
import utilities.tools as tools

try:
    import questionary
except ImportError:
    questionary = None

shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

class Menu: 
    
    @staticmethod # ============================================================ Main Menu ============================================================
    def main_menu():
        q = resolve_symbol(questionary, "questionary")

        shareCommon.get_header("title")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("Devices", shortcut_key="1"),
                                                q.Choice("Configuration", shortcut_key="2"),
                                                q.Choice("Software Maintenance", shortcut_key="3"),
                                                q.Choice("File Utilities", shortcut_key="4"),
                                                q.Choice("Monitoring", shortcut_key="5"),
                                                q.Choice("Support Utilities", shortcut_key="6"),
                                                q.Choice("Setting", shortcut_key="7"),
                                                q.Choice("About", shortcut_key="a"),
                                                q.Choice("Help (Guide Menus)", shortcut_key="h"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹"
        ).ask()
        return choice

    
    @staticmethod # ============================================================ Devices Menu ============================================================
    def devices_menu():
        q = resolve_symbol(questionary, "questionary")
        
        shareCommon.get_header("devices")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                #q.Choice("List Device Information", shortcut_key="1"),
                                                q.Choice("Display Software (Release, Bootvar, Mode, ROM, etc..)", shortcut_key="1"),
                                                q.Choice("Display License (UDI, Type, Level, Status, etc..)", shortcut_key="2"),
                                                q.Choice("Display Stack and Inventory (PID, Serial)", shortcut_key="3"),
                                                q.Choice("Display Storage (Total, Used and Free)", shortcut_key="4"),
                                                q.Choice("Display image files in flash:", shortcut_key="5"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice
    
    @staticmethod # ============================================================ Configuration Menu ============================================================
    def configuration_menu():
        q = resolve_symbol(questionary, "questionary")
        
        shareCommon.get_header("configuration")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                #q.Choice("List Device Information", shortcut_key="1"),
                                                q.Choice("Collect Baseline", shortcut_key="1"),
                                                q.Choice("Export Configuration", shortcut_key="2"),
                                                q.Choice("Display ACL and Community Configuration", shortcut_key="3"),
                                                q.Choice("Deploy", shortcut_key="4"),
                                                q.Choice("Reset Interfaces", shortcut_key="5"),
                                                q.Choice("Reload", shortcut_key="6"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice
    
    @staticmethod # ============================================================ Software Menu ============================================================
    def software_menu():
        q = resolve_symbol(questionary, "questionary")
        
        shareCommon.get_header("software")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("Install & Activate", shortcut_key="1"),
                                                q.Choice("Install", shortcut_key="2"),
                                                #q.Choice("Set default-image", shortcut_key="3"),
                                                q.Choice("Activate", shortcut_key="3"),
                                                q.Choice("Commit (upgrade-confirm)", shortcut_key="4"),
                                                q.Choice("Remove unused software", shortcut_key="5"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice
    
    @staticmethod # ============================================================ File Menu ============================================================
    def file_menu():
        q = resolve_symbol(questionary, "questionary")
        
        shareCommon.get_header("tool")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("Upload file", shortcut_key="1"),
                                                q.Choice("Upload new image", shortcut_key="2"),
                                                q.Choice("Delete file", shortcut_key="3"),
                                                q.Choice("Check MD5", shortcut_key="4"),
                                                q.Choice("Check MD5 new image", shortcut_key="5"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice

    @staticmethod # ============================================================ Monitorig Menu ============================================================
    def monitoring_menu():
        q = resolve_symbol(questionary, "questionary")

        shareCommon.get_header("monitor")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("ICMP", shortcut_key="1"),
                                                q.Choice("SSH", shortcut_key="2"),
                                                q.Choice("Telnet", shortcut_key="3"),
                                                q.Choice("All Checking", shortcut_key="4"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice


    @staticmethod # ============================================================ Support Menu ============================================================
    def support_menu():
        q = resolve_symbol(questionary, "questionary")

        shareCommon.get_header("support")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("Check spanning-tree", shortcut_key="1"),
                                                q.Choice("Check Routing", shortcut_key="2"),
                                                q.Choice("Check Top3 processes CPU (Interval)", shortcut_key="3"),
                                                q.Choice("Check BUM interface (Interval)", shortcut_key="4"),
                                                q.Choice("Generate Tech-Support", shortcut_key="5"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice
        
    @staticmethod # ============================================================ Admin Menu ============================================================
    def setting_menu():
        q = resolve_symbol(questionary, "questionary")

        shareCommon.get_header("setting")
        choice = q.select(
            "Select your function:",
                                    choices=[
                                                q.Choice("Sessions Number (Threads)", shortcut_key="1"),
                                                q.Choice("SSH confiure", shortcut_key="2"),
                                                q.Choice("Telnet configure", shortcut_key="3"),
                                                q.Choice("Return to main menu", shortcut_key="r"),
                                                q.Choice("Quit", shortcut_key="q"),
                                    ],
            qmark="",
            use_shortcuts=True,
            pointer="🔹",
        ).ask()

        return choice
