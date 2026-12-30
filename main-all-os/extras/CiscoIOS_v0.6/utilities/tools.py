# utilities/tools.py
# -*- coding: utf-8 -*-

import builtins
import os
from os import path
import re
import math
import json
import shutil
import sys
from time import sleep
import socket
from datetime import datetime
import logging

_BASE_DIR = path.dirname(path.dirname(path.realpath(__file__)))
if _BASE_DIR not in sys.path:
    sys.path.insert(0, _BASE_DIR)

from utilities.deps import LazyConsole, require_dependency, resolve_symbol

try:
    from ping3 import ping
except ImportError:
    ping = None

try:
    from pytimedinput import timedInput
except ImportError:
    timedInput = None

try:
    import paramiko as _paramiko
    from paramiko import SSHClient, AutoAddPolicy, SSHException, AuthenticationException
    RejectPolicy = getattr(_paramiko, "RejectPolicy", None)
    WarningPolicy = getattr(_paramiko, "WarningPolicy", None)
except ImportError:
    SSHClient = None
    AutoAddPolicy = None
    RejectPolicy = None
    WarningPolicy = None

    class SSHException(Exception):
        pass

    class AuthenticationException(SSHException):
        pass

try:
    from rich.console import Console
    from rich.table import Table
    from rich import print
    from rich.text import Text
except ImportError:
    Console = None
    Table = None
    print = builtins.print
    Text = None

logging.getLogger("paramiko").setLevel(logging.CRITICAL)

console = LazyConsole()

class Common:
# ---------------------
# Comment: Common for general share
# ---------------------
    def __init__(self):
        # Determine current between function and main
        self.co_work = False
        # Determine current and parent directory paths
        self.currentdir = path.dirname(path.realpath(__file__))
        self.parentdir = path.dirname(self.currentdir)
        # Login credentials
        self.username = ""
        self.password = ""
        self.enable = ""
        # OS-specific settings
        self.os_type = ""  
        self.os_slash = "" 
        self.clear_screen = ""
        self.device_ip = {}
        # Result destination folder name path
        self.baseline_dir = ""
        self.session_log_dir = ""
        # Deploy commands
        self.deploy_commands = []
        # Prefix result file.
        self.file_version = 0
        # SSH connection parameters
        self.ssh_port = 22  # Default SSH port
        self.look_for_keys = False
        self.allow_agent = False
        self.ssh_timeout = 10  # Seconds
        self.strict_host_key = True
        self.sessions_limit = ""  # Number of concurrent SSH sessions
        # Telnet connection parameters
        self.telnet_port = 23  # Default SSH port
        self.telnet_timeout = 10  # Seconds
        self.telnet_enable = False
        # Authentication bypass flag (one-time check)
        self.bypass_authen = False  
        # FTP connection parameters
        self.ftp_user = ""
        self.ftp_pass = ""
        self.ftp_server = ""
        self.ftp_port = 21  # Default FTP port
        # For global notify reload
        self.reload_flag = False
        # Common commands
        self.cli_ter_length = "terminal length 0"
        self.cli_ter_width = "terminal width 200"
        # List of device 'show' commands
        self.show_commands = []      
        # Operational data
        self.image_info_inventory = ""
        
        self.target_release = []
        # Message
        self.highlight_green = ["Active"]
        self.highlight_yellow = ["Standby"]
        self.highlight_blue = []
        self.error_msg = {
                                "error",
                                "fail",
                                "invalid",
                                "not support",
                                "unsupport", 
                                "timeout", 
                                "time out", 
                                "not found", 
                                "cannot", 
                                "🚫", 
                                "failed"
                        }
        self.yellow_msg = {
                                "▇▇▇▇ None. ▇▇▇▇",
                                "▇▇▇ Unknown ▇▇▇",
                                "▇▇ unsupport ▇▇"
                              }
        self.blue_msg = {
                                "▇▇▇ Passed. ▇▇▇",
                                "▇▇▇ Skipped ▇▇▇",
                                "▇ skip ▇"
                              }
        self.red_msg = {
                                "▇▇▇ Failed. ▇▇▇",
                                "▇▇▇▇ Error ▇▇▇▇",
                                "▇ Incompleted ▇",
                                "▇▇▇ Timeout ▇▇▇"
                              }      
        self.green_msg = {
                                "▇▇▇▇ Done. ▇▇▇▇",
                                "▇▇▇ Correct ▇▇▇",
                                "▇▇ Completed ▇▇"
                              }
        
    def check_os(self):
        # ---------------------------------------------------------------
        # Set platform-specific values based on the operating system name
        # 'posix' (Linux/macOS) or 'nt' (Windows)
        # ---------------------------------------------------------------
        
        self.os_type = os.name
        
        if self.os_type == "posix":# For Linux/macOS systems
            self.clear_screen = "clear"
            self.os_slash = "/"

        elif self.os_type == "nt":# For Windows systems
            self.clear_screen = "cls"
            self.os_slash = "\\"

        else:# Unknown or unsupported OS
            print("Cannot determine OS.")
            exit(1)
            
    def get_header(self, task):
        text_cls = resolve_symbol(Text, "rich.text", "Text")
        task_tag = f"[{task}]"
        path = os.path.join(self.parentdir, "information", "headers.txt")
    
        with open(path, mode="r", encoding="utf-8") as fh:   # <-- force UTF-8
            reading = False
            for line in fh:
                line = line.rstrip("\n")
    
                if task_tag in line:
                    reading = True
                elif "[end]" in line:
                    reading = False
                elif reading:
                    print(text_cls(line))
            print()

    def rprint(self, segments, newline=True):
        """
        Print styled text using rich.Text and Console.

        :param segments: List of tuples (text, style) — e.g., [("Run", "green"), (" again", "")]
        :param newline: If False, will not add newline at the end (like end="")
        """
        text_cls = resolve_symbol(Text, "rich.text", "Text")
        msg = text_cls()
        for text, style in segments:
            msg.append(text, style=style or "")
        console.print(msg, end="\n" if newline else "")
    
    def get_device_ip(self, printout=True, flush=False):
        if not self.device_ip or flush:
            file_path = f"{self.parentdir}{self.os_slash}resources{self.os_slash}devices_ip.txt"
            try:
                with open(file_path, 'r') as ip_file:
                    for ip in ip_file:
                        ip = ip.strip()
                        if re.match(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ip) and not any(x in ip for x in ["!", "#"]):
                            
                            self.device_ip[ip] = {
                                "hostname": "",  
                                "target_version": "", 
                                "mode": "",
                                "status": True,
                                "vty": "ssh",
                                "error": "",
                                "pid": "",
                                "serial": "",
                                "storage_name": "",
                                "properties": {
                                                "stack_switch": False,
                                                "switch_number": {},
                                                "interfaces": {},
                                                "vlans": {}
                                              },
                                "progress": {
                                            "on_progress": True,
                                            "last_execution": "",
                                            "baseline_before": False,
                                            "baseline_after": False,
                                            "software": {
                                                            "remove": "",
                                                            "installed": "",
                                                            "activated": "",
                                                            "confirmed": False 
                                                        }
                                        }
                            }
                            
            except FileNotFoundError:
                self.rprint([("\nCannot open file: ", "")], newline=False)
                self.rprint([(f"{file_path} ", "italic")], newline=False)
                self.rprint([("(file not found).", "italic red")], newline=True)
                exit(1)
        
            except PermissionError:
                self.rprint([("\nPermission denied to read the file.", "italic red")], newline=False)
                exit(1)
        
            except UnicodeDecodeError:
                self.rprint([("\nFailed to decode the file. Please check file encoding.", "italic red")], newline=False)
                exit(1)
        
            except Exception as e:
                self.rprint([(f"\nUnexpected error: {e}", "italic red")], newline=False)
                exit(1)
                
        #device_inventory = build_device_dict_from_file(file_path)
        #pprint(self.device_ip)
        if printout:
            table_cls = resolve_symbol(Table, "rich.table", "Table")
            console_cls = resolve_symbol(Console, "rich.console", "Console")
            print("\nPlease check and confirm the IP address.\n")
            ip_count = len(self.device_ip)
            group_size = 5
            num_columns = math.ceil(ip_count / group_size)
            table = table_cls(
                #title="\nIP Address",
                title="",
                show_lines=True,
                #header_style="bold",
                expand=False
            )
            # Add column headers: Group 1, Group 2, ...
            for i in range(num_columns):
                table.add_column(f"Group {i + 1}", justify="center")
            # Slice IPs into column-wise groups
            ip_list = list(self.device_ip.keys())
            columns_data = [ip_list[i * group_size:(i + 1) * group_size] for i in range(num_columns)]
            #columns_data = [self.device_ip[i * group_size:(i + 1) * group_size] for i in range(num_columns)]
            
            # Normalize column lengths
            try:
                max_rows = max(len(col) for col in columns_data)
            except Exception as e:
                if "argument is empty" in str(e):
                    self.rprint([(f"Error: Emtry ip address assign.", "italic red")], newline=True)
                else:
                    self.rprint([(f"Unexpected error: {e}", "italic red")], newline=True)
                exit(1)
                
            for col in columns_data:
                while len(col) < max_rows:
                    col.append("")
            # Add each row to the table
            for row_index in range(max_rows):
                row = [columns_data[col_index][row_index] for col_index in range(num_columns)]
                table.add_row(*row)
            console = console_cls()
            print(table)
            print(f"\nTotal IP addresses: {ip_count}\n")

    def is_valid_ip_format(self, ip_string):
        """
        Validate format before expanding.
        Allowed:
          - Single IP: 192.168.1.1
          - Short range: 192.168.1.1-5
          - Full range: 192.168.1.1-192.168.1.10
          - Multiple separated with ;
        """
        # Split by ; for multiple entries
        parts = ip_string.split(";")

        ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

        for part in parts:
            part = part.strip()
            if not part:
                continue

            if "-" in part:
                start, end = part.split("-", 1)
                start, end = start.strip(), end.strip()

                # short range: 192.168.1.1-5
                if re.match(ip_pattern, start) and end.isdigit():
                    last_octet = int(start.split(".")[-1])
                    if 0 <= last_octet <= 255 and 0 <= int(end) <= 255:
                        continue
                    else:
                        return False

                # full range: 192.168.1.1-192.168.1.10
                if re.match(ip_pattern, start) and re.match(ip_pattern, end):
                    if all(0 <= int(x) <= 255 for x in start.split(".")) and \
                       all(0 <= int(x) <= 255 for x in end.split(".")):
                        continue
                    else:
                        return False

                return False
            else:
                # single IP
                if not re.match(ip_pattern, part):
                    return False
                if not all(0 <= int(x) <= 255 for x in part.split(".")):
                    return False

        return True

    def expand_ip_list(self, ip_string):
        """
        Expand a string of IPs/ranges into a list of individual IP addresses.
        Supports formats:
          - Single: 192.168.1.1
          - Range short: 192.168.1.1-5
          - Range full: 192.168.1.1-192.168.1.10
          - Multiple: 192.168.1.1-3;192.168.1.5
        """
        result = []
        parts = ip_string.split(";")

        for part in parts:
            part = part.strip()
            if not part:
                continue

            if "-" in part:
                start, end = part.split("-")

                # --- Case 1: short form (last octet only, e.g. 192.168.1.1-5)
                if "." not in end:
                    base_split = start.strip().split(".")
                    prefix = ".".join(base_split[:-1])
                    start_octet = int(base_split[-1])
                    end_octet = int(end.strip())
                    for i in range(start_octet, end_octet + 1):
                        result.append(f"{prefix}.{i}")

                # --- Case 2: full IP (e.g. 192.168.1.1-192.168.1.10)
                else:
                    start_split = [int(x) for x in start.strip().split(".")]
                    end_split = [int(x) for x in end.strip().split(".")]
                    # assume same first 3 octets
                    prefix = ".".join(map(str, start_split[:3]))
                    for i in range(start_split[3], end_split[3] + 1):
                        result.append(f"{prefix}.{i}")
            else:
                # Single IP
                result.append(part.strip())

        return result

    def expand_interface_list(self, interface_str):
        """
        Expand Cisco-style interface ranges into a list.
        Examples:
          Gi0/1 -> ["Gi0/1"]
          Gi0/0/1-3 -> ["Gi0/0/1", "Gi0/0/2", "Gi0/0/3"]
          Fa0 -> ["Fa0"]
          Gi0/1-2;Te1/0/5 -> ["Gi0/1", "Gi0/2", "Te1/0/5"]
        """
        interfaces = []
        parts = interface_str.split(";")  # multiple groups with ;

        for part in parts:
            part = part.strip()
            # Match: Prefix + digits + optional ranges
            # Example: Gi0/1-3, Fa0, Te1/0/1
            match = re.match(r"^([A-Za-z]+\d+(?:/\d+)*?/)?(\d+)(?:-(\d+))?$", part)
            if match:
                base = match.group(1) or ""     # prefix + optional sublevels
                start = int(match.group(2))     # starting number
                end = match.group(3)

                if end:
                    end = int(end)
                    for i in range(start, end + 1):
                        interfaces.append(f"{base}{i}")
                else:
                    interfaces.append(f"{base}{start}")
            else:
                # fallback: just add raw string if no match
                interfaces.append(part)

        return interfaces

    def actionConfirm(self, text, waiting_time=30):
        timed_input_fn = resolve_symbol(timedInput, "pytimedinput", "timedInput")
        while True:
            confirm, timedOut = timed_input_fn(f"{text} [y/n]: ", timeout=(waiting_time*60))
            if timedOut:
                
                self.rprint([("Timed out when waiting for input.", "italic red")], newline=True)
                self.remove_pycache_dirs(self.parentdir)
                exit()

            confirm = confirm.strip().lower()  # Standardize input to lowercase for comparison
            if confirm in ["n", "no"]:
                return False
            elif confirm in ["y", "yes"]:
                return True
            
    def remove_pycache_dirs(self, root_dir="."):
        for dirpath, dirnames, filenames in os.walk(root_dir):
            if "__pycache__" in dirnames:
                full_path = os.path.join(dirpath, "__pycache__")
                shutil.rmtree(full_path, ignore_errors=True)

    def resolve_writable_base(self, base_dir=None):
        """คืนค่าโฟลเดอร์ฐานที่เขียนได้สำหรับเก็บ baseline และ session logs (รองรับ bundle read-only / NE_SCAN_HOME)"""
        candidate = base_dir or self.parentdir
        custom_home = os.environ.get("NE_SCAN_HOME", "").strip()
        if custom_home:
            return os.path.join(os.path.abspath(custom_home), "data", "cisco_ios")
        if not getattr(sys, "frozen", False) and candidate and os.access(candidate, os.W_OK):
            return candidate
        try:
            import ne_paths

            return os.path.join(ne_paths.DATA_DIR, "cisco_ios")
        except Exception:
            return os.path.join(os.path.expanduser("~"), "Documents", "NE_Scan", "data", "cisco_ios")

    def get_baseline_commands(self, printout=True):
        ignoreCommands = [
            "rm ", "remove ", "-rf ", "delete ", "del ", "mv ", "move ", "cut "#, "chmod ", "curl ", "python ", "passwd ", "debug"
        ]

        # Load commands from file if not already loaded
        if not self.show_commands:
            file_path = f"{self.parentdir}{self.os_slash}resources{self.os_slash}baseline_commands.txt"
            try:
                with open(file_path, 'r') as show_commands:
                    for command in show_commands:
                        command = command.strip()  # Remove leading/trailing whitespace
                        if command and not any(x in command for x in ["!", "#"]) and not command.startswith("re"):
                            self.show_commands.append(command)
                                 
            except FileNotFoundError:
                self.rprint([("\nCannot open file: ", "")], newline=False)
                self.rprint([(f"{file_path} ", "italic")], newline=False)
                self.rprint([("(file not found).", "italic red")], newline=True)
                exit(1)
        
            except PermissionError:
                self.rprint([("\nPermission denied to read the file.", "italic red")], newline=False)
                exit(1)
        
            except UnicodeDecodeError:
                self.rprint([("\nFailed to decode the file. Please check file encoding.", "italic red")], newline=False)
                exit(1)
        
            except Exception as e:
                self.rprint([(f"\nUnexpected error: {e}", "italic red")], newline=False)
                exit(1)

        # Print show commands if requested
        if printout:
            footline = "-"
            #title = "\n" + "-" * 30 + "\n          Show Commands\n" + "-" * 30 + "\n"
            title = f"\n {'-' * 31}\n{' ' * 10} Show Commands\n {'-' * 31}\n"
            
            if len(self.show_commands) > 30:
                title = f"\n {'-' * 89}\n{' ' * 37} Show Commands\n {'-' * 89}\n"
                half = (len(self.show_commands) + 1) // 2
                #full = len(self.show_commands) + 1
                col1 = self.show_commands[:half]
                col2 = self.show_commands[half:]
                print (title)
                # Pad the shorter column for zip_longest
                from itertools import zip_longest
                for a, b in zip_longest(col1, col2, fillvalue=""):
                    self.rprint([(f" {a:<45} {b}", "italic")], newline=True)
            
            else    :
                print (title)
                for item in self.show_commands:

                    self.rprint([(f" {item}", "italic")], newline=True)
            
            print (f"\n{footline*31}" if len(self.show_commands) <= 30 else f"\n{footline*89}")

    def load_deploy_command(self):
        
        file_path = f"{self.parentdir}{self.os_slash}resources{self.os_slash}deploy_commands.txt"
        try:
            with open(file_path, 'r') as deploy_commands:
                for command in deploy_commands:
                    command = command.strip()  # Remove leading/trailing whitespace
                    if command and not any(x in command for x in ["!", "#"]) and not command.startswith("re"):
                        self.deploy_commands.append(command)
        except FileNotFoundError:
            self.rprint([("\nCannot open file: ", "italic red")], newline=False)
            self.rprint([(f"{file_path} ", "italic")], newline=False)
            self.rprint([("(file not found).", "italic red")], newline=True)
            exit(1)
        except PermissionError:
            self.rprint([("\nPermission denied to read the file.", "italic red")], newline=False)
            exit(1)
        except UnicodeDecodeError:
            self.rprint([("\nFailed to decode the file. Please check file encoding.", "italic red")], newline=False)
            exit(1)
        except Exception as e:
            self.rprint([(f"\nUnexpected error: {e}", "italic red")], newline=False)
            exit(1)

    def initialize(self):
        load_list_msg = [
            "Loading credential",
            "Loading SSH configure",
            #"Loading operation commands",
            "Loading result path",
            "Loading session multithreads configure",
            "Credential checking"
        ]
        # Store function references (not executed yet)
        load_list_task = [
            self.load_credential,
            self.load_ssh,
            #shared_instanace_ios.load_operation_command,
            self.load_result_path,
            self.load_session,
            self.authen_check
        ]
        status_check = True
        print("")
        for index_task, task_load in enumerate(load_list_msg):
            self.rprint([(f"↳ {task_load}", "italic dim")], newline=False)
            self.delay_progress()
            # Now execute the corresponding function
            status_check, msg = load_list_task[index_task]()
            if status_check:
                sleep(0.02)
            else:
                self.rprint([("failed.", "italic red")], newline=False)
                self.rprint([(f"\n ↳ {msg}", "italic red")], newline=True)
                break

        if not status_check:
            self.remove_pycache_dirs(self.parentdir) and exit(1) 
        else: return status_check

    def delay_progress(self, dim=True, color=""):
        
        style = "italic dim" if dim else f"italic {color}"
        
        sleep(0.02)
        self.rprint([(".", style)], newline=False)
        sleep(0.02)
        self.rprint([(".", style)], newline=False) 
        sleep(0.02)
        self.rprint([(".", style)], newline=False)
        sleep(0.02)

    def load_credential(self):
        # Load credentials from JSON file if username is not already set
        msg = ""
        if not self.username:
            file_path = f"{self.parentdir}{self.os_slash}information{self.os_slash}credential.json"
            try:
                # Open and read the JSON file
                with open(file_path, 'r') as credential_file:
                    data = json.load(credential_file)
                    credential = data.get("credential", {})
                    self.username = credential.get("Username")
                    self.password = credential.get("Password")
                    #enable = data.get("enable", {})
                    self.enable = data.get("enable")
                    self.rprint([("[", "dim")], newline=False)
                    self.rprint([("OK", "italic green")], newline=False)
                    self.rprint([("]", "dim")], newline=True)
                    return True, msg

            except FileNotFoundError:
                msg = f"Cannot open file: {file_path} (file not found)."
                return False, msg
            except PermissionError:
                msg = f"Permission denied to read the file."
                return False, msg
            except UnicodeDecodeError:
                msg = f"Failed to decode the file. Please check file encoding."
                return False, msg
            except Exception as e:
                msg = f"Unexpected error: {e}"
                return False, msg
        else:
            self.rprint([("[", "dim")], newline=False)
            self.rprint([("skipped", "italic yellow")], newline=False)
            self.rprint([("]", "dim")], newline=True)
            return True, msg

    def load_ssh(self):
        # Enable SSH mode
        msg = ""
        if not self.sessions_limit:
            file_path = f"{self.parentdir}{self.os_slash}config{self.os_slash}configSSH.json"
            try:
                # Open and read the JSON file
                with open(file_path, 'r') as session_config_file:
                    data = json.load(session_config_file)
                    self.ssh_port = data["ssh_port"]
                    self.look_for_keys = data["look_for_keys"]
                    self.allow_agent = data["allow_agent"]
                    self.ssh_timeout = data["timeout"]
                    self.strict_host_key = bool(data.get("strict_host_key", self.strict_host_key))
                    self.rprint([("[", "dim")], newline=False)
                    self.rprint([("OK", "italic green")], newline=False)
                    self.rprint([("]", "dim")], newline=True)
                    return True, msg
                
            except FileNotFoundError:
                msg = f"Cannot open file: {file_path} (file not found)."
                return False, msg
            except PermissionError:
                msg = f"Permission denied to read the file."
                return False, msg
            except UnicodeDecodeError:
                msg = f"Failed to decode the file. Please check file encoding."
                return False, msg
            except Exception as e:
                msg = f"Unexpected error: {e}"
                return False, msg
        else:
            self.rprint([("[", "dim")], newline=False)
            self.rprint([("skipped", "italic yellow")], newline=False)
            self.rprint([("]", "dim")], newline=True)
            return True, msg
        
    def load_result_path(self):
        # Only load sessions if they haven't been loaded yet
        msg = ""
        if not self.baseline_dir:
            file_path = f"{self.parentdir}{self.os_slash}config{self.os_slash}resultPATH.json"
            try:
                # Open and read the JSON file
                with open(file_path, 'r') as commands:
                    data = json.load(commands)
                    self.baseline_dir = data.get("Baseline")
                    self.session_log_dir = data.get("Session-Logs")
                    self.rprint([("[", "dim")], newline=False)
                    self.rprint([("OK", "italic green")], newline=False)
                    self.rprint([("]", "dim")], newline=True)
                    return True, msg
                
            except FileNotFoundError:
                msg = f"Cannot open file: {file_path} (file not found)."
                return False, msg
            except PermissionError:
                msg = f"Permission denied to read the file."
                return False, msg
            except UnicodeDecodeError:
                msg = f"Failed to decode the file. Please check file encoding."
                return False, msg
            except Exception as e:
                msg = f"Unexpected error: {e}"
                return False, msg
        else:
            self.rprint([("[", "dim")], newline=False)
            self.rprint([("skipped", "italic yellow")], newline=False)
            self.rprint([("]", "dim")], newline=True)
            return True, msg
        
    def load_session(self):
        # Only load sessions if they haven't been loaded yet
        msg = ""
        if not self.sessions_limit:
            file_path = f"{self.parentdir}{self.os_slash}config{self.os_slash}configSessions.json"
            try:
                # Open and read the JSON file
                with open(file_path, 'r') as session_file:
                    data = json.load(session_file)
                    self.sessions_limit = data.get("sessions")  # Ensure it's an integer
                    self.rprint([("[", "dim")], newline=False)
                    self.rprint([("OK", "italic green")], newline=False)
                    self.rprint([("]", "dim")], newline=True)
                    return True, msg
                
            except FileNotFoundError:
                msg = f"Cannot open file: {file_path} (file not found)."
                return False, msg
            except PermissionError:
                msg = f"Permission denied to read the file."
                return False, msg
            except UnicodeDecodeError:
                msg = f"Failed to decode the file. Please check file encoding."
                return False, msg
            except Exception as e:
                msg = f"Unexpected error: {e}"
                return False, msg
        else:
            self.rprint([("[", "dim")], newline=False)
            self.rprint([("skipped", "italic yellow")], newline=False)
            self.rprint([("]", "dim")], newline=True)
            return True, msg
                
    def load_image(self):
            try:
                # Build the path to the session configuration file
                file_path = f"{self.parentdir}{self.os_slash}information{self.os_slash}images.json"
                #config_path = os.path.join(self.parentdir, "information", "images.json")

                # Open and load the session configuration file
                with open(file_path, 'r') as image_db_file:
                    self.image_info_inventory = json.load(image_db_file)

            except PermissionError:
                self.rprint([("\nPermission denied to read the file.", "italic red")], newline=False)
                exit(1)
        
            except UnicodeDecodeError:
                self.rprint([("\nFailed to decode the file. Please check file encoding.", "italic red")], newline=False)
                exit(1)
        
            except Exception as e:
                self.rprint([(f"\nUnexpected error: {e}", "italic red")], newline=False)
                exit(1)

    def load_remote(self):
        # Enable SSH mode
        if not self.ftp_server:
    
            try:
                file_path = f"{self.parentdir}{self.os_slash}config{self.os_slash}remoteServer.json"

                # Open and load the session configuration file
                with open(file_path, 'r') as remote_config_file:
                    data = json.load(remote_config_file)

                    # Extract SSH-related settings from the config
                    self.ftp_user = data["ServerUser"]
                    self.ftp_pass = data["ServerPass"]
                    self.ftp_server = data["ServerIP"]
                    self.ftp_port = data["ServerPort"]
                    self.rprint([("[", "dim")], newline=False)
                    self.rprint([("OK", "italic green")], newline=False)
                    self.rprint([("]", "dim")], newline=True)

            except PermissionError:
                self.rprint([("\nPermission denied to read the file.", "italic red")], newline=False)
                exit(1)
        
            except UnicodeDecodeError:
                self.rprint([("\nFailed to decode the file. Please check file encoding.", "italic red")], newline=False)
                exit(1)
        
            except Exception as e:
                self.rprint([(f"\nUnexpected error: {e}", "italic red")], newline=False)
                exit(1)
        else:
            self.rprint([("[", "dim")], newline=False)
            self.rprint([("skipped", "italic yellow")], newline=False)
            self.rprint([("]", "dim")], newline=True)

    def get_inventory_image(self, pid):
        # Set default values
        image_name = "-"
        image_type = "-"
        image_size = "-"
        release = "-"
        md5 = "-"

        # Load inventory data if not already loaded
        if not self.image_info_inventory:
            self.load_image()

        # Ensure image_info_inventory was populated
        if not self.image_info_inventory:
            return image_name, image_type, image_size, release, md5

        # Search for matching PID in keys
        for key, value in self.image_info_inventory.items():
            if key in pid:
                image_name = value.get("imageName", "")
                image_type = value.get("type", "")
                image_size = value.get("imageSize", "")
                release = value.get("release", "")
                md5 = value.get("MD5", "")
                break

        return image_name, image_type, image_size, release, md5
    
    def authen_check(self):
        msg = ""
        if not self.bypass_authen:
            ip = next(iter(self.device_ip))
            
            self.rprint([(f"\n ↳ Trying to establish SSH connection to {ip}", "italic dim")], newline=False)
            self.delay_progress()
            # Try to establish an SSH connection
            remote_conn, status_check, error = self.secure_ssh(ip)
            # Print error message if login fails
            if not status_check:
                msg = f"Error: {error}"
                return False, msg
            else:
                remote_conn.close()
                self.rprint([(f"passed.", "italic green")], newline=True)
                self.bypass_authen = True
            # Return the authentication status and any error message
            return status_check, msg
        else:  
            # If authentication has already been bypassed, return True
            self.rprint([(f"\n ↳ Authentication", "italic dim")], newline=False)
            self.delay_progress()
            self.rprint([(f"ignore.", "italic yellow")], newline=True)
            return True, msg    
        
    def launching_start(self):
        if self.co_work:
            return
        self.rprint([("\n↳ Launching program, please wait", "italic dim")], newline=False)
        self.delay_progress()
   
    def secure_ssh(self, ip, enable=False, max_retries=3, retry_delay=3, strict_host_key=None):
        ssh_client_cls = resolve_symbol(SSHClient, "paramiko", "SSHClient")

        if not self.username:
            self.load_credential()
        if not self.ssh_port:
            self.load_ssh()

        status = False
        error = "Connection timed out"
        ssh = ssh_client_cls()
        if hasattr(ssh, "load_system_host_keys"):
            ssh.load_system_host_keys()

        strict = self.strict_host_key if strict_host_key is None else strict_host_key
        pm_mod = sys.modules.get("paramiko")
        if strict == "auto":
            policy_cls = resolve_symbol(AutoAddPolicy, "paramiko", "AutoAddPolicy")
        elif strict:
            policy_cls = RejectPolicy if RejectPolicy is not None else getattr(pm_mod, "RejectPolicy", None)
            if policy_cls is None:
                policy_cls = resolve_symbol(AutoAddPolicy, "paramiko", "AutoAddPolicy")
        else:
            policy_cls = WarningPolicy if WarningPolicy is not None else getattr(pm_mod, "WarningPolicy", None)
            if policy_cls is None:
                policy_cls = resolve_symbol(AutoAddPolicy, "paramiko", "AutoAddPolicy")
        ssh.set_missing_host_key_policy(policy_cls())

        for attempt in range(1, max_retries + 1):
            try:
                ssh.connect(
                    ip,
                    port=self.ssh_port,
                    username=self.username,
                    password=self.password,
                    look_for_keys=self.look_for_keys,
                    allow_agent=self.allow_agent,
                    timeout=self.ssh_timeout
                )
                status = True
                break  # Connected successfully → exit retry loop

            except socket.error as e:
                if e.errno == 10053:
                    # Connection aborted, ignore silently
                    pass
            except (socket.timeout, ConnectionResetError):
                error = f"{ip}: Connection timed out (attempt {attempt}/{max_retries})"
                status = False
            except AuthenticationException:
                error = f"{ip}: Authentication failed"
                status = False
                
                break  # no need to retry wrong credentials
            except SSHException as e:
                error = f"{ip}: SSH error - {str(e)} (attempt {attempt}/{max_retries})"
                status = False
            except Exception as e:
                if "Connection reset by peer" in str(e):
                    pass  # ignore and retry
                else:
                    error = f"{ip}: {str(e)} (attempt {attempt}/{max_retries})"
                    status = False

            if not status and attempt < max_retries:
                sleep(retry_delay)  # wait before retrying

        # If connection succeeded → open shell
        if status:
            try:
                remote_conn = ssh.invoke_shell()
                output, status, error = self.promts_check(remote_conn, "#", ">")
                #print (output)
                if ">" in output:
                    #print (self.enable)
                    remote_conn.send("enable\n")
                    self.promts_check(remote_conn, "word:")
                    remote_conn.send(f"{self.enable}\n")
                    self.promts_check(remote_conn, "#")
                self.device_ip[ip]["status"] = True
                return remote_conn, status, error

            except Exception as e:
                self.device_ip[ip]["status"] = False
                return None, False, f"{ip}: Shell invocation failed - {str(e)}"

        # If still not connected after retries
        else:
            self.device_ip[ip]["status"] = False
        return None, status, error

    def is_ssh_connection_alive(self, remote_conn):
        try:
            transport = remote_conn.get_transport()
            if not (transport and transport.is_active()):
                return False
            remote_conn.send("\n")  # test command to ensure channel is open
            return True
        except Exception:
            return False

    def is_ssh_alive(self, remote_conn):
        if remote_conn is None:
            return False
        transport = getattr(remote_conn, "get_transport", lambda: None)()
        return bool(transport and transport.is_active())
    
    def promts_check(self, remote_conn, *args, timeout=120):
        # Set the timeout value in seconds
        args_temp = args[0] if isinstance(args[0], tuple) else args
        args_temp = list(filter(None, args_temp))  # Remove any empty values from the args list
        status = True
        remote_conn.settimeout(timeout)
        all_output = ""
        error = ""

        try:
            while True:
                try:
                    output = remote_conn.recv(1024).decode('utf-8')
                    all_output += output

                    if any(prompt in all_output for prompt in args_temp):
                        break
                    
                except socket.timeout:
                    status = False
                    error = "Timeout while waiting for output"
                    break
                
        except Exception as e:
            status = False
            error = str(e)
        # Reset the timeout to the default value
        remote_conn.settimeout(60)

        return all_output, status, error

    def send_command(self, ip, hostname, remote_conn, command, *prompts, remove_command=True, timeout=60, logging=True, check_error=True):

        ssh_conn = remote_conn
        status = True
        error_msg = "None"
        output = ""
        retry = True
        error_flag = [
                  "error",
                  "invalid",
                  "unknown", 
                  "incomplete", 
                  "fail"
                  ]
        
        while True:
            if not self.is_ssh_alive(ssh_conn):
                if retry:
                    retry = False
                    ssh_conn, ssh_status, _ = self.secure_ssh(ip)
                else: 
                    status = False
                    error_msg = "Connection error or disconnect"
                    break
            else: 
                break

        if status: 
            try: 
                if command:
                    ssh_conn.send(f"{command}\n")
                else:
                    ssh_conn.send(f"\n")
                
                output, status_check, error = self.promts_check(ssh_conn, *prompts, timeout=timeout)
                
                if not status_check:
                    error_msg = error
                    status = False
                else:
                    if check_error and any(err in output.lower() for err in error_flag):
                        status = False
                        error_msg = "Command execution failed due to error in output"
            except Exception as exc:
                status = False
                error_msg = "Connection error" if "Timeout" in str(exc) else f"Connection error: {exc}"
                
        if logging:
            self.session_log(ip, hostname, output)
        if remove_command:
            output = output.replace(command, "").strip()

        return output, status, error_msg

    def session_log(self, ip, hostname, logging):
        safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", str(hostname or "unknown"))
        safe_host = re.sub(r"\.{2,}", "_", safe_host).strip("._") or "unknown"
        safe_ip = re.sub(r"[^A-Za-z0-9_.-]", "_", str(ip or "unknown"))
        safe_ip = re.sub(r"\.{2,}", "_", safe_ip).strip("._") or "unknown"
        base_dir = self.resolve_writable_base(self.parentdir)
        folder_path = f"{base_dir}{self.os_slash}{self.baseline_dir}{self.os_slash}{safe_host}_{safe_ip}{self.os_slash}"
        os.makedirs(folder_path, exist_ok=True)
        text = "" if logging is None else str(logging)
        text = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:@/\s]+):([^\s/]+)@", r"\1:****@", text)
        for secret in (self.ftp_pass, self.password, self.enable):
            if not secret:
                continue
            s = str(secret)
            if len(s) >= 3:
                text = text.replace(s, "****")
            else:
                text = re.sub(rf"(?m)^{re.escape(s)}(?=\r?$)", "****", text)
                text = re.sub(
                    rf"(?i)((?:password|passwd|pass|enable)\s*[:=]\s*){re.escape(s)}(?=\s|$)",
                    r"\1****",
                    text,
                )
        with open(f"{folder_path}session_log.txt", "a", encoding="utf-8") as logging_file:
            logging_file.write(text)

    def format_cell(self, value, center_dash=False, style="", align="left", text_color=""):
        text_cls = resolve_symbol(Text, "rich.text", "Text")

        if "..." in value or value == "-":
            style = "italic dim"
            return text_cls(value, style=style, justify="center")

        elif value in self.yellow_msg:
            text = text_cls(justify=align)
            for char in value:
                if char == "▇":
                    text.append(char, style="yellow")
                else:
                    text.append(char, style="italic")
            return text
        
        elif value in self.red_msg:
            text = text_cls(justify=align)
            for char in value:
                if char == "▇":
                    text.append(char, style="red")
                else: 
                    text.append(char, style="italic")
            return text

        elif value in self.blue_msg:
            text = text_cls(justify=align)
            for char in value:
                if char == "▇":
                    text.append(char, style="blue")
                else:
                    text.append(char, style="italic")
            return text

        elif value in self.green_msg:
            text = text_cls(justify=align)
            for char in value:
                if char == "▇":
                    text.append(char, style="green")
                else:
                    text.append(char, style="italic")
            return text
        
        elif "✅" in value or "true" in value:
            #style = text_color
            return text_cls(value, style="green", justify=align)
        
        elif any(err in value.lower() for err in self.error_msg):
            return text_cls(value, style="italic dim", justify=align)
            
        if text_color: 
            style = text_color
            return text_cls(value, style=style, justify=align)

        return text_cls(str(value), style=style, justify=align)

    def format_style(self, data, align="center"):
        text_cls = resolve_symbol(Text, "rich.text", "Text")

        def style_item(s: str) -> str:
            if any(keyword in s for keyword in self.highlight_green):
            #if "Active" in s or "isenac" in s or "SNMP_ISENAC" in s:
                return "green"
            elif any(keyword in s for keyword in self.highlight_yellow):
            #elif "Standby" in s or "Standard" in s :#or "isenac" in s:
                return "yellow"
            elif any(keyword in s for keyword in self.highlight_blue):
            #elif "Member" in s:
                return "blue"
            elif s == "-":
                return "italic dim"
            elif any(x in s for x in ("Provisioned", "🚫", "...", "Skipped —")):
                return "italic dim"
            return ""
    
        items = data if isinstance(data, list) else [data]
        formatted = text_cls(justify=align)
    
        for idx, item in enumerate(items):
            if idx > 0:
                formatted.append("\n")

            # Handle nested list
            if isinstance(item, list):
                subtext = text_cls()
                for j, sub in enumerate(item):
                    if j > 0:
                        subtext.append("  ")
                    s = str(sub)
                    style = style_item(s)
                    justify = "center" if s.strip() == "-" else align
                    subtext.append(text_cls(s, style=style, justify=justify))
                formatted.append(subtext)
            else:
                s = str(item)
                style = style_item(s)
                justify = "center" if s.strip() == "-" else align
                formatted.append(text_cls(s, style=style, justify=justify))

        return formatted

    def remove_text_before(self, input, cut, include):  
        """
        Removes all text before the specified 'cut' from the input.

        :param input: The string from which text will be removed.
        :param cut: The delimiter or text before which content is removed.
        :param include: Whether to include the cut text in the result (True/False).

        :return: The cleaned text after removal.
        """
        # Define the pattern to match all text before the 'cut'
        text = r'^.*?{}'.format(re.escape(cut))

        if include:
            result = re.sub(text, cut, input, flags=re.DOTALL).strip()
        else:
            result = re.sub(text, '', input, flags=re.DOTALL).strip()

        # Clean up the result by removing carriage returns, newlines, and tabs
        result = result.replace("\r", '').replace("\n", '').replace("\t", '')

        return result

    def remove_text_after(self, input, cut, include):
            """
            Removes all text after the specified 'cut' from the input.

            :param input: The string from which text will be removed.
            :param cut: The delimiter or text after which content is removed.
            :param include: Whether to include the cut text in the result (True/False).

            :return: The cleaned text after removal.
            """
            if include:
                # Keep the 'cut' and everything before it, removing the rest
                result = re.sub(cut + '.*', cut, input)
            else:
                # Remove everything after the 'cut'
                result = re.sub(cut + '.*', '', input)

            # Clean up the result by removing carriage returns, newlines, and tabs
            result = result.replace("\r", '').replace("\n", '').replace("\t", '')

            return result
                
    def ftp_check_file_exists(self, target_file):
        from ftplib import FTP
        error = ""
        if not self.ftp_server:
            self.load_remote()
        try:
            ftp = FTP()
            ftp.connect(self.ftp_server, timeout=60)
            ftp.login(user=self.ftp_user, passwd=self.ftp_pass)
            files = ftp.nlst()
            ftp.quit()
            if target_file in files:
                return True, error
            else: 
                error = f"The file {target_file} does not exist on the FTP server."
                return False, error
            #return True, error  if target_file in files else False, f"The file {target_file} does not exist on the FTP server {self.ftp_server}."
        except Exception as e:
            return False, f"Error: {e}"

    def build_success(self, threads, bar_length):
        text_cls = resolve_symbol(Text, "rich.text", "Text")
        # Build and return a progress bar showing thread completion status.
        completed = sum(1 for t in threads if not t.is_alive())
        total = len(threads)
        percent = int((completed / total) * 100)

        # Build a visual progress bar
        #bar_length = 156
        filled_length = int(bar_length * percent / 100)
        bar = "#" * filled_length + "" * (bar_length - filled_length)

        # Build final styled text output
        text = text_cls("[Success => ", style="bold black on green")
        text.append(bar, style="italic white on green" if percent == 100 else "italic white on green")
        text.append(f" {percent}%]", style="bold black on green")

        return text

    def get_hostname(self, ip, remote_conn, update=False):
        hostname = ""
        if update == False:
            if self.device_ip[ip]["hostname"]:
                hostname = self.device_ip[ip]["hostname"]
                self.send_command(ip, hostname, remote_conn, self.cli_ter_length, f"{hostname}#", timeout=60, logging=False)
                self.send_command(ip, hostname, remote_conn, self.cli_ter_width, f"{hostname}#", timeout=60, logging=False)
                return hostname
            
        self.send_command(ip, hostname, remote_conn, self.cli_ter_width, "#", timeout=60, logging=False)
        self.send_command(ip, hostname, remote_conn, self.cli_ter_length, "#", timeout=60, logging=False)
        output, _, _ = self.send_command(ip, hostname, remote_conn, " ", "#", timeout=60, logging=False)
        hostname = {line.split('#')[0].strip() for line in output.splitlines() if '#' in line}
        if hostname:
            hostname = next(iter(hostname), None)
            self.device_ip[ip]["hostname"] = hostname
        else:
            command  = "show run | include hostname"

            output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=False)
            match = re.search(r'hostname\s+(\S+)', output)
            if status:
                if match:
                    hostname = match.group(1)
                    self.device_ip[ip]["hostname"] = hostname   

        return hostname

    def show_version(self, ip, hostname, remote_conn):
        result = {
                            "release"           : "",
                            "bootvar"           : "",
                            "mode"              : "",
                            "rom"               : "",
                            "uptime"            : "",
                            "last_reset"        : ""
                        }
        command  = "show version"
        #self.send_command(ip, hostname, remote_conn, self.cli_ter_width, "#", timeout=60, logging=False)
        #self.send_command(ip, hostname, remote_conn, self.cli_ter_length, "#", timeout=60, logging=False)
        output, status , error = self.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60, logging=True, check_error=False)
        if status:
            #------------------------------ Release ------------------------------
            #command  = "show version | include Version.*RELEASE"
            #output2, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
            #match = re.search(r"Version\s+([\w().]+)", output)
            match = re.search(r"Version\s*([0-9]+(?:\.[0-9]+)*(?:[()\w]*)?).*RELEASE ", output)
            #match = re.search(r"Version\s+([\w.()]+)", output)
            #release_temp  = self.remove_text_before (output, ", Version ", include=False)
            #result["release"] = self.remove_text_after (release_temp, ", ", include=False)
            if match:
                result["release"] = match.group(1)

            #------------------------------ Boot file ------------------------------
            match = re.search(r'System image file is "(.*?)"', output)
            if match:
                bootvar = match.group(1)
                if ":/" in bootvar:
                    bootvar = self.remove_text_before(bootvar, ":/", include=False)
                else:
                    bootvar = self.remove_text_before(bootvar, ":", include=False)
                result["bootvar"] = bootvar
                
            #------------------------------ Mode ------------------------------
            if ".bin" in bootvar:
                result["mode"] = "Bundle" 
            elif ".conf" in bootvar:
                result["mode"] = "Install" 
            else:
                result["mode"] = "Unknown" 
                
            #------------------------------ ROM ------------------------------
            match = re.search(r"ROM:.*?(?:Version\s*)?([\d.]+\([\d.]+[a-z]?\)[A-Za-z0-9]*)", output, re.IGNORECASE)
            if match:
                #rom = match.group(1)
                result["rom"] = match.group(1)
            else: 
                #match = re.search(r'BOOTLDR:.*?(\d+\.\d+(?:\([^)]+\)[A-Za-z0-9]*|\.\d+[A-Za-z0-9]*\[[^\]]+\]))', output)
                match = re.search(r'BOOTLDR:.*?(\d+(?:\.\d+)+(?:\([^)]+\)[A-Za-z0-9]*|[A-Za-z0-9]*))', output)
                if match:
                    #match = re.search(r'(\d+\.\d+\([^)]+\)[A-Za-z0-9]*)', output)
                    result["rom"] = match.group(1)
                else: 
                    result["rom"] = "-"
                

            
            #------------------------------ Uptime ------------------------------
            match = re.search(r"uptime is (.*)", output)
            if match:
                replacements = {
                    "hours": "hrs",
                    "minutes": "mins",
                    "day": "d",
                    "days": "d",
                    "week": "w",
                    "weeks": "w",
                    "month": "m",
                    "months": "m",
                    "year": "y",
                    "years": "y"
                }
                
                uptime = match.group(1).strip()
                for k, v in replacements.items():
                    uptime = uptime.replace(k, v)
    
                uptime = re.sub(r'(\d+)\s+([a-zA-Z])', r'\1\2', uptime)
                result["uptime"] = uptime
            else:
                result["uptime"] = "-"

    
            #------------------------------ Last reset ------------------------------
            match = re.search(r"System returned to ROM by (.*)", output)
            if match:
                last_reset = match.group(1).strip()   
                if " at " in last_reset:
                    clean_text = self.remove_text_before(last_reset, "at ", include=False)    
                    clean_text = re.sub(r'\b[A-Z]{2,4}\b ', '', clean_text)
                    try:
                        # Parse using datetime
                        dt = datetime.strptime(clean_text, "%H:%M:%S %a %b %d %Y")
                        # Format into desired output
                        formatted = dt.strftime("%d/%m/%Y at %H:%M:%S")
                        result["last_reset"] = formatted
                    except:
                        result["last_reset"] = "-"
                else: 
                    match = re.search(r"System restarted (.*)", output)
                    if match:
                        last_reset = match.group(1).strip()   

                        clean_text = self.remove_text_before(last_reset, "at ", include=False)    
                        clean_text = re.sub(r'\b[A-Z]{2,4}\b ', '', clean_text)
                        try:
                            # Parse using datetime
                            dt = datetime.strptime(clean_text, "%H:%M:%S %a %b %d %Y")
                            # Format into desired output
                            formatted = dt.strftime("%d/%m/%Y at %H:%M:%S")
                            result["last_reset"] = formatted
                        except:
                            result["last_reset"] = "-"
                    else:   
                        result["last_reset"] = "-"
        else:
            self.device_ip[ip]["error"] = error.replace(f'{ip}: ', "")
        return status, result

    def show_license(self, ip, hostname, remote_conn):
        #features = []
        skip = False
        feature_len = 0
        result = {
                            "udi_pid_sn"        : "",
                            "smart_license"     : "",
                            "feature"           : [],
                            "status"            : [],
                            "type"              : []
                        }
        #------------------------------ UDI ------------------------------
        command  = "show license udi | include :"
        output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
        #print (status)
        if status:
            #match = re.search(r'([A-Z0-9\-]+):([A-Z0-9]+)', output)
            match = re.findall(r'(\S+:\S+)', output)
            if match:
                udi_pid_sn = match[0]
                udi_pid_sn = udi_pid_sn.replace("PID:", "").replace("SN:", "").replace(",", ":")
                result["udi_pid_sn"] = udi_pid_sn
            else: 
                result["udi_pid_sn"] = "-"
        else:
            _, _, pid, sn = self.get_pid_sn(ip, remote_conn, hostname)
            if pid:
                result["udi_pid_sn"] = f"{pid}:{sn}"
            else:
                result["udi_pid_sn"] = "-"
        #------------------------------ Smart License ------------------------------
        command  = "show license all | include mart.*is"
        output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
        if status:
            result["smart_license"] = "Enabled" if "ENABLED" in output else "Disabled"
            
        else:
            result["smart_license"] = "No"
                
        #------------------------------ Feature ------------------------------
        command  = "show license all | include Feature.*escription"
        output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
        if status:
            if not ":" in output:
                command  = "show license all | include eature"
                output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
                if status:
                    #output = output.replace(" ", ":")
                    result["feature"] = re.findall(r'Feature:\s*(\S+)', output)
                else: 
                    result["feature"] = "-"
            else:
                #output = output.replace(": ", ":")
                result["feature"] = re.findall(r':\s*(.*)', output)
                
            feature_len = len(result["feature"])

        else:
            #------------------------------ 2960 & C1000 ------------------------------
            command  = "show license right-to-use detail"
            output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=False)
            
            if status:
                result["feature"] = re.findall(r"ame\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
                result["type"] = re.findall(r"ype\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
                result["status"] = re.findall(r"tate\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
                skip = True

        #------------------------------ Status ------------------------------
        if not skip:
        #if not "Lanlite" in result["feature"] and not "Lanbase" in result["feature"]:
            command ="show license all | include tat.*U|tat.*ctive" 
            output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
            if status:
                result["status"] = re.findall(r':\s*(.*)', output)[:feature_len]
                
            #------------------------------ Type ------------------------------
            command ="show license all | include icense.*ype"
            output, status , error = self.send_command(ip, hostname, remote_conn, command, "#", timeout=60, logging=True)
            if status:
                result["type"] = re.findall(r':\s*(.*)', output)[:feature_len]
            else: 
                result["type"] = "-"  

        return status, result

    def get_pid_sn(self, ip, remote_conn, hostname):
        self.check_stack(ip, remote_conn, hostname)
        props = self.device_ip[ip]["properties"]
        switch_info = props.get("switch_number", {})

        if props.get("stack_switch", False) and switch_info:  # If props contains stack_switch and switch_info is not empty
            chassis_num, priority_list, pid_list, sn_list = [], [], [], []
        
            for num, sw in switch_info.items():
                role = sw.get("role", "")
                if "ctive" in role:
                    chassis_num.append(f"{num} (Active)")
                elif "tandby" in role:
                    chassis_num.append(f"{num} (Standby)")
                else:
                    chassis_num.append(f"{num} (Member)")
        
                state = sw.get("state", "")
                pid = (sw.get("pid") or state) if "eady" not in state else (sw.get("pid") or "-")
                sn = sw.get("serial") or "-"
                pid_list.append(pid)
                sn_list.append(sn)
                priority_list.append(sw.get("priority"))
        
            self.device_ip[ip]["pid"] = pid_list[0] if pid_list else "-"
            self.device_ip[ip]["serial"] = sn_list[0] if sn_list else "-"

            return chassis_num, priority_list, pid_list, sn_list



        # Single device (no stack)
        #priority = self.device_ip[ip].get("priority") or "-"
        pid = self.device_ip[ip].get("pid") or "-"
        sn = self.device_ip[ip].get("serial") or "-"

        # If PID/SN are already known
        
        if pid != "-" and sn != "-":
            return "-", "-", pid, sn

        # Fallback: query device directly
        command = "show inventory | include PID"
        output, status, error = self.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60, logging=False)
        if status:
            # Remove prompt and command echoes
            cleaned = output.replace(command, "").replace(f"{hostname}#", "")
            #pid_matches = re.findall(r"PID:\s+([A-Z0-9\-]+)", cleaned)
            pid_matches = re.findall(r"PID:\s+([A-Z0-9\-\+]+)", cleaned)
            sn_matches = re.findall(r"SN:\s*([A-Z0-9\/]+)", cleaned)
            if pid_matches:
                pid = pid_matches[0]
            if sn_matches:
                sn = sn_matches[0]

        # Store results back into self.device_ip
        self.device_ip[ip]["pid"] = pid
        self.device_ip[ip]["serial"] = sn
        return "-", "-", pid, sn

    def check_stack(self, ip, remote_conn, hostname):
        command = "show platform | include V0|ctive|tandby|ember"
        output, status, error = self.send_command(
            ip, hostname, remote_conn, command, f"{hostname}#",
            timeout=60, logging=False, check_error=False
        )

        if not status:
            return

        switch_info = {}

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            # First table: number, ?, pid, serial, mac, hw_version, sw_version
            m1 = re.match(
                r"^(\d+)\s+\d+\s+(\S+)\s+(\S+)\s+([\da-f.]+)\s+(V\d+)\s+([\d.]+)", 
                line
            )
            if m1:
                number, pid, serial, mac, hw_version, sw_version = m1.groups()
                switch_info[number] = {
                    "pid": pid,
                    "serial": serial,
                    "mac": mac,
                    "version": hw_version,
                    "software": sw_version
                }
                continue

            # Second table: number, role, priority, state
            m2 = re.match(
                r"^\*?(\d+)\s+(Active|Standby|Member)\s+(\d+)\s+(\S+)", 
                line
            )
            if m2:
                number, role, priority, state = m2.groups()
                switch_info.setdefault(number, {}).update({
                    "role": role,
                    "priority": priority,
                    "state": state
                })

        self.device_ip[ip]["properties"]["switch_number"] = switch_info
        self.device_ip[ip]["properties"]["stack_switch"] = len(switch_info) > 1
    
    def type_storage(self, ip, remote_conn, hostname):
        # Only check if storage_name not already set
        if self.device_ip[ip]["storage_name"]:
            return

        command = "dir | include :/"
        output, status, error = self.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60)
        if not status:
            self.device_ip[ip]["storage_name"] = "Check Failed"
            return

        # Clean output
        cleaned = output.replace(command, "").replace(f"{hostname}#", "").strip()

        # Extract storage_name from output
        if "of " in cleaned:
            storage_name = self.remove_text_before(cleaned, "of", False)
        elif "for " in cleaned:
            storage_name = self.remove_text_before(cleaned, "for", False)
        else:
            storage_name = cleaned  # fallback if unexpected format

        storage_name = self.remove_text_after(storage_name, ":", True)
        storage_name = storage_name.replace(" ", "").replace("\r", "").replace("\n", "")
        self.device_ip[ip]["storage_name"] = storage_name

        # If device is a stack, assign storage per switch
        self.check_stack(ip, remote_conn, hostname)
        if self.device_ip[ip]["properties"]["stack_switch"]:
            switch_info = self.device_ip[ip]["properties"]["switch_number"]
            storage_base = storage_name.replace(":", "")
            for switch_idx in switch_info:
                if switch_idx == "1":
                    switch_info[switch_idx]["storage_name"] = storage_name
                else:
                    switch_info[switch_idx]["storage_name"] = f"{storage_base}-{switch_idx}:"
                
    def get_storage_info(self, ip, remote_conn, hostname, storage_name):
        totals, free_space, usages = [], [], []
        names = storage_name if isinstance(storage_name, list) else [storage_name]

        for name in names:
            if "Failed" in name:
                totals.append("-"), free_space.append("-"), usages.append("-")
                continue

            command = f"dir {name} | include byte"
            output, _, error = self.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=120)
            cleaned = output.replace(command, "").replace(f"{hostname}#", "").strip()

            total_str = self.remove_text_after(cleaned, " ", False).translate({ord(c): None for c in " \r\n"})
            free_str = self.remove_text_before(cleaned, "(", False)
            free_str = self.remove_text_after(free_str, "bytes", False).translate({ord(c): None for c in " \r\n"})

            if total_str.isdigit() and free_str.isdigit():
                total_val, free_val = int(total_str), int(free_str)
                usage_val = total_val - free_val
                totals.append(f"{total_val / 1_000_000:.2f}")
                free_space.append(f"{free_val / 1_000_000:.2f}")
                usages.append(f"{usage_val / 1_000_000:.2f}")
            else:
                totals.append("-"), free_space.append("-"), usages.append("-")

        return totals, free_space, usages

    def query_route(self, remote_conn, hostname):
        # Execute routing table query command and process routing information for all VRFs.
        command = "show ip route vrf * | include ^L|^C|^S|^R|^M|^B|^D|^E|^o|^I|^N|^m|^n|^i|^s|^l|^O|subnetted|via|Table:"
        remote_conn.send(f"{command}\n")
        output, status , error = self.promts_check(remote_conn, hostname + "#")

        if any(err in output.lower() for err in ["nvalid", "rror", "ailed"]):
            status = False

        else: 
            row_route = [
                line for line in output.strip().splitlines()
                if "include" not in line and "Codes" not in line and hostname not in line
            ]
            route = {}
            prefix      =   ""
            cost        =   ""
            ad          =   ""
            routeType   =   ""
            nexthop      =   ""
            uptime      =   ""
            iface       =   ""
            mask        =   ""
            vrf         =   "default"

            for line in row_route:
                #matchVRF = re.search(r"Routing Table:\s*(.+)", line)
                matchOSPF = re.match(r"^(\S+(?: \S+)*)\s+(\d+\.\d+\.\d+\.\d+)", line)
                matchMask = re.search(r"/\d{1,2}", line)
                matchPrefix = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", line)
                matchCost = re.search(r"\[\d+/(\d+)\]", line)
                matchAD = re.search(r"\[(\d+)/\d+\]", line)
                matchNH = re.search(r"via (\d+\.\d+\.\d+\.\d+)", line)
                matchUpTime = re.search(r"via \d+\.\d+\.\d+\.\d+,\s*([^,]+)", line)

                if "Table:" in line:
                    matchVRF = re.search(r"Routing Table:\s*(\S+)", line)
                    if matchVRF:
                        vrf = matchVRF.group(1).strip()
                        #vrf = "10"

                # ------------------------------------- Connected ------------------------------------- #
                elif "directly" in line:
                    parts = line.split()
                    prefix = parts[1]
                    routeType = "static" if line.startswith("S ") else "connected"
                    ad = matchAD.group(1) if routeType == "static" and matchAD else "-"
                    iface = parts[-1] if not re.match(r"\d+\.\d+\.\d+\.\d+", parts[-1]) else "-"

                    cost = "-"
                    nexthop = "-"
                    uptime = "-"

                # ------------------------------------- Static ------------------------------------- #
                elif line.startswith("S ") or line.startswith("S* "):
                    parts = line.split()
                    prefix = parts[1]
                    routeType = "static"
                    cost = matchCost.group(1) if matchCost else "-"
                    ad = matchAD.group(1) if matchAD else "-"
                    nexthop = matchNH.group(1) if matchNH else "-"
                    iface = parts[-1] if not re.match(r"\d+\.\d+\.\d+\.\d+", parts[-1]) else "-"

                    #cost = "-"
                    uptime = "-"

                # ------------------------------------- BGP ------------------------------------- #
                elif line.startswith("B "):
                    parts = line.split()
                    prefix = matchPrefix.group() if matchPrefix else "-"
                    routeType = "BGP"
                    cost = matchCost.group(1) if matchCost else "-"
                    ad = matchAD.group(1) if matchAD else "-"
                    nexthop = matchNH.group(1) if matchNH else "-"
                    uptime = matchUpTime.group(1) if matchUpTime else "-"
                    iface = parts[-1]
                    if iface in uptime or re.match(r"\d+\.\d+\.\d+\.\d+", iface):
                        iface = "-"

                # ------------------------------------- OMP ------------------------------------- #
                elif line.startswith("m "):
                    parts = line.split()
                    prefix = matchPrefix.group() if matchPrefix else "-"
                    routeType = "OMP"
                    cost = matchCost.group(1) if matchCost else "-"
                    ad = matchAD.group(1) if matchAD else "-"
                    nexthop = matchNH.group(1) if matchNH else "-"
                    uptime = matchUpTime.group(1) if matchUpTime else "-"
                    iface = parts[-1]
                    if iface in uptime or re.match(r"\d+\.\d+\.\d+\.\d+", iface):
                        iface = "-"

                elif line.startswith("n"): #n - NAT, Ni - NAT inside, No - NAT outside, Nd - NAT DIA
                    parts = line.split()
                    prefix = matchPrefix.group() if matchPrefix else "-"
                    routeType = "NAT DIA" if "Nd" in line else "NAT inside" if "Ni" in line else "NAT outside" if "No" in line else "NAT" 
                    cost = matchCost.group(1) if matchCost else "-"
                    ad = matchAD.group(1) if matchAD else "-"
                    nexthop = matchNH.group(1) if matchNH else "-"
                    iface = parts[-1]
                    if iface in uptime or re.match(r"\d+\.\d+\.\d+\.\d+", iface):
                        iface = "-"

                # ------------------------------------- OSPF ------------------------------------- #
                elif matchOSPF:
                    parts = line.split()
                    prefix = matchPrefix.group() if matchPrefix else "-"
                    #routeType = "OSPF-E2" if "E2" in line else "OSPF-E1" if "E1" in line else "OSPF"
                    routeType = (
                                    "Default" if "Default" in line 
                                    else "OSPF-E2" if "E2" in line 
                                    else "OSPF-E1" if "E1" in line 
                                    else "OSPF"
                                )
                    
                    cost = matchCost.group(1) if matchCost else "-"
                    ad = matchAD.group(1) if matchAD else "-"
                    nexthop = matchNH.group(1) if matchNH else "-"
                    uptime = matchUpTime.group(1) if matchUpTime else "-"
                    iface = parts[-1]
                    if iface in uptime or re.match(r"\d+\.\d+\.\d+\.\d+", iface):
                        iface = "-"

                elif matchMask and "via" not in line:
                    mask = matchMask.group()

                else:
                    if prefix and matchNH:
                        nexthop += ", " + matchNH.group(1)

                if prefix:
                    if "/" not in prefix:
                        prefix += mask

                    route[prefix] = {
                                        "Cost": cost,
                                        "AD": ad,
                                        "Type": routeType,
                                        "Next-hop": nexthop,
                                        "Uptime": uptime,
                                        "Interface": iface,
                                        "VRF": vrf
                                    }

        return status, route

    def process_upload(self, ip, hostname, remote_conn, ftpfilename, storage_name, ftpvrf):

        upload_status = False
        error_keywords = ["rror", "Unable", "no longer", "Invalid", "incorrect", "fail"]
        prompt_keywords = ["]?", "firm]", ")?", "word:", "):", hostname+"#"]
        error = "None"
        output = ""

        if ftpvrf == "default":
            copy_cmd = f"copy ftp://{self.ftp_user}:{self.ftp_pass}@{self.ftp_server}/{ftpfilename} {storage_name}/{ftpfilename}"
        else:
            copy_cmd = f"copy ftp://{self.ftp_user}:{self.ftp_pass}@{self.ftp_server}/{ftpfilename} {storage_name}/{ftpfilename} vrf {ftpvrf}"
        
        output, status, error = self.send_command(ip, hostname, remote_conn, copy_cmd, *prompt_keywords, timeout=60)

        if status:
        # Handle confirmation prompts during upload
            while any(prompt in output for prompt in prompt_keywords):
                response = ""

                if "assword" in output:
                    response = self.ftp_pass
                elif " vrf " in output:
                    response = ftpvrf
                elif "(y/n)?" in output:
                    response = "y"

                if not any(err in output for err in error_keywords):
                    sleep(1)
                    if hostname+"#" in output: break
                    output, status, error = self.send_command(ip, hostname, remote_conn, response, *prompt_keywords, timeout=60)
                else:
                    break

            if not any(err in output for err in error_keywords):
                upload_status = True
            else:
                if "Timed out" in output or "imeout" in output:
                    error = "Timeout"
                elif "No such file" in output or "imeout" in output:
                    error = "No such file"
                else: error = output

        return upload_status, error
    
    def save_config(self, ip, remote_conn, hostname):
        error_keywords = ["rror", "Unable", "no longer", "Invalid", "incorrect", "fail"]
        prompt_keywords = ["[y/n]", "[yes/no]", "(y/n)", "(yes/no)", "firm]", "]?", f"{hostname}#"]
        output, status, _ = self.send_command(ip, hostname, remote_conn, "copy running-config startup-config", *prompt_keywords, remove_command=True, timeout=120)

        if status == False:
            return False

        while True:
            if f"{hostname}#" in output:
                if any(err in output for err in error_keywords):
                    return False
                break
            output, status, error = self.send_command(ip, hostname, remote_conn, "", *prompt_keywords, timeout=60)

        return True

    def telnet_func(self, ip, remote_conn, hostname, mode="all"):
        self.send_command(ip, hostname, remote_conn, "configure terminal", f"{hostname}(config)#", timeout=60, check_error=False)
        self.send_command(ip, hostname, remote_conn, "line vty 0 4", f"{hostname}(config-line)#", timeout=60, check_error=False)
        self.send_command(ip, hostname, remote_conn, f"transport input {mode}", f"{hostname}(config-line)#", timeout=60, check_error=False)
        self.send_command(ip, hostname, remote_conn, "end", f"{hostname}#", timeout=60, check_error=False)
        self.device_ip[ip]["vty"] = mode

    def reset_status(self):
        for ip in self.device_ip:        
            self.device_ip[ip]["target_version"] = ""
            self.device_ip[ip]["mode"] = ""
            self.device_ip[ip]["status"] = True
            self.device_ip[ip]["vty"] = "ssh"
            self.device_ip[ip]["error"] = "None"
            #self.device_ip[ip]["pid"] = ""
            #self.device_ip[ip]["serial"] = ""
            #self.device_ip[ip]["storage_name"] = ""
            #self.device_ip[ip]["properties"]["stack_switch"] = False
            #self.device_ip[ip]["properties"]["switch_number"] = {}
            #self.device_ip[ip]["properties"]["interfaces"] = {}
            #self.device_ip[ip]["properties"]["vlans"] = {}
            self.device_ip[ip]["progress"]["on_progress"] = True
            self.device_ip[ip]["progress"]["last_execution"] = ""
            self.device_ip[ip]["progress"]["baseline_before"] = False
            self.device_ip[ip]["progress"]["baseline_after"] = False
            self.device_ip[ip]["progress"]["software"]["remove"] = ""
            self.device_ip[ip]["progress"]["software"]["installed"] = ""
            self.device_ip[ip]["progress"]["software"]["activated"] = ""
            self.device_ip[ip]["progress"]["software"]["confirmed"] = False
            
        self.co_work = False

    def icmp_ping(self, ip):
        """Perform ICMP ping test to check device connectivity."""
        #PING_TIMEOUT = 1
        
        if self.device_ip[ip]["status"] or self.device_ip[ip]["progress"]["on_progress"]:
            ping_fn = resolve_symbol(ping, "ping3", "ping")
            try:
                response_time = ping_fn(ip, timeout=1, unit="ms")
                if response_time is None:
                    return "-"
                return "⬆"
            except Exception:
                return "-"
        else:
            if self.co_work:
                return "▇ skip ▇"
            else:
                return "-"

    def check_ssh(self, ip):
        """Check SSH port connectivity on a device."""
        if self.device_ip[ip]["status"] or self.device_ip[ip]["progress"]["on_progress"]:
            try:
                with socket.create_connection((ip, self.ssh_port), timeout=self.ssh_timeout):
                    return "⬆"
            except Exception:
                return "-"
        else:
            if self.co_work:
                return "▇ skip ▇"
            else:
                return "-"

    def check_telnet(self, ip):
        """Check Telnet port connectivity on a device."""
        if self.device_ip[ip]["status"] or self.device_ip[ip]["progress"]["on_progress"]:
            try:
                with socket.create_connection((ip, self.telnet_port), timeout=self.telnet_timeout):
                    return "⬆"
            except Exception:
                return "-"
        else:
            if self.co_work:
                return "▇ skip ▇"
            else:
                return "-"

class IOS:
    def __init__(self):
        pass

    def install(self, ip, remote_conn, hostname, image_filename, storage_name):

        # ----- Enter to configuration mode
        shared_instanace_common.send_command(ip, hostname, remote_conn, "configure terminal", f"{hostname}(config)#", timeout=60)
        # ----- Remove boot system
        shared_instanace_common.send_command(ip, hostname, remote_conn, "no boot system", f"{hostname}(config)#", timeout=60)
        # ----- Set boot system
        shared_instanace_common.send_command(ip, hostname, remote_conn, f"boot system {storage_name}/{image_filename}", f"{hostname}(config)#", timeout=60)
        # ----- Exit to configuration mode
        shared_instanace_common.send_command(ip, hostname, remote_conn, "end", f"{hostname}#", timeout=60)
        # ----- Save configuration
        if shared_instanace_common.save_config(ip, remote_conn, hostname):

        # ----- Verify 
            output, status, error = shared_instanace_common.send_command(ip, hostname, remote_conn, "show boot", f"{hostname}#", timeout=60)
            if image_filename in output:
                return True, "None"
            else: 
                return False, f"🚫 Error setting bootvar to {hostname}"
        
        return False, f"🚫 Error saving config on {hostname}"
   
class IOSXE:
    def __init__(self):
        pass
    
    def install(self, ip, remote_conn, hostname, storage_name):
        pass
    
    
    


shared_instanace_common = Common()
shared_instanace_ios = IOS()
shared_instanace_iosxe = IOSXE()
