# functions/summary.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
from os import path, sys
import threading
#import re
from time import sleep

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
if parentdir not in sys.path:
    sys.path.insert(0, parentdir)

from utilities.deps import LazyConsole, resolve_symbol, unwrap_console

try:
    from rich.console import Console, Group
    from rich.live import Live
    from rich.table import Table
    from rich.text import Text
    from rich import box
except ImportError:
    Console = None
    Group = None
    Live = None
    Table = None
    Text = None
    box = None

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
table_data = []
table_lock = threading.Lock()
require_load_inventory = False


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
    
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.sdwan_image = ""
        self.inventory_valid = True

    def run(self):
        threadLimiter.acquire()
        
        try:
             # Initial status update
            update_table(self.index, self.ip, "Checking...", "", "", "", "", "", "")
            
            ip_info = shareCommon.device_ip[self.ip]
            
            #if ip_info["status"]:
            hostname = ip_info["hostname"] if ip_info["hostname"] else ip_info["error"]

            # Step-by-step progress updates
            update_table(self.index, self.ip, hostname, "", "", "", "", "")
            update_table(self.index, self.ip, hostname, "", "", "", "", "")
        
            # Prepare display masks
            baseline_before_mask = "✅" if ip_info["progress"]["baseline_before"] else "❌"
            baseline_after_mask  = "✅" if ip_info["progress"]["baseline_after"] else "❌"
            confirm_mask         = "✅" if ip_info["progress"]["software"]["confirmed"] else "❌"
            
            #remove_mask    = ip_info["progress"]["software"]["remove"] or "-"
            installed_mask = ip_info["progress"]["software"]["installed"] or "-"
            #default_mask   = ip_info["progress"]["software"]["default_set"] or "-"
            activated_mask = ip_info["progress"]["software"]["activated"] or "-"
        
            # Final full update
            update_table(
                self.index,
                self.ip,
                hostname,
                baseline_before_mask,
                baseline_after_mask,
                #remove_mask,
                installed_mask,
                #default_mask,
                activated_mask,
                confirm_mask
            )

        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying software set default progress.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Baseline\nBefore", justify="center", width=8)
    table.add_column("Baseline\nAfter", justify="center", width=8)
    table.add_column("Install", justify="center", width=15)
    table.add_column("Activate", justify="center", width=15)
    table.add_column("Confirm", justify="center", width=7)

    with table_lock:
        for ip, hostname, baseline_before, baseline_after, install, activate, confirm in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text                 = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text           = text_cls(f'- {hostname} -', style="italic on red")

            else:
                ip_text                 = text_cls(ip, justify="left")
                hostname_text           = shareCommon.format_cell(hostname, align="left")
                
            baseline_before_text    = shareCommon.format_cell(baseline_before, center_dash=True, align="center")
            baseline_after_text     = shareCommon.format_cell(baseline_after, center_dash=True, align="center")
            install_text            = shareCommon.format_cell(install, center_dash=True, align="center")
            activate_text           = shareCommon.format_cell(activate, center_dash=True, align="center")
            confirm_text            = shareCommon.format_cell(confirm, center_dash=True, align="center")
                
            table.add_row(ip_text, hostname_text, baseline_before_text, baseline_after_text, install_text, activate_text, confirm_text)

    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Build and return a footer table showing SSH connection and set default operation statistics.
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if row[1].lower() not in ("Checking...", "timeout") and "unknown" not in row[1].lower())
    ssh_fail = sum(1 for row in table_data if row[1].lower() in ("timeout",) or "unknown" in row[1].lower())
    
    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")
    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    return group_cls(
        build_main_table(),
        build_footer_table()
    )
    
def summary(task="", msg="Completed with all success."):
    global threadLimiter, table_data
    console_cls = resolve_symbol(Console, "rich.console", "Console")
    box_mod = resolve_symbol(box, "rich.box")
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    live_cls = resolve_symbol(Live, "rich.live", "Live")
    target_release = ", ".join(shareCommon.target_release)
    console = console_cls()

    # Header table (1 column, full width)
    header = table_cls(show_header=False, box=box_mod.SQUARE)
    header.add_column(justify="center")
    header.add_row("Cisco IOS and IOS-XE Software Maintenance Summary     ")

    # Main table (2 columns)
    table = table_cls(show_header=False, box=box_mod.SQUARE)
    table.add_column("Field", style="", width=24)
    table.add_column("Value", style="")

    # Add key/value rows
    table.add_row("Task Mode", task)
    table.add_row("Target Release", target_release)
    table.add_row("Execution Status", msg)

    # Print both tables together
    console.print(header)
    console.print(table)

    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+-------------+---------------------+---------------------+------------------+------------------+----------------------+----------------------+
    #|    IP Address    |   Hostname  |   Baseline before   |   Baseline after    |   Install        |   Install        |        Activate      |        Confirm       |
    #+------------------+-------------+---------------------+---------------------+------------------+------------------+----------------------+----------------------+
    
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    
    for thread in threads:
        thread.start()
        sleep(0.3)

    with live_cls(render_grouped_tables(threads), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(thread.is_alive() for thread in threads):
            live.update(render_grouped_tables(threads))
            sleep(0.1)
        live.update(render_grouped_tables(threads))
        
    if not shareCommon.co_work:
        shareCommon.rprint([("\nCompleted", "italic")], newline=False)
        shareCommon.delay_progress(dim=False)
        shareCommon.rprint([("!", "italic")], newline=True)
