# functions/show_current_version.py
# -*- coding: utf-8 -*-

from os import path, system, sys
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
except ImportError:
    Console = None
    Group = None
    Live = None
    Table = None
    Text = None

import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole(record=True)
table_data = []
table_lock = threading.Lock()


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def execute_show_version(index, ip, hostname, remote_conn):

    update_table(index, ip, hostname, "Checking...", "Checking...", "Checking...", "Checking...", "Checking...", "Checking...")
    status, version_info = shareCommon.show_version(ip, hostname, remote_conn)

    if status:
        update_table(index, ip, hostname, version_info["release"], version_info["bootvar"], version_info["mode"], version_info["rom"], version_info["uptime"], version_info["last_reset"])
    else:
        update_table(index, ip, hostname, "", "", "", "", "", "")

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        
    def run(self):
        threadLimiter.acquire()
        try:
            update_table(self.index, self.ip, "-", "-", "-", "-", "-", "-", "-")
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)

            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                execute_show_version(self.index, self.ip, hostname, remote_conn)

                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
                
            else:
                shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-", "-", "-")
                #shareCommon.device_ip[self.ip]["status"] = False

        finally:
            threadLimiter.release()
            
def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=15)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Release", justify="center", width=11)
    table.add_column("Bootvar", justify="center", width=37)
    table.add_column("Mode", justify="center", width=7)
    table.add_column("ROM", justify="center", width=12)
    table.add_column("Uptime", justify="center", width=28)
    table.add_column("Last reset", justify="center", width=22)

    with table_lock:
        for ip, hostname, release, bootvar, mode, rom, uptime, last_reset in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :

                ip_text             = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text       = text_cls(f'- {hostname} -', style="italic on red")
                release_text        = shareCommon.format_cell("-", align="center")
                bootvar_text        = shareCommon.format_cell("-", align="center")
                mode_text           = shareCommon.format_cell("-", align="center")
                rom_text            = shareCommon.format_cell("-", align="center")
                uptime_text         = shareCommon.format_cell("-", align="center")
                last_reset_text     = shareCommon.format_cell("-", align="center")
            
            else:
                ip_text             = text_cls(ip, justify="left")
                hostname_text       = shareCommon.format_cell(hostname, align="left")
                release_text        = shareCommon.format_cell(release, align="right")
                bootvar_text        = shareCommon.format_cell(bootvar, align="left")
                if "bundle" in mode.lower():
                    mode_text       = shareCommon.format_cell(mode, align="center", style="green")    
                else:
                    mode_text       = shareCommon.format_cell(mode, align="center") 
                rom_text            = shareCommon.format_cell(rom, align="center")    
                uptime_text         = shareCommon.format_cell(uptime, align="right")    
                last_reset_text     = shareCommon.format_cell(last_reset, align="center")    
                
            table.add_row(ip_text, hostname_text, release_text, bootvar_text, mode_text, rom_text, uptime_text, last_reset_text)
    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")

    # Build and return a footer table showing SSH connection and set default operation statistics.
    if not table_data:
        return table_cls(show_header=True, header_style="bold italic", expand=False)
    
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])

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
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 164),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 164)
        )

def current_version(task=None):
    global threadLimiter, table_data

    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+------------------+-----------------------------+---------+--------+---------+--------------+
    #|    IP Address    |     Hostname     |      Release     |         Boot file           |   Mode  |   ROM  |  Uptime |  Last reset  |
    #+------------------+------------------+------------------+-----------------------------+---------+--------+---------+--------------+
    
    shareCommon.launching_start()
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    
    for t in threads:
        t.start()
        sleep(0.3)

    live_cls = resolve_symbol(Live, "rich.live", "Live")
    shareCommon.rprint([("start", "italic yellow")], newline=True)
    with live_cls(render_grouped_tables(threads), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(t.is_alive() for t in threads):
            live.update(render_grouped_tables(threads))
            sleep(0.1)
        live.update(render_grouped_tables(threads))

    if not shareCommon.co_work:
        shareCommon.rprint([("\nCompleted", "italic")], newline=False)
        shareCommon.delay_progress(dim=False)
        shareCommon.rprint([("!", "italic")], newline=True)

def main():
    current_version()
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    shareCommon.check_os()
    system(shareCommon.clear_screen)
    shareCommon.get_header("devices")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        if shareCommon.initialize():
            main()

    
