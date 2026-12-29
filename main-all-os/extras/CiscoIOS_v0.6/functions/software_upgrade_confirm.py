# functions/software_upgrade_confirm.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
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

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
table_data = []
table_lock = threading.Lock()


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result

def execute_upgrade_confirm(index, ip, remote_conn, hostname, release):

    ##### apply upgrade-confirm ##### 
    command = "install commit"
    output, status_check , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", remove_command=False, timeout=120)
    
    #------ Verifying after applied command ------#
    if status_check:
        
        command = "show install summary | include IMG.*C"
        output, status_check , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", remove_command=False, timeout=120)
        if status_check:
            if shareCommon.co_work:
                if release:
                    if release in output.replace("0", ""):
                        update_table(index, ip, hostname, "IOS-XE", f"✅ The release {release} has been commited.", "▇▇ Completed ▇▇")
                        shareCommon.device_ip[ip]["progress"]["software"]["confirmed"] = True
                    else: 
                        update_table(index, ip, hostname, "IOS-XE", f"🚫 Fail, The release {release} unsuccessfully commit.", "▇▇▇ Failed. ▇▇▇")
                else: 
                    update_table(index, ip, hostname, "IOS-XE", "🚫 Fail, missing release for confirm result.", "▇▇▇ Failed. ▇▇▇")
            else: 
                update_table(index, ip, hostname, "IOS-XE", "✅ Upgrade confirmation commit applied successfully.", "▇▇ Completed ▇▇")
        else:   
            update_table(index, ip, hostname, "IOS-XE", "🚫 Error, verify by show install summary result.", "▇▇▇▇ Error ▇▇▇▇")  
    else:   
        update_table(index, ip, hostname, "IOS-XE", "🚫 Error, install commit command return fail.", "▇▇▇▇ Error ▇▇▇▇")  

        
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.platform = "IOS"
        
        
    def run(self):
        threadLimiter.acquire()

        try:
            update_table(self.index, self.ip, "Checking...", "", "", "")
            
            if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["progress"]["on_progress"]:
                remote_conn, _, error = shareCommon.secure_ssh(self.ip)
                shareCommon.device_ip[self.ip]["progress"]["last_execution"] = "Commit"
                
                if shareCommon.device_ip[self.ip]["status"]:
                    hostname = shareCommon.get_hostname(self.ip, remote_conn)
                    
                    if hostname:
                        update_table(self.index, self.ip, hostname, "Checking...",  "", "")
                        # ============== checking platform 

                        status, version_info = shareCommon.show_version(self.ip, hostname, remote_conn)
                        if status:
                            self.platform = "IOS" if version_info["mode"] == "Bundle" else "IOS-XE"
                            if self.platform == "IOS-XE":
                                                                
                                release = shareCommon.device_ip[self.ip]["target_version"]

                                update_table(self.index, self.ip, hostname, self.platform, "Perform commiting...", "") 
                                execute_upgrade_confirm(self.index, self.ip, remote_conn, hostname, release)

                            else:
                                update_table(self.index, self.ip, hostname, self.platform, f"Skipped — Device are running in IOS mode.", "▇▇▇ Skipped ▇▇▇")
                                #shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                                #return
                        else: 
                            update_table(self.index, self.ip, hostname, "-", f"🚫 Cannot verify platform error, {shareCommon.device_ip[self.ip]["error"]}", "-")
                            shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False

                    else:
                        update_table(self.index, self.ip, "🚫 Unknown hostname error.", "-", "-", "-")
                        shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                
                    if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()
                    
                else:
                    shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                    update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-")
                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False

            else:
                ip_info = shareCommon.device_ip[self.ip]
                hostname = ip_info["hostname"] if ip_info["hostname"] else ip_info["error"]
                last_exec = ip_info["progress"]["last_execution"]
            
                message = f' Skipped — Failure in earlier step: “{last_exec}”.' if last_exec else "Timeout"
            
                update_table(
                    self.index,
                    self.ip,
                    hostname,
                    "-",
                    message,
                    "▇▇▇ Skipped ▇▇▇"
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
    table.add_column("Platform", justify="center", width=9)
    table.add_column("Result", justify="center", width=70)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, platform, result, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text        = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text  = text_cls(f'- {hostname} -', style="italic on red")
            else:
                ip_text        = text_cls(ip, justify="left")
                hostname_text  = shareCommon.format_cell(hostname, align="left")
            platform_text      = shareCommon.format_cell(platform, center_dash=True, align="center")
            result_text        = shareCommon.format_style(result, align="left") if isinstance(result, list) else shareCommon.format_style(result, align="center")
            status_text        = shareCommon.format_cell(status, center_dash=True, align="center")    
              
            table.add_row(ip_text, hostname_text, platform_text, result_text, status_text)

    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Build and return a footer table showing SSH connection and set default operation statistics.
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate set default operation statistics
    confirm_pass = sum(1 for row in table_data if "completed" in row[2].lower())
    confirm_fail = sum(1 for row in table_data if any(fail_msg in row[2].lower() for fail_msg in ["failed", "error", "not found"])) + ssh_fail

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Confirm passed", f"[green]{confirm_pass}[/green]" if confirm_pass > 0 else "0")
    footer.add_row("Confirm failed", f"[red]{confirm_fail}[/red]" if confirm_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 135),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 135)
        )
    
def upgrade_confirm(task=None):
    # Main function to set default SD-WAN software version on network devices.
    global threadLimiter, table_data
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+----------------------+---------------------------+----------------------+
    #|    IP Address    |     Hostname     |  New Default Release |           result          |        Status        |
    #+------------------+------------------+----------------------+---------------------------+----------------------+
    
    #threads_gen()
    shareCommon.launching_start()
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    
    for t in threads:
        t.start()
        sleep(0.3)

    live_cls = resolve_symbol(Live, "rich.live", "Live")
    # Live rendering table while threads are working
    shareCommon.rprint([("start", "italic yellow")], newline=True)
    with live_cls(render_grouped_tables(threads), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(t.is_alive() for t in threads):
            live.update(render_grouped_tables(threads))
            sleep(0.1)
        live.update(render_grouped_tables(threads))

    def verify():
        shareCommon.rprint([("\n↳ Verify the result after upgrade confirm", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        
    if not shareCommon.co_work:
        shareCommon.co_work = True
        verify()
        #show_sdwan_software()
        shareCommon.rprint([("\nCompleted", "italic")], newline=False)
        shareCommon.delay_progress(dim=False)
        shareCommon.rprint([("!", "italic")], newline=True)
        shareCommon.co_work = False
    
    
def main():
    # Entry point for software upgrade confirm module.

    upgrade_confirm()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    
    #from show_current_version import current_version as current_version
    
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("software")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        status = shareCommon.initialize()
        
        if status:
            main()

#else:
#    from functions.show_current_version import current_version as current_version
