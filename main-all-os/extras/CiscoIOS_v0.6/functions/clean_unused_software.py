# functions/clean_unused_software.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
#from itertools import chain
from os import path, system, sys
#from tabnanny import check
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
console = LazyConsole()
table_data = []
table_lock = threading.Lock()
target_release = ""


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result

def execute_clean(index, ip, remote_conn, hostname):
    global target_release
    #task_status = "▇▇▇ Failed. ▇▇▇"
    result = []
    storage_name = []
    mode = ""
    status, version_info = shareCommon.show_version(ip, hostname, remote_conn)
    if status:
        mode = version_info["mode"]
    
        shareCommon.type_storage(ip, remote_conn, hostname) 
        
        if not shareCommon.device_ip[ip]["properties"]["stack_switch"]:
            storage_name.append(shareCommon.device_ip[ip]["storage_name"])
        else:
            props = shareCommon.device_ip[ip]["properties"]
            switch_info = props.get("switch_number", {})
            if props.get("stack_switch", False) and switch_info:
                #storage_name = []
                for num, sw in switch_info.items():
                    storage_name.append(sw.get("storage_name"))
                    
        if mode == "Bundle":
            bootvar, status, _ = shareCommon.send_command(ip, hostname, remote_conn, "show version | include .bin", f"{hostname}#", timeout=60)
            if status: 
                for storage in storage_name:
                    image_file = []
                    command = f"dir {storage} | include -universal|.bin"
                    output, status, error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60)
                    if status:
                        for line in output.splitlines():
                            line = line.strip()
                            if "-universal" in line:
                                image_file.append(line.split()[-1])
                        for image in image_file:
                            if not image in bootvar:
                                command  = rf"delete /force /recursive {storage}{image}"
                                output, status, error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60)
                                if status: 
                                    result.append(f"✅ {storage}{image} has been deleted successfully")
                                else: 
                                    result.append(f"🚫 Error cannot delete {storage}{image}, {error}")

                    else: 
                        result.append(f"🚫 Error cannot list file in {storage}")
                if result:
                    update_table(index, ip, hostname, mode, result)
                else:
                    update_table(index, ip, hostname, mode, "🟦 No software version requires cleanup on the switch.")


            else: 
                update_table(index, ip, hostname, mode, "🚫 Error cannot checking bootvar")
        elif mode == "Install":
            update_table(index, ip, hostname, mode, "Checking unused software...")
            error_keywords = ["rror", "Unable", "no longer", "Invalid", "incorrect", "fail"]
            prompt_keywords = ["[y/n]", "(y/n)", f"{hostname}#"]
            command  = f"install remove inactive"
            output, status, error = shareCommon.send_command(ip, hostname, remote_conn, command, *prompt_keywords, timeout=600, check_error=False)
            clean_flag = False
            if status:
                while any(prompt in output for prompt in prompt_keywords):
                    response = ""
                    if "[y/n]" in output or "(y/n)" in output:
                        update_table(index, ip, hostname, mode, "Removing unused software...")
                        clean_flag = True
                        response = "y"
                    if not any(err in output for err in error_keywords):
                        sleep(1)
                        if f"{hostname}#" in output: break
                        output, status, error = shareCommon.send_command(ip, hostname, remote_conn, response, *prompt_keywords, timeout=600)
                    else:
                        break
                    
                if not any(err in output for err in error_keywords):
                    if not clean_flag:
                        update_table(index, ip, hostname, mode, "🟦 No software version requires cleanup on the switch.")
                    else:
                        update_table(index, ip, hostname, mode, "✅ Unused software has been removed successfully")
                else:
                    update_table(index, ip, hostname, mode, f"🚫 Error after apply command comfirm to clean")     
            else:
                update_table(index, ip, hostname, mode, f"🚫 Error after apply command to checking")
        else:
            update_table(index, ip, hostname, mode, "🚫 Unknown mode of software")
    else: 
        update_table(index, ip, hostname, "-", "🚫 Error cannot checking mode of software")

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        
    def run(self):
        threadLimiter.acquire()
        global target_release
        try:
            update_table(self.index, self.ip, "-", "-", "-")
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)
            #if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["on_progress"]:
            #    remote_conn, status_check, _ = shareCommon.secure_ssh(self.ip)

            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                
                if hostname: 
                    execute_clean(self.index, self.ip, remote_conn, hostname)
                else: 
                    update_table(self.index, self.ip, "🚫 Unknown hostname error.", "-", "-")
                    
                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
            
            else:
                shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-")

        finally:
            threadLimiter.release()
            
def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Mode", justify="center", width=7)
    table.add_column("Result", justify="center", width=80)

    with table_lock:
        for idx, (ip, hostname, mode, result) in enumerate(table_data):
            
            # --- row content ---
            if not shareCommon.device_ip[ip]["hostname"] and hostname not in ("", "-"):
                ip_text              = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text        = text_cls(f'- {hostname} -', style="italic on red")
                mode_text            = shareCommon.format_cell("-", align="center")
                result_text          = shareCommon.format_cell("-", align="center")

            else:
                ip_text              = text_cls(ip, justify="left")
                hostname_text        = shareCommon.format_cell(hostname, align="left")  
                mode_text            = shareCommon.format_style(mode, align="center")
                result_text          = shareCommon.format_style(result, align="left") if isinstance(result, list) else shareCommon.format_style(result, align="center")
                

            table.add_row(ip_text, hostname_text, mode_text, result_text)
            
            # --- add a dim separator after each row except last ---
            if idx < len(table_data) - 1:
                table.add_row(
                    text_cls("─" * 18, style="dim"),
                    text_cls("─" * 25, style="dim"),
                    text_cls("─" * 7, style="dim"),
                    text_cls("─" * 80, style="dim"),
                )
    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate deleted pass and fail statistics
    deleted_pass = sum(1 for row in table_data if "Completed" in row[2])
    deleted_fail = sum(1 for row in table_data if any(fail_msg in row[2] for fail_msg in [
        "Failed",
        "Cannot",
        "not found"
    ])) + ssh_fail

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Remove passed", f"[green]{deleted_pass}[/green]" if deleted_pass > 0 else "0")
    footer.add_row("Remove failed", f"[red]{deleted_fail}[/red]" if deleted_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 125),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 125)
        )
    
def remove_install(task=None):
    global threadLimiter, table_data#, target_release
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
                  #+------------------+------------------+--------------+-------------------------------------------+
                  #|    IP Address    |     Hostname     |     mode     |                  result                   |
                  #+------------------+------------------+--------------+-------------------------------------------+

    #threads_gen()
    shareCommon.launching_start()
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    
    for thread in threads:
        thread.start()
        sleep(0.3)
        
    live_cls = resolve_symbol(Live, "rich.live", "Live")
    # Live rendering table while threads are working
    shareCommon.rprint([("start", "italic yellow")], newline=True)
    with live_cls(render_grouped_tables(threads), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(thread.is_alive() for thread in threads):
            live.update(render_grouped_tables(threads))
            sleep(0.1)
        live.update(render_grouped_tables(threads))
    
def main():
    
    remove_install()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    #from check_image_file import execute_check_image_file# as check_image_file    
    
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
#    from functions.check_image_file import execute_check_image_file# as check_image_file    