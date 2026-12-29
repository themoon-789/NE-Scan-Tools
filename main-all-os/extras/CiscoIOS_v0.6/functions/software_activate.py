# functions/software_activate.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
from os import path, system, sys
import threading
from time import sleep

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
if parentdir not in sys.path:
    sys.path.insert(0, parentdir)

from utilities.deps import LazyConsole, resolve_symbol, unwrap_console

try:
    from ping3 import ping
except ImportError:
    ping = None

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
activate_release = ""
require_load_inventory = False


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def execute_activate(index, ip, remote_conn, hostname, new_activate_release, image_filename, platform):
    check_co_work = True if shareCommon.co_work else False 
    if check_co_work == False:
        shareCommon.co_work = True
        
    update_table(index, ip, hostname, new_activate_release, platform, "Activateing...", "")

    if platform == "IOS":
        
        command = f"show version | include flash"
        output, _ , _ = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", remove_command=True, timeout=120)
        
        if not image_filename in output:
            if execute_reload(None, ip, remote_conn, hostname, save=True):
                update_table(index, ip, hostname, new_activate_release, platform, "✅ Activate suscessful.", "▇▇ Completed ▇▇")
                shareCommon.reload_flag = True
                #ip_info["progress"]["software"]["activated"] 
                shareCommon.device_ip[ip]["progress"]["software"]["activated"] = new_activate_release
                shareCommon.device_ip[ip]["progress"]["software"]["confirmed"] = True
            else:
                update_table(index, ip, hostname, new_activate_release, platform, "🚫 Activate fail.", "▇▇▇ Failed. ▇▇▇")
                shareCommon.device_ip[ip]["progress"]["on_progress"] = False
        else:
            update_table(index, ip, hostname, new_activate_release, platform, "Skipped —  Device is already running the new version.", "▇▇▇ Skipped ▇▇▇")
            shareCommon.device_ip[ip]["progress"]["software"]["activated"] = new_activate_release
            shareCommon.device_ip[ip]["progress"]["software"]["confirmed"] = True
            

    elif platform == "IOS-XE":
        status, result = shareCommon.show_version(ip, hostname, remote_conn)
        if status:
            #update_table(index, ip, hostname, new_activate_release, platform, f"new_activate_release:{new_activate_release} current_release:{result["release"]}", "▇▇▇ Checking. ▇▇▇")
            if new_activate_release == result["release"]:
                update_table(index, ip, hostname, new_activate_release, platform, "Skipped —  Device is already running the new version.", "▇▇▇ Skipped ▇▇▇")
                shareCommon.device_ip[ip]["progress"]["software"]["activated"] = new_activate_release
                shareCommon.device_ip[ip]["progress"]["software"]["confirmed"] = True
            else:
                if shareCommon.telnet_enable:
                    update_table(index, ip, hostname, new_activate_release, platform, "Enable Telnet before activate...", "")
                    shareCommon.telnet_func(ip, remote_conn, hostname, mode="all")
                    update_table(index, ip, hostname, new_activate_release, platform, "Save configuration...", "")
                    if shareCommon.save_config(ip, remote_conn, hostname) == False:
                        update_table(index, ip, hostname, "🚫 Cannot save configuration before reload.", "▇▇▇ Failed. ▇▇▇")
                        shareCommon.device_ip[ip]["progress"]["on_progress"] = False
                        return
        
                update_table(index, ip, hostname, new_activate_release, platform, "Performing activate...", "")
                
                
                
                
                
                
                
                command = "install activate prompt-level none"
                #command = "#------reload"
                
                
                
                
                
                
                
                output, check_status , _ = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", remove_command=False, check_error=False, timeout=420)
                
                if check_status and ("eloading" in output or "eboot" in output or "reload" in output):
                    update_table(index, ip, hostname, new_activate_release, platform, "Device reloading by finished activate...", "▇▇ Completed ▇▇")
                    shareCommon.reload_flag = True


                else:
                    ping_fn = resolve_symbol(ping, "ping3", "ping")
                    count = 1
                    fail_count = 0
                    while True:
                        try:
                            # ping() returns response time in seconds if host is reachable, or None if unreachable
                            response_time = ping_fn(ip, timeout=1)
                            alive = response_time is not None
                        except Exception:
                            alive = False
                        if alive:
                            fail_count = 0
                        else: 
                            fail_count += 1
                        # Break loop after 4 consecutive ping losses
                        if fail_count >= 4:
                            break   

                        update_table(index, ip, hostname, new_activate_release, platform, f"Checking session terminating by ping...({count})", "")
                        sleep(3)
                        count += 1

                    update_table(index, ip, hostname, new_activate_release, platform, "Device reloading by session terminated...", "▇▇ Completed ▇▇")
                    shareCommon.reload_flag = True
                    #result = "Device reloading by session terminated..."
                
            
        else: 
            update_table(index, ip, hostname, new_activate_release, platform, "🚫 Cannot verify current version.", "▇▇▇ Failed. ▇▇▇")
            shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
        
        
    else: 
        update_table(index, ip, hostname, new_activate_release, "-", "Unknown mode install image", "▇▇▇ Failed. ▇▇▇")
        shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
    
    
    
    if check_co_work == False:
        shareCommon.co_work = False
        
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.platform = ""
        self.activate_release = ""
        self.image_filename = ""
        #self.inventory_valid = True

    def run(self):
        threadLimiter.acquire()
        
        try:
            update_table(self.index, self.ip, "Checking...", "", "", "", "")
            
            if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["progress"]["on_progress"]:
                remote_conn, _, error = shareCommon.secure_ssh(self.ip)
                shareCommon.device_ip[self.ip]["progress"]["last_execution"] = "Activate"
                if shareCommon.device_ip[self.ip]["status"]:
                    hostname = shareCommon.get_hostname(self.ip, remote_conn)
                    if hostname:
                        update_table(self.index, self.ip, hostname, "Checking...", "", "", "")  
                        if require_load_inventory:
                            # ==================================== pid ==================================== #
                            shareCommon.get_pid_sn(self.ip, remote_conn, hostname)
                            pid = shareCommon.device_ip[self.ip]["pid"]
                            self.image_filename, self.platform, _, self.activate_release, _ = shareCommon.get_inventory_image(pid)#image_name, image_type, image_size, release, md5
                        else: 
                            status, version_info = shareCommon.show_version(self.ip, hostname, remote_conn)
                            if status:
                                self.platform = "IOS" if version_info["mode"] == "Bundle" else "IOS-XE"
                                if not self.platform:
                                    update_table(self.index, self.ip, hostname, "-", "-", "🚫 Error identifying the current software mode on the device", "▇▇▇ Failed. ▇▇▇")
                                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                                    return
                        execute_activate(self.index, self.ip, remote_conn, hostname, self.activate_release, self.image_filename, self.platform) 
                    else:
                        shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                        update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-")
                        shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                    if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()
                else:
                    shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                    update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-")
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
                    "-",
                    message,
                    "▇▇▇ Skipped ▇▇▇"
                )
                shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying software set default progress.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Activate Release", justify="center", width=20)
    table.add_column("Platform", justify="center", width=9)
    table.add_column("Result", justify="center", width=58)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, activate_release, platform, result, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text                 = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text           = text_cls(f'- {hostname} -', style="italic on red")
                activate_release_text   = shareCommon.format_cell("-", center_dash=True, align="center")
            
            else:
                ip_text                 = text_cls(ip, justify="left")
                hostname_text           = shareCommon.format_cell(hostname, align="left")

                if activate_release.lower() == "invalid":
                    activate_release_text   = text_cls("Invalid", style="italic on yellow")

                else:
                    activate_release_text   = shareCommon.format_cell(activate_release, center_dash=True, align="center")

            platform_text           = shareCommon.format_cell(platform, center_dash=True, align="center")
            result_text             = shareCommon.format_style(result, align="left") if isinstance(result, list) else shareCommon.format_style(result, align="center")
            status_text             = shareCommon.format_cell(status, center_dash=True, align="center")    
            table.add_row(ip_text, hostname_text, activate_release_text, platform_text, result_text, status_text)

    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Build and return a footer table showing SSH connection and set default operation statistics.
    total = len(shareCommon.device_ip)
    
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate set default operation statistics
    confirm_pass = sum(1 for row in table_data if "completed" in row[2].lower())
    confirm_fail = sum(1 for row in table_data if any(fail_msg in row[2].lower() for fail_msg in ["failed", "error", "not found"]))

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Activate passed", f"[green]{confirm_pass}[/green]" if confirm_pass > 0 else "0")
    footer.add_row("Activate failed", f"[red]{confirm_fail}[/red]" if confirm_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 145),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 145)
        )
    
def activate(task=None):
    # Main function to set default SD-WAN software version on network devices.
    global threadLimiter, table_data, require_load_inventory, activate_release
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+----------------------+
    #|    IP Address    |     Hostname     |        Status        |
    #+------------------+------------------+----------------------+
    
    
    
    if not shareCommon.co_work:
        shareCommon.rprint([(f"\nDo you want to activate the install release listed in the release inventory from ", ""), ('"image.json"', "italic")], newline=False)
        if not shareCommon.actionConfirm("?"):
            shareCommon.rprint([('\nPlease note: The "', ""), 
                                ('install release', "italic yellow"), 
                                ('" does not reflect the actual software version. Please verify using the "', ""), 
                                ('show sdwan software', "italic yellow\n"),
                                ('" command to verify.\n\n', ""),
                                ('-------------- Example -------------- \n', "italic dim"),
                                ('- Release version   : 17.12.5a\n', "italic dim"),
                                ('- Release installed : ', "italic dim"),
                                ('17.12.05a.0.159\n', "italic yellow")], newline=False)
        
            while not (activate_release := input("\nPlease enter the install release you want to activate: ").strip()):pass
            require_load_inventory = False
            
        else:
            require_load_inventory = True
    else:
        require_load_inventory = True
    
    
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
        
    if not shareCommon.co_work:
        shareCommon.rprint([("\nCompleted", "italic")], newline=False)
        shareCommon.delay_progress(dim=False)
        shareCommon.rprint([("!", "italic")], newline=True)
    
    #return reload_flag

def main():
    # Entry point for software upgrade confirm module.

    activate()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    from reload import execute_reload# as check_image_file    
    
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
else:
    from functions.reload import execute_reload# as check_image_file    
