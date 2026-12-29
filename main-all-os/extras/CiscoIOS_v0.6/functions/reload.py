# functions/functions/reload.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
from os import path, system, sys
import threading
from time import sleep

# Set up module path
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

try:
    import questionary
except ImportError:
    questionary = None

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
table_data = []
table_lock = threading.Lock()
choice = ""

def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
    

def execute_reload(index, ip, remote_conn, hostname, save=True):
    save_config = (choice == "1") or save
    error_keywords = ["rror", "Unable", "no longer", "Invalid", "incorrect", "fail"]
    prompt_keywords = ["[y/n]", "[yes/no]", "(y/n)", "(yes/no)", "firm]", "]?", f"{hostname}#"]
    reload_status = True
    
    # Telnet enable require? 
    if shareCommon.telnet_enable:
        shareCommon.telnet_func(ip, remote_conn, hostname, mode="all")
        save_config = True
    
    # Save configuration if required
    if save_config:
        if not shareCommon.co_work:
            update_table(index, ip, hostname, "Save configuration...", "")

        if shareCommon.save_config(ip, remote_conn, hostname) == False:
            if not shareCommon.co_work:
                update_table(index, ip, hostname, "🚫 Cannot save configuration before reload.", "▇▇▇ Failed. ▇▇▇")
            return False

    # Reload device
    if not shareCommon.co_work:
        update_table(index, ip, hostname, "Reloading...", "")
    sleep(1)
    output, status, error = shareCommon.send_command(ip, hostname, remote_conn, "reload in 1", *prompt_keywords, remove_command=True, timeout=60, check_error=False)

    if status:
        while True:
            response = ""
            if any(p in output for p in ("[y/n]", "[yes/no]", "(y/n)", "(yes/no)")):
                response = "y" if save_config else "n"
            elif "[confirm]" in output:
                remote_conn.send("\n")
                sleep(2)
                if not shareCommon.co_work:
                    update_table(index, ip, hostname, "Successful — device is reloading", "▇▇▇▇ Done. ▇▇▇▇")
                #reload_status = True
                break
            elif f"{hostname}#" in output:
                if any(err in output for err in error_keywords):
                    if not shareCommon.co_work:
                        update_table(index, ip, hostname, f"🚫 Error reloading: {error}", "▇▇▇ Failed. ▇▇▇")
                reload_status = False
                break
            output, status, error = shareCommon.send_command(ip, hostname, remote_conn, response, *prompt_keywords, timeout=60, check_error=False)
    else:
        if not shareCommon.co_work:
            update_table(index, ip, hostname, f"🚫 Error reloading: {error}", "▇▇▇ Failed. ▇▇▇")
        reload_status = False
    
    return reload_status
    
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.filename = ""
        self.md5_signature = ""

    def run(self):
        threadLimiter.acquire()
        try:
            update_table(self.index, self.ip, "Checking...", "", "")
            
            #if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["progress"]["on_progress"]:
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)
            
            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                if  hostname:
                    execute_reload(self.index, self.ip, remote_conn, hostname, save=True)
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
    table.add_column("IP Address", justify="left", width=18)
    table.add_column("Hostname", justify="left", width=25)
    table.add_column("Result", justify="center", width=80)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, result, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text              = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text        = text_cls(f'- {hostname} -', style="italic on red")

            else:
                ip_text              = text_cls(ip, justify="left")
                hostname_text        = shareCommon.format_cell(hostname, align="left")
                
            result_text              = shareCommon.format_cell(result, align="center")
            status_text              = shareCommon.format_cell(status, align="center")
            table.add_row(ip_text, hostname_text, result_text, status_text)

    return table
    
def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    """Build and return a footer table showing SSH connection and MD5 verification statistics."""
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
            shareCommon.build_success(threads, 133),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 133)
        )
        
def reload_device(task=None):
    global threadLimiter, table_data, choice
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    # Table structure:
    # +------------------+------------------+------------------------------------------+----------------------+
    # |    IP Address    |     Hostname     |                 result                   |        Status        |
    # +------------------+------------------+------------------------------------------+----------------------+

    summon = task == "Summon"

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
    
    reload_device()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    q = resolve_symbol(questionary, "questionary")
    
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("configuration")

    choice = q.select(
        "Select your function:",
        choices=[
            q.Choice("Save configuration and reload", shortcut_key="1"),
            q.Choice("Reload without save configuration", shortcut_key="2"),
            q.Choice("Exit", shortcut_key="e"),
        ],
        qmark="",  # No question mark
        use_shortcuts=True,
        pointer="🔹",
    ).ask()
    
    if choice != "Exit":
        shareCommon.get_device_ip()
    
        if shareCommon.actionConfirm("\nDo you want to confirm??"):
            status = shareCommon.initialize()
                
            if status:
                main()

    
