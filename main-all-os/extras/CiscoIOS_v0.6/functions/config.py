# functions/config.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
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
result = ""



def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
class MyThread(threading.Thread):
    def __init__(self, ip, index, result):
        super().__init__()
        self.ip = ip
        self.index = index
        self.result = result

    def run(self):

        threadLimiter.acquire()
        
        try:
            update_table(self.index, self.ip, "Checking...", "", "")
            
            if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["progress"]["on_progress"]:
                remote_conn, _, error = shareCommon.secure_ssh(self.ip)
                if shareCommon.device_ip[self.ip]["status"]:
                    hostname = shareCommon.get_hostname(self.ip, remote_conn)
                    update_table(self.index, self.ip, hostname, "Starting...", "")
                    status_check = True
                    for command in shareCommon.deploy_commands:
                        update_table(self.index, self.ip, hostname, f"Command: {command}...", "Deploying...")
                        output, status, error = shareCommon.send_command(self.ip, hostname, remote_conn, command, "#", timeout=60)
                        if any (err in output.lower() for err in ["error", "invalid", "^", "syntax"]):
                            #Cannot find community isenac
                            update_table(self.index, self.ip, hostname, f"🚫 Error: {command}...", "▇▇▇ Failed. ▇▇▇")
                            status_check = False
                            break
                    if status_check:
                        update_table(self.index, self.ip, hostname, "✅ Deploy completed", "▇▇ Completed ▇▇")

                    if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()
                else:
                    shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                    update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-")
            else:
                ip_info = shareCommon.device_ip[self.ip]
                hostname = ip_info["hostname"] if ip_info["hostname"] else ip_info["error"]
                last_exec = ip_info["progress"]["last_execution"]
                message = f' Skipped — Failure in earlier step: “{last_exec}”.' if last_exec else "Timeout"
                update_table(
                    self.index,
                    self.ip,
                    hostname,
                    message,
                    "▇▇▇ Skipped ▇▇▇"
                )
                shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Result", justify="center", width=70)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, result, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text       = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text = text_cls(f'- {hostname} -', style="italic on red")
                result_text = shareCommon.format_cell("-", align="center")
                status_text   = shareCommon.format_cell("-", align="center")
                
            else:
                ip_text       = text_cls(ip, justify="left")
                hostname_text = shareCommon.format_cell(hostname, align="left")
                result_text   = shareCommon.format_style(result, align="left") if isinstance(result, list) else shareCommon.format_style(result, align="center")
                status_text   = shareCommon.format_cell(status, center_dash=True, align="center")
                
            table.add_row(ip_text, hostname_text, result_text, status_text)

    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    """Build and return a footer table showing SSH connection and deploy operation statistics."""
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate deploy operation statistics
    deploy_pass = sum(1 for row in table_data if "completed" in row[3].lower())
    deploy_fail = sum(1 for row in table_data if any(fail_msg in row[3].lower() for fail_msg in ["failed", "error", "not found"])) + ssh_fail

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Deploy passed", f"[green]{deploy_pass}[/green]" if deploy_pass > 0 else "0")
    footer.add_row("Deploy failed", f"[red]{deploy_fail}[/red]" if deploy_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 123),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 123)
        )
    
def deploy(task=None, cli_config=""):
    global threadLimiter, table_data
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    # Table structure:
    # +------------------+------------------+------------------------------------------------+-----------------------+
    # |    IP Address    |     Hostname     |                     Result                     |        Status         |
    # +------------------+------------------+------------------------------------------------+-----------------------+
    
    if shareCommon.co_work:
        shareCommon.rprint([("start", "italic yellow")], newline=True)
        shareCommon.rprint([("  ↳ Load configuration", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
    else:
        shareCommon.rprint([("\n↳ Load configuration", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)

    if not cli_config:
        shareCommon.load_deploy_command()
    else: 
        shareCommon.deploy_commands = cli_config

    shareCommon.rprint([("\n\n -------- Configuration Preview --------", "italic")], newline=True)
    shareCommon.rprint([("!", "italic")], newline=True)
    for command in shareCommon.deploy_commands:
        shareCommon.rprint([(f" {command}", "italic yellow")], newline=True) 
        
    shareCommon.rprint([("!", "italic")], newline=True) 
    
    if not shareCommon.co_work:
        if not shareCommon.actionConfirm("\nDo you want to confirm?"):
            return
        
    
        shareCommon.launching_start()
        shareCommon.rprint([("start", "italic yellow")], newline=True)
        
    #threads_gen()
    threads = [MyThread(ip, idx, result) for idx, ip in enumerate(shareCommon.device_ip)]   
    for t in threads:
        t.start()
        sleep(0.3)
    # Live rendering table while threads are working
    
    live_cls = resolve_symbol(Live, "rich.live", "Live")
    with live_cls(render_grouped_tables(threads), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(t.is_alive() for t in threads):
            live.update(render_grouped_tables(threads))
            sleep(0.1)
        live.update(render_grouped_tables(threads))
    shareCommon.rprint([("\nCompleted", "italic")], newline=False)
    shareCommon.delay_progress(dim=False)
    shareCommon.rprint([("!", "italic")], newline=True)
    
def main():
    
    deploy()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("configuration")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        status = shareCommon.initialize()
        
        if status:
            main()