# functions/reset_interfaces.py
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
interface_list = []

def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.result_list = []
        self.interface_list = []

    def run(self):

        threadLimiter.acquire()
        
        try:
            update_table(self.index, self.ip, "Checking...", "", "")
            
            remote_conn, status, error = shareCommon.secure_ssh(self.ip)
            if status:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                if hostname: 
                    
                    shareCommon.send_command(self.ip, hostname, remote_conn, "configure terminal", "#", check_error=False, timeout=60)
                    for interface in interface_list:
                        update_table(self.index, self.ip, hostname, f"Shuting down interface...{interface}", "")
                        _, status, error = shareCommon.send_command(self.ip, hostname, remote_conn, f"interface {interface}", "#", timeout=60)
                        if status:
                            shareCommon.send_command(self.ip, hostname, remote_conn, "shutdown", "#", check_error=False, timeout=60)
                            self.interface_list.append(interface)
                        else:
                            self.result_list.append(f"🚫 Error not found interface {interface}")

                    for interface in self.interface_list:
                        update_table(self.index, self.ip, hostname, f"No shutdown interface...{interface}", "")
                        _, status, error = shareCommon.send_command(self.ip, hostname, remote_conn, f"interface {interface}", "#", timeout=60)
                        if status:
                            shareCommon.send_command(self.ip, hostname, remote_conn, "no shutdown", "#", check_error=False, timeout=60)
                            self.result_list.append(f"✅ Interface {interface} reseted.")

                        else:
                            self.result_list.append(f"🚫 Error enable interface {interface}")

                    update_table(self.index, self.ip, hostname, self.result_list, "▇▇▇▇ Done. ▇▇▇▇")
                    shareCommon.send_command(self.ip, hostname, remote_conn, "end", f"{hostname}#", check_error=False, timeout=60)
                    
                else:
                    update_table(self.index, self.ip, False, "🚫 Error: Cannot get hostname", "-")

                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
            else:
                update_table(self.index, self.ip, "-", f"🚫 {error.replace(f'{self.ip}: ', '')}", "-")

        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Result", justify="center", width=60)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for idx, (ip, hostname, result, status) in enumerate(table_data):
            
            if not hostname:
                ip_text       = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text = text_cls(f'- {hostname} -', style="italic on red")
                result_text = shareCommon.format_cell("-", align="center")
                status_text   = shareCommon.format_cell("-", align="center")
                
            else:
                ip_text       = text_cls(ip, justify="left")
                hostname_text = shareCommon.format_cell(hostname, align="left")
                result_text   = shareCommon.format_style(result, align="center") if isinstance(result, list) else shareCommon.format_style(result, align="center")
                status_text   = shareCommon.format_cell(status, center_dash=True, align="center")
                
            table.add_row(ip_text, hostname_text, result_text, status_text)
            
            # --- add a dim separator after each row except last ---
            if idx < len(table_data) - 1:
                table.add_row(
                    text_cls("─" * 18, style="dim"),
                    text_cls("─" * 25, style="dim"),
                    text_cls("─" * 60, style="dim"),
                    text_cls("─" * 15, style="dim")
                )
    return table

#def build_footer_table():
#    """Build and return a footer table showing SSH connection and deploy operation statistics."""
#    total = len(shareCommon.device_ip)
#    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
#    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
#    
#    footer = Table(show_header=True, header_style="bold italic", expand=False)
#    footer.add_column("Summary", justify="left", style="")
#    footer.add_column("Count", justify="right", style="")
#
#    footer.add_row("Total devices", str(total))
#    footer.add_row("SSH passed", str(ssh_pass))
#    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
#
#    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    #if not shareCommon.co_work:
    #    return Group(
    #        build_main_table(),
    #        shareCommon.build_success(threads, 113)
    #        #build_footer_table()
    #    )
    #else:
    #    return Group(
    #        build_main_table(),
    #        shareCommon.build_success(threads, 113)
    #    )
    return group_cls(
        build_main_table(),
        shareCommon.build_success(threads, 113)
    )
    
def reset_interfaces(task=None):
    global threadLimiter, table_data, interface_list
    
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    while True:
        try:

            shareCommon.rprint([("\n -------- Specify the interface name --------", "italic")], newline=True)
            shareCommon.rprint([(" Example: Gi0/0/1 \n          Gi0/0/1-10 \n          Gi0/0/1-3;Te0/0/5", "italic dim")], newline=True)
            #while True:
            interface = input(f" Interface []: ").strip()
            interface_list = shareCommon.expand_interface_list(interface)
            #break
            shareCommon.rprint([("\n -------- Summary of Information --------", "italic")], newline=True)
            shareCommon.rprint([(f" IP Address: {list(shareCommon.device_ip.keys())}", "dim")], newline=False)
            shareCommon.rprint([(f"\n Interface : {interface}", "dim")], newline=True)
            if shareCommon.actionConfirm("\nDo you want to confirm?"):
                break
            #else:
                #system(shareCommon.clear_screen)
                #shareCommon.get_header("configuration")

        except:
            exit(1)

    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    # Table structure:
    # +------------------+------------------+------------------------------------------------+-----------------------+
    # |    IP Address    |     Hostname     |                     Result                     |        Status         |
    # +------------------+------------------+------------------------------------------------+-----------------------+
    
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]#for interface in interface_list]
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
    
    reset_interfaces()
    #shareCommon.bypass_authen = False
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
    