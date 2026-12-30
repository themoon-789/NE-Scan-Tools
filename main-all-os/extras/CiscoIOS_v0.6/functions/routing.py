# functions/routing.py
# -*- coding: utf-8 -*-

import re
import threading
import os
from os import path, sys, system
from time import sleep
from io import StringIO
from datetime import datetime

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
if parentdir not in sys.path:
    sys.path.insert(0, parentdir)

from utilities.deps import LazyConsole, resolve_symbol, unwrap_console

try:
    from rich.console import Console
    from rich.live import Live
    from rich.table import Table
    from rich.text import Text
except ImportError:
    Console = None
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

# Globals
threadLimiter = threading.BoundedSemaphore(2)
folder_path = ""
#console = Console()
console = LazyConsole(record=True)
table_data = []
table_lock = threading.Lock()
vrf = ""
choice = ""
all_route = {}
ip_keys = {}



def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock:
        table_data[index] = result

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index

    def run(self):
        threadLimiter.acquire()
        global all_route, ip_keys
        try:
            update_table(self.index, self.ip, "Checking...", "")

            remote_conn, status_check, _ = shareCommon.secure_ssh(self.ip)
            if not shareCommon.device_ip[self.ip]["status"]:
                update_table(self.index, self.ip, "Timeout", "-")
                
            else: 
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                update_table(self.index, self.ip, hostname, "Get routing...")

                query_success, route = shareCommon.query_route(remote_conn, hostname)
                status_msg = "▇▇▇▇ Done. ▇▇▇▇" if query_success else "Failed"
                update_table(self.index, self.ip, hostname, status_msg)

                all_route[hostname] = route
                ip_keys[self.ip] = hostname
                #hostname_list.append(hostname)

                if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()
            if not shareCommon.co_work:
                shareCommon.device_ip[self.ip]["last_execution"] = "Collect Routing Table"
            
        finally:
            threadLimiter.release()
            
def build_rich_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying routing information.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, status in table_data:
            if hostname.lower() == "timeout":
                ip_text       =  text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text =  text_cls("- Connection error -", style="italic on red", justify="left")
                status_text   =  shareCommon.format_cell("-", center_dash=True, align="center")
            else:
                ip_text       =  text_cls(ip, justify="left")
                hostname_text =  shareCommon.format_cell(hostname, align="left")
                status_text   =  shareCommon.format_cell(status, center_dash=True, align="center")

            table.add_row(ip_text, hostname_text, status_text)

    return table

def get_route(task=None, append_filename=""):
    # Main function to collect and display routing information from network devices with VRF support.
    #system(shareCommon.clear_screen)
    filename = f"0{shareCommon.file_version}-route_table{append_filename}.txt"
    
    shareCommon.rprint([("\n", "italic dim")], newline=False)
    if shareCommon.co_work:
        shareCommon.rprint([(" ", "italic dim")], newline=False)
    shareCommon.rprint([("↳ Querying routing information", "italic dim")], newline=False)
    shareCommon.delay_progress(dim=True)
    print("")

    global threadLimiter, table_data
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+---------------------------------------------------+
    #┃   IP Address     ┃    Hostname      ┃                       status                      ┃
    #+------------------+------------------+---------------------------------------------------+
    
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    for t in threads:
        t.start()
        sleep(0.3)

    live_cls = resolve_symbol(Live, "rich.live", "Live")
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    console_cls = resolve_symbol(Console, "rich.console", "Console")

    with live_cls(build_rich_table(), console=unwrap_console(console), refresh_per_second=2) as live:
        while any(t.is_alive() for t in threads):
            live.update(build_rich_table())
            sleep(0.5)
        live.update(build_rich_table())
        
    max_ip_width = max(len(ip) for ip in ip_keys)  # for ljust
    max_subnet_width = max(len(subnet) for routes in all_route.values() for subnet in routes)
    #max_type_width = max(len(d.get("Type", "-")) for routes in all_route.values() for d in routes.values())
    max_iface_width = max(len(d.get("Interface", "-")) for routes in all_route.values() for d in routes.values())
    
    console.export_text() ### Clear the recorded content
    if not shareCommon.co_work:
        shareCommon.rprint([("\n ↳ Processing routing table information", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        print("")
    for ip, hostname in ip_keys.items():
        
        routes = all_route.get(hostname, {})

        # Create a new table per device
        #┏━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
        #┃      IP       ┃              Hostname               ┃     VRF         ┃     Subnet      ┃ Type ┃ AD  ┃   Cost    ┃   Next-hop   ┃ Uptime ┃         Interface          ┃
        #┡━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩

        table_host = table_cls(show_header=True, header_style="bold")
        table_host.add_column("IP", justify="center", no_wrap=True)
        table_host.add_column("Hostname", justify="center", no_wrap=True)
        table_host.add_column("VRF", justify="center", no_wrap=True)
        table_host.add_column("Subnet", justify="center", no_wrap=True)
        table_host.add_column("Type", justify="center", no_wrap=True)
        table_host.add_column("Cost", justify="center", no_wrap=True)
        table_host.add_column("AD", justify="center", no_wrap=True)
        table_host.add_column("Next-hop", justify="center", no_wrap=True)
        table_host.add_column("Uptime", justify="center", no_wrap=True)
        table_host.add_column("Interface", justify="center", no_wrap=True)

        # First row will contain IP and hostname
        first = True
        lineIndex = 0
        for subnet, details in routes.items():
            route_type = details.get("Type", "-").strip()    # "-" if not found Type
            #padded_type = route_type.rjust(max_type_width)
            padded_type = route_type

            # Apply color styling to Type
            if route_type.startswith("OSPF") or route_type.startswith("OMP"):
                formatted_type = text_cls(padded_type, style="reverse yellow")
            elif route_type.startswith("BGP"):
                formatted_type = text_cls(padded_type, style="on green")
            elif route_type == "static":
                formatted_type = text_cls(padded_type, style="reverse blue")
                #formatted_type = Text(padded_type, style="bold black on blue")
            elif route_type == "connected":
                formatted_type = text_cls(padded_type, style="italic dim")
            elif route_type == "-":
                formatted_type = text_cls(padded_type, style="dim")
            else:
                formatted_type = padded_type

            def dim_if_dash(value, width=None):
                if value == "-":
                    return text_cls("-".rjust(width) if width else "-", style="italic dim")
                return value.rjust(width) if width else value

            row = [
                ip.ljust(max_ip_width) if first and lineIndex >= (len(routes)/2)-2 else "",
                hostname if first and lineIndex >= (len(routes)/2)-2 else "",
                details.get("VRF", "-").strip(),
                subnet.rjust(max_subnet_width),
                formatted_type,
                dim_if_dash(details.get("Cost", "-")),
                dim_if_dash(details.get("AD", "-")),
                dim_if_dash(details.get("Next-hop", "-")),
                dim_if_dash(details.get("Uptime", "-")),
                dim_if_dash(details.get("Interface", "-"), max_iface_width),
            ]
            table_host.add_row(*row)
            if lineIndex >= (len(routes)/2)-2:
                first = False
            lineIndex += 1

        if not shareCommon.co_work:
            console.print(table_host)

        # Prepare file path
        safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", str(hostname or "unknown"))
        safe_host = re.sub(r"\.{2,}", "_", safe_host).strip("._") or "unknown"
        safe_ip = re.sub(r"[^A-Za-z0-9_.-]", "_", str(ip or "unknown"))
        safe_ip = re.sub(r"\.{2,}", "_", safe_ip).strip("._") or "unknown"
        folder_path = f"{parentdir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}{safe_host}_{safe_ip}{shareCommon.os_slash}"
        os.makedirs(folder_path, exist_ok=True)
        file_name = f"{folder_path}{filename}"

        # Use a buffer console to capture table output
        buffer = StringIO()
        temp_console = console_cls(file=buffer, force_terminal=False)
        temp_console.print(table_host)  # render table into buffer

        # Get rendered text and write to file
        table_text = buffer.getvalue()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(file_name, "a", encoding="utf-8") as route_result:
            route_result.write(f"{timestamp}\n")
            route_result.write(table_text)
        
    if not shareCommon.co_work:
        ssh_pass = sum(1 for row in table_data if row[1].lower() not in ("checking...", "timeout") and "unknown" not in row[1].lower())
        ssh_fail = len(shareCommon.device_ip) - ssh_pass

        print_summary({
            "total_devices": len(shareCommon.device_ip),
            "ssh_pass": ssh_pass,
            "ssh_fail": ssh_fail,
        })

    shareCommon.rprint([("↳ 📁 The result has been saved to: ", "italic dim")], newline=True)
    #messageText = f"  {shareCommon.parentdir}{shareCommon.os_slash}{shareCommon.session_log_dir}{shareCommon.os_slash}{file_name}"
    messageText = f"  {parentdir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}(hostname_ip){shareCommon.os_slash}{filename}"
    for char in messageText:
        shareCommon.rprint([(char, "italic green")], newline=False)
        sleep(0.005)
    print("")
    
def print_summary(results):
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Print summary statistics for routing collection operation.
    if not results:
        print("No results to display.")
        return
    table = table_cls(show_header=True, header_style="bold italic")
    table.add_column("Summary", justify="left")
    table.add_column("Count", justify="right")
    table.add_row("Total devices", str(results["total_devices"]))
    table.add_row("SSH passed", str(results["ssh_pass"]))
    ssh_fail_str = f"[red]{results['ssh_fail']}[/red]" if results["ssh_fail"] else "0"
    table.add_row("SSH failure", ssh_fail_str)
    console.print(table)

def main():
    get_route()
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    q = resolve_symbol(questionary, "questionary")
    
    shareCommon.check_os()
    system(shareCommon.clear_screen)
    shareCommon.get_header("support")
    choice = q.select(
        "Select your function:",
        choices=[
            q.Choice("Onetime", shortcut_key="1"),
            q.Choice("Interval", shortcut_key="2"),
            q.Choice("Exit", shortcut_key="e"),
        ],
        qmark="",  # No question mark
        use_shortcuts=True,
        pointer="🔹",
    ).ask()
    if choice != "Exit":

        shareCommon.get_device_ip()

        if shareCommon.actionConfirm("\nDo you want to confirm"):
            if shareCommon.initialize():
                main()
    