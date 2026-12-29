# functions/monitoring.py
# -*- coding: utf-8 -*- 

#import time
import threading
import socket
from os import path, sys, system
from time import sleep
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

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
    from rich.panel import Panel
    from rich.text import Text
except ImportError:
    Console = None
    Group = None
    Live = None
    Table = None
    Panel = None
    Text = None

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios
table_lock = threading.Lock()
INTERVAL = 5  # seconds
console = LazyConsole()



def check_all(ip):
    """Perform comprehensive connectivity check (ICMP, SSH, Telnet) on a device."""
    
    return (ip, shareCommon.icmp_ping(ip), shareCommon.check_ssh(ip), shareCommon.check_telnet(ip))
    
def build_main_table(results):
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying monitoring results.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("ICMP", justify="center", min_width=8)
    table.add_column("SSH", justify="center", min_width=8)
    table.add_column("Telnet", justify="center", min_width=8)
    
    status_circle = ""
    
    with table_lock:
        for ip, ping_status, ssh_status, telnet_status in results:

            ping = ping_status.lower()
            ssh = ssh_status.lower()
            telnet = telnet_status.lower()


            if any("skip" in s for s in [ping, ssh, telnet]):
                status_circle = "⛔"
            elif all("-" in s for s in [ping, ssh, telnet]):
                status_circle = "🔴"
            elif all("⬆" in s for s in [ping, ssh, telnet]) :
                status_circle = "🟢"

            elif any("⬆" in s for s in [ping, ssh, telnet]):
                up_set = {name for name, val in zip(["ping", "ssh", "telnet"], [ping, ssh, telnet]) if "⬆" in val}
                status_circle = "🟡" if len(up_set) == 1 else "🔵"

            ip_text             =  text_cls(f"{status_circle} {ip}", style="", justify="left")
            ping_status_text    =  shareCommon.format_cell(ping_status, center_dash=True, align="center")
            ssh_status_text     =  shareCommon.format_cell(ssh_status, center_dash=True, align="center")
            telnet_status_text  =  shareCommon.format_cell(telnet_status, center_dash=True, align="center")

            table.add_row(ip_text, ping_status_text, ssh_status_text, telnet_status_text)

    return table

def build_summary_table(results):
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    """Build and return a summary table showing status counts."""
    summary_table = table_cls(show_header=True, header_style="bold", expand=False)
    summary_table.add_column("Status", justify="center", min_width=9)
    summary_table.add_column("ICMP", justify="center", min_width=7)
    summary_table.add_column("SSH", justify="center", min_width=7)
    summary_table.add_column("Telnet", justify="center", min_width=7)
    #summary_table.add_column("Total", justify="center", min_width=7)

    with table_lock:
        # Count UP status for each service
        icmp_up = sum(1 for r in results if r[1].lower() == "⬆")
        ssh_up = sum(1 for r in results if r[2].lower() == "⬆")
        telnet_up = sum(1 for r in results if r[3].lower() == "⬆")
        
        # Count DOWN status for each service
        icmp_down = sum(1 for r in results if r[1].lower() == "-")
        ssh_down = sum(1 for r in results if r[2].lower() == "-")
        telnet_down = sum(1 for r in results if r[3].lower() == "-")
        
        # Count ERROR status for each service
        icmp_error = sum(1 for r in results if "error" in r[1].lower())
        ssh_error = sum(1 for r in results if "error" in r[2].lower())
        telnet_error = sum(1 for r in results if "error" in r[3].lower())
        
        total_devices = len(results)
        
        # Add rows with status counts
        summary_table.add_row(
            text_cls("Up"),
            text_cls(str(icmp_up), justify="center"),
            text_cls(str(ssh_up), justify="center"),
            text_cls(str(telnet_up), justify="center")
            #Text(str(total_devices), justify="center")
        )
        
        summary_table.add_row(
            text_cls("Down"),
            text_cls(str(icmp_down), style="red" if icmp_down > 0 else "white"),
            text_cls(str(ssh_down), style="red" if ssh_down > 0 else "white"),
            text_cls(str(telnet_down), style="red" if telnet_down > 0 else "white")
            #Text("-")
        )
        
        if icmp_error > 0 or ssh_error > 0 or telnet_error > 0:
            summary_table.add_row(
                text_cls("Error"),
                text_cls(str(icmp_error), style="red" if icmp_error > 0 else "white"),
                text_cls(str(ssh_error), style="red" if ssh_error > 0 else "white"),
                text_cls(str(telnet_error), style="red" if telnet_error > 0 else "white")
                #Text("-")
            )
    
    return summary_table

def monitor(task=None):
    # Main monitoring function providing real-time connectivity status updates.
    live_cls = resolve_symbol(Live, "rich.live", "Live")
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    panel_cls = resolve_symbol(Panel, "rich.panel", "Panel")
    
    always_on = task == "AlwaysOn"
    
    if always_on:
        shareCommon.launching_start()
        shareCommon.rprint([("start", "italic yellow")], newline=True)
    
    try:
        with live_cls(console=unwrap_console(console), refresh_per_second=15) as live:
            while True:
                with ThreadPoolExecutor(max_workers=20) as executor:
                    results = list(executor.map(check_all, shareCommon.device_ip))

                timestamp = datetime.now().strftime("%Y-%m-%d [yellow italic]%H[/yellow italic]:[yellow italic]%M[/yellow italic]:[yellow italic]%S[/yellow italic]")
                table = build_main_table(results)
                summary = build_summary_table(results)

                all_ping_up = all(r[1] == "⬆" or r[1] == "▇ skip ▇" for r in results)
                all_ssh_up = all(r[2] == "⬆" or r[2] == "▇ skip ▇" for r in results)

                if  not always_on and all_ping_up and all_ssh_up:
                    footer_text = (
                        f"Real-time Monitor Interval: "
                        f"[dim italic]{INTERVAL} seconds[/dim italic]\n"
                        f"Protocol: [dim italic]ICMP Ping, SSH & Telnet[/dim italic]\n"
                        f"Timestamp: {timestamp} - [italic green]ALL DEVICES UP![/italic green]"
                    )
                    layout = group_cls(table, summary, panel_cls(footer_text, expand=False))
                    live.update(layout)
                    break

                # Default case (AlwaysOn or not all devices up)
                footer_text = (
                    f"Real-time Monitor Interval: "
                    f"[dim italic]{INTERVAL} seconds[/dim italic]\n"
                    f"Protocol: [dim italic]ICMP Ping, SSH & Telnet[/dim italic]\n"
                    f"Timestamp: {timestamp} [yellow](Ctrl+C to stop)[/yellow] "
                )
                layout = group_cls(table, summary, panel_cls(footer_text, expand=False))
                live.update(layout)
                sleep(INTERVAL)
                
    except KeyboardInterrupt:
        shareCommon.rprint([("\n↳ Monitoring stopped by user.", "italic dim")], newline=False)

def main():
    # Entry point for monitoring module.
    
    monitor(task="AlwaysOn")
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)
    
            
if __name__ == "__main__":

    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("monitor")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        main()

