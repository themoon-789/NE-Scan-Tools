# functions/check_acl_snmp.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
from os import path, system, sys
import threading
import re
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

def execute_snmp_com_check(index, ip, remote_conn, hostname):
    command = "show running-config | in snmp.*community"
    output, status_check, _ = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False, remove_command=True)
    if status_check:


        # Regex: capture community string and optional ACL name
        pattern = r"snmp-server community\s+(\S+)\s+(?:RO|RW)\s*(\S+)?"
        
        matches = re.findall(pattern, output)
        
        communities = []
        communities_acl = []
        idx = 0
        for comm, acl in matches:
            communities.append(comm)
            # If ACL name is missing or is numeric, replace with '-'
            if not acl or acl.isdigit():
                communities_acl.append('-')
            else:
                communities_acl.append("<- "+acl)
                shareCommon.highlight_yellow.append(acl)
                shareCommon.highlight_yellow.append(comm)
            idx += 1
        
        return communities, communities_acl
    else:
        err_msg = "🚫 Error, command to check SNMP community return fail."
        update_table(index, ip, hostname, err_msg, "▇▇▇▇ Error ▇▇▇▇", "-", "-")
        return err_msg, "▇▇▇▇ Error ▇▇▇▇"

def execute_acl_check(index, ip, remote_conn, hostname):

    command = "show ip access-lists | include access"
    output, status_check , _ = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False, remove_command=True)

    if status_check:
        shareCommon.highlight_yellow.append("Standard")
    
        # Regex: capture "Standard" or "Extended" and the ACL name
        pattern = r'(Standard|Extended)\s+IP access list\s+([^\s(]+)'

        matches = re.findall(pattern, output)

        # Separate into two lists
        acl_type = [m[0] for m in matches]
        acl_name = [m[1]+" ->" for m in matches]

        return acl_name, acl_type

    else:
        err_msg = "🚫 Error, command to check ACL return fail."
        update_table(index, ip, hostname, "-", "-", err_msg, "▇▇▇▇ Error ▇▇▇▇")
        return err_msg, "▇▇▇▇ Error ▇▇▇▇"

        
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.platform = "IOS"
        
        
    def run(self):
        threadLimiter.acquire()

        try:
            update_table(self.index, self.ip, "Checking...", "", "", "", "")
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)
            
            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                
                if hostname:
                    update_table(self.index, self.ip, hostname, "Checking...",  "", "", "")
                    snmp_community, snmp_community_acl = execute_snmp_com_check(self.index, self.ip, remote_conn, hostname)
                    update_table(self.index, self.ip, hostname, snmp_community,  snmp_community_acl, "Checking...", "Checking...")
                    acl_name, acl_type = execute_acl_check(self.index, self.ip, remote_conn, hostname)
                    update_table(self.index, self.ip, hostname, snmp_community, snmp_community_acl, acl_name, acl_type)
                        
                else:
                    update_table(self.index, self.ip, "🚫 Unknown hostname error.", "-", "-", "-", "-")
                    #shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
            
                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
                
            else:
                #shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-")
                #shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
 
        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying software set default progress.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("SNMP Communities", justify="center", width=16)
    table.add_column("Communities with ACL", justify="center", width=30)
    table.add_column("ACL Name", justify="center", width=30)
    table.add_column("ACL Type", justify="center", width=8)

    with table_lock:
        #for ip, hostname, communities, acl_name, acl_type in table_data:
        for idx, (ip, hostname, communities, communities_acl, acl_name, acl_type) in enumerate(table_data):
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text        = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text  = text_cls(f'- {hostname} -', style="italic on red")
            else:
                ip_text        = text_cls(ip, justify="left")
                hostname_text  = shareCommon.format_cell(hostname, align="left")
            communities_text   = shareCommon.format_style(communities, align="right") if isinstance(communities, list) else shareCommon.format_style(communities, align="center")
            communities_acl_text   = shareCommon.format_style(communities_acl, align="left") if isinstance(communities_acl, list) else shareCommon.format_style(communities_acl, align="center")
            acl_name_text      = shareCommon.format_style(acl_name, align="right") if isinstance(acl_name, list) else shareCommon.format_style(acl_name, align="center")
            acl_type_text      = shareCommon.format_style(acl_type, align="left") if isinstance(acl_type, list) else shareCommon.format_style(acl_type, align="center")    
              
            table.add_row(ip_text, hostname_text, communities_text, communities_acl_text, acl_name_text, acl_type_text)
            
            # --- add a dim separator after each row except last ---
            if idx < len(table_data) - 1:
                table.add_row(
                    text_cls("─" * 18, style="dim"),
                    text_cls("─" * 25, style="dim"),
                    text_cls("─" * 16, style="dim"),
                    text_cls("─" * 30,  style="dim"),
                    text_cls("─" * 30,  style="dim"),
                    text_cls("─" * 8, style="dim")
                )
    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Build and return a footer table showing SSH connection and set default operation statistics.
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
            shareCommon.build_success(threads, 128),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 128)
        )
    
def check_acl_snmp(task=None):
    # Main function to set default SD-WAN software version on network devices.
    global threadLimiter, table_data
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+--------------------+---------------------------+---------------------------+----------------------+
    #|    IP Address    |     Hostname     |  SNMP Communities  |  Communities with ACL     |        All ACL Name       |      ACL Type        |
    #+------------------+------------------+--------------------+---------------------------+---------------------------+----------------------+
    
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

def main():
    # Entry point for software upgrade confirm module.

    check_acl_snmp()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    
    
    #from show_current_version import current_version as current_version
    
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("support")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        status = shareCommon.initialize()
        
        if status:
            main()

#else:
#    from functions.show_current_version import current_version as current_version
