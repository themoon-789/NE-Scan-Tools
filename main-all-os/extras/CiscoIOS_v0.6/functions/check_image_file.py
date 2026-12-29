# functions/check_image_file.py
# -*- coding: utf-8 -*-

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
console = LazyConsole(record=True)
table_data = []
table_lock = threading.Lock()


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def execute_check_image_file(index, ip, hostname, remote_conn):
    shareCommon.check_stack(ip, remote_conn, hostname)
    update_table(index, ip, hostname, "Checking...", "Checking...", "Checking...")
    
    if not shareCommon.device_ip[ip]["properties"]["stack_switch"]:
        switch_number = "-"
    else: 
        switch_number, _, _, _ = shareCommon.get_pid_sn(ip,remote_conn, hostname)
    update_table(index, ip, hostname, switch_number, "Checking...", "Checking...")
    
    # ----- list storage name ----- 
    shareCommon.type_storage(ip, remote_conn, hostname)
    if not shareCommon.device_ip[ip]["properties"]["stack_switch"]:
        storage_name = shareCommon.device_ip[ip]["storage_name"]
    else:
        props = shareCommon.device_ip[ip]["properties"]
        switch_info = props.get("switch_number", {})
        if props.get("stack_switch", False) and switch_info:
            storage_name = []
            for num, sw in switch_info.items():
                storage_name.append(sw.get("storage_name"))
    update_table(index, ip, hostname, switch_number, storage_name, "Checking...")

    # ----- List file in storage ----- 
    if not shareCommon.device_ip[ip]["properties"]["stack_switch"]:
        command = "dir | include -universal|.bin"
        output, status, error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60)
        if status:
            image_file = []
            for line in output.splitlines():
                line = line.strip()
                if "-universal" in line:
                    image_file.append(line.split()[-1])
                    #storage_name = f"{storage_name}\n"
            update_table(index, ip, hostname, switch_number, storage_name, image_file)
        else: 
            update_table(index, ip, hostname, switch_number, storage_name, "🚫 Failed to list images")
    
    else: 
        props = shareCommon.device_ip[ip]["properties"]
        switch_info = props.get("switch_number", {})
        if props.get("stack_switch", False) and switch_info:
            storage_name = []
            for num, sw in switch_info.items():
                storage_name.append(sw.get("storage_name"))
            storage_name_temp = storage_name
            image_file = []
            for storage in storage_name_temp:
                pos = storage_name_temp.index(storage)  # find index of "storage" 
                
                command = f"dir {storage} | include -universal|.bin"
                output, status, error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", timeout=60)
                if status:
                    #image_file = []
                    for line in output.splitlines():
                        line = line.strip()
                        if "-universal" in line:
                            image_file.append(f"{storage}{line.split()[-1]}")
                            storage_name.insert(pos + 1, " ")
                            switch_number.insert(pos + 1, " ")
                            #storage_name.append("  ")
                    # remove last list in storage_name
                    storage_name.pop(pos + 1)
                    switch_number.pop(pos + 1)
                
            update_table(index, ip, hostname, switch_number, storage_name, image_file)
            
    return image_file

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        
    def run(self):
        threadLimiter.acquire()
        try:
            update_table(self.index, self.ip, "-", "-", "-", "-")
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)

            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                execute_check_image_file(self.index, self.ip, hostname, remote_conn)
                
                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
                
            else:
                shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-")

        finally:
            threadLimiter.release()
            
def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=15)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Switch Number", justify="center", width=13)
    table.add_column("Storage Name", justify="center", width=14)
    table.add_column("Image files", justify="center", width=40)

    with table_lock:
        for idx, (ip, hostname, switch_number, storage_name, image_file) in enumerate(table_data):
            
            # --- row content ---
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text              = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text        = text_cls(f'- {hostname} -', style="italic on red")
                switch_number_text   = shareCommon.format_cell("-", align="center")
                storage_name_text    = shareCommon.format_cell("-", align="center")
                image_file_text      = shareCommon.format_cell("-", align="center")

            else:
                ip_text              = text_cls(ip, justify="left")
                hostname_text        = shareCommon.format_cell(hostname, align="left")  
                switch_number_text   = shareCommon.format_style(switch_number)
                storage_name_text    = shareCommon.format_style(storage_name)
                image_file_text      = shareCommon.format_style(image_file, align="left")

            table.add_row(ip_text, hostname_text, switch_number_text, storage_name_text, image_file_text)
            
            # --- add a dim separator after each row except last ---
            if idx < len(table_data) - 1:
                table.add_row(
                    text_cls("─" * 15, style="dim"),
                    text_cls("─" * 25, style="dim"),
                    text_cls("─" * 13, style="dim"),
                    text_cls("─" * 14, style="dim"),
                    text_cls("─" * 40,  style="dim"),
                )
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
            shareCommon.build_success(threads, 105),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 105)
        )

def check_image_file(task=None):
    global threadLimiter, table_data

    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+--------------+-----------------+--------------+--------------+-----------------+
    #|    IP Address    |     Hostname     |Switch number |  Storage Name   |                Image files                    |
    #+------------------+------------------+--------------+-----------------+--------------+--------------+-----------------+
    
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
    check_image_file()
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":
    shareCommon.check_os()
    system(shareCommon.clear_screen)
    shareCommon.get_header("devices")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        if shareCommon.initialize():
            main()

    
