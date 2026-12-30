# functions/baseline.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
import os
from os import path, system, sys
import re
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

try:
    from pytimedinput import timedInput
except ImportError:
    timedInput = None

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
table_data = []
table_lock = threading.Lock()
filename = ""
full_filename = ""
running_include = False
split_files = False
saveconfig=True
export=False

def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def run_command_show(index, remote_conn, hostname, ip, filename):
    global full_filename
    #file_version = 0
    baseline = ""
    status = True
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", str(hostname or "unknown"))
    safe_host = re.sub(r"\.{2,}", "_", safe_host).strip("._") or "unknown"
    safe_ip = re.sub(r"[^A-Za-z0-9_.-]", "_", str(ip or "unknown"))
    safe_ip = re.sub(r"\.{2,}", "_", safe_ip).strip("._") or "unknown"
    base_dir = shareCommon.resolve_writable_base(parentdir)
    folder_path = f"{base_dir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}{safe_host}_{safe_ip}{shareCommon.os_slash}"
    os.makedirs(folder_path, exist_ok=True)
    if split_files:
        split_files_path = f"{folder_path}{filename}-splitfiles{shareCommon.os_slash}"
        os.makedirs(split_files_path, exist_ok=True)
    while path.isfile(f"{folder_path}0{shareCommon.file_version}-baseline-{filename}.txt") or \
          path.isfile(f"{folder_path}0{shareCommon.file_version}-running-{filename}.txt"):
        shareCommon.file_version += 1
    full_filename = f"0{shareCommon.file_version}-baseline-{filename}.txt"
    if running_include:
        full_filename += f", 0{shareCommon.file_version}-running-{filename}.txt" if shareCommon.show_commands else f", 0{shareCommon.file_version}-running-{filename}.txt"
        
    if saveconfig:    
        status = shareCommon.save_config(ip, remote_conn, hostname)
        update_table(index, ip, hostname, "write memory", "Waiting...")
        if not status:
            update_table(index, ip, hostname, "write memory", "▇▇▇ Failed. ▇▇▇")
            shareCommon.device_ip[ip]["progress"]["on_progress"] = False
            return
    
    if not export: 
        if shareCommon.show_commands:
            with open(f"{folder_path}0{shareCommon.file_version}-baseline-{filename}.txt", 'w', encoding='utf-8') as logging:
                for command in shareCommon.show_commands:
                    clean_cmd = command.split("|")[0].replace("show ", "")

                    if "[concern]" in command: #------------------------------------------------------ concern log
                        concern_log = True
                        command = command.replace("[concern]", "")
                    else: concern_log = False

                    update_table(index, ip, hostname, clean_cmd, "Collecting...")
                    title = f"\n[{'=' * 20} {command.strip()} {'=' * 20}]\n"
                    vrf_list, split_output, default_route, default_arp = [], "", "", ""


                    if "ip" in command and ("route" in command or "arp" in command):
                        if "arp" in command:
                            update_table(index, ip, hostname, command, "Collecting...")
                            output, status , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False)
                            default_arp = output.replace(command, "").replace(hostname + "#", "")
                            baseline += title + default_arp

                        elif "route" in command:
                            update_table(index, ip, hostname, command, "Collecting...")
                            output, status , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False)
                            default_route = output.replace(command, "").replace(hostname + "#", "")
                            baseline += title + default_route

                        if not status: 
                            update_table(index, ip, hostname, command, "Timeout")
                            #shareCommon.device_ip[ip]["status"] = False
                            shareCommon.device_ip[ip]["progress"]["on_progress"] = False
                            break
                        else:
                            if concern_log:#------------------------------------------------------ concern log
                                with open(f"{folder_path}0{shareCommon.file_version}-concern-{filename}.txt", 'a', encoding='utf-8') as concern:
                                    concern.write(title + default_arp) if "arp" in command else concern.write(title + default_route)

                        if not vrf_list:
                            command_temp = "show vrf | include ipv"
                            output, status , error = shareCommon.send_command(ip, hostname, remote_conn, command_temp, f"{hostname}#", logging=False, check_error=False)
                            cleaned_output = output.replace(hostname + "#", "").replace("\r", "")

                            if status:
                                lines = cleaned_output.strip().split('\n')#[1:]  # Skip header

                                for line in lines:
                                    if "ipv" in line:
                                        if line.strip():
                                            name = line.strip().split()[0]
                                            if "Name" not in name:
                                                vrf_list.append(name)
                            else:
                                update_table(index, ip, hostname, "show vrf", "Timeout")
                                #shareCommon.device_ip[ip]["status"] = False
                                shareCommon.device_ip[ip]["progress"]["on_progress"] = False
                                break
                        for vrf in vrf_list:
                            parts = command.split()
                            insert_index = parts.index("ip")

                            if "route" in parts:
                                insert_index = parts.index("route")
                            elif "arp" in parts:
                                insert_index = parts.index("arp")

                            parts[insert_index + 1:insert_index + 1] = ["vrf", vrf]
                            new_command = " ".join(parts)
                            update_table(index, ip, hostname, new_command, "Collecting...")
                            output, status , error = shareCommon.send_command(ip, hostname, remote_conn, new_command, f"{hostname}#", logging=False, check_error=False)
                            output = output.replace(new_command, "").replace(hostname + "#", "")
                            split_output += output
                            baseline += f"\n[{'=' * 20} {new_command.strip()} {'=' * 20}]" + output

                            if not status: 
                                update_table(index, ip, hostname, new_command, "Timeout")
                                #shareCommon.device_ip[ip]["status"] = False
                                shareCommon.device_ip[ip]["progress"]["on_progress"] = False
                                break
                            else:
                                if concern_log:#------------------------------------------------------ concern log
                                    with open(f"{folder_path}0{shareCommon.file_version}-concern-{filename}.txt", 'a', encoding='utf-8') as concern:
                                        concern.write(f"\n[{'=' * 20} {new_command.strip()} {'=' * 20}]" + output)
                            sleep(0.2)

                    else:
                        update_table(index, ip, hostname, command, "Collecting...")
                        output, status , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False)
                        output = output.replace(command, "").replace(hostname + "#", "")
                        baseline += title + output

                        if not status: 
                            update_table(index, ip, hostname, command, "▇▇▇ Timeout ▇▇▇")
                            #shareCommon.device_ip[ip]["status"] = False   
                            shareCommon.device_ip[ip]["progress"]["on_progress"] = False
                            break
                        else:
                            if concern_log:#------------------------------------------------------ concern log
                                with open(f"{folder_path}0{shareCommon.file_version}-concern-{filename}.txt", 'a', encoding='utf-8') as concern:
                                    concern.write(title + output)
                        sleep(0.2)

                    if split_files:
                        command_temp = re.sub(r'[\\/:*?"<>|]+', '_', command.replace(" | ", "_").strip()).strip('.') or "command"
                        split_filename = f"{split_files_path}0{shareCommon.file_version}-{command_temp}.txt"
                        with open(split_filename, 'w', encoding='utf-8') as split:
                            split.write(default_arp + split_output if "arp" in command else split_output or output)
                logging.write(baseline)
            
            
            
            
            
            
    if status and running_include:
        with open(f"{folder_path}0{shareCommon.file_version}-running-{filename}.txt", 'w', encoding='utf-8') as runningConf:
            update_table(index, ip, hostname, "running-config", "Collecting...")
            output, status , error = shareCommon.send_command(ip, hostname, remote_conn, "show running-config", f"{hostname}#", logging=False, check_error=False)
            output = output.replace("show running-config", "!==================== show running-config ====================!").replace(hostname + "#", "")
            runningConf.write(output)
            if not status: 
                update_table(index, ip, hostname, "running-config", "▇▇▇ Failed. ▇▇▇")
                status = False
                shareCommon.device_ip[ip]["progress"]["on_progress"] = False
            else: 
                update_table(index, ip, hostname, "running-config", "▇▇ Completed ▇▇")
                
    elif status:
        update_table(index, ip, hostname, shareCommon.show_commands[-1], "▇▇ Completed ▇▇")
        #shareCommon.device_ip[ip]["status"] = True
        #shareCommon.device_ip[ip]["progress"]["on_progress"] = False
        
    return status

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index

    def run(self):
        threadLimiter.acquire()
        shareCommon.device_ip[self.ip]["progress"]["last_execution"] = "Collect Baseline"
        try:
            update_table(self.index, self.ip, "-", "-", "-")
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)
            
            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                update_table(self.index, self.ip, hostname, "Checking...", "")
                    
                if run_command_show(self.index, remote_conn, hostname, self.ip, filename): pass
                
                else:
                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                
                if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()

                if shareCommon.co_work:
                    if "before" in filename:
                        shareCommon.device_ip[self.ip]["progress"]["baseline_before"] = True
                    elif "after" in filename:
                        shareCommon.device_ip[self.ip]["progress"]["baseline_after"] = True
                        
            else:
                shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-")
                shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                #shareCommon.device_ip[self.ip]["hostname"] = "Timeout"
                
        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    """Build and return the main table for displaying baseline collection progress."""
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Command (show+)", justify="center", width=50)
    table.add_column("Status", justify="center", width=15)
    
    with table_lock:
        for ip, hostname, command, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text       =  text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text =  text_cls(f'- {hostname} -', style="italic on red")
                command_text  =  shareCommon.format_cell("-", align="center")
                status_text   =  shareCommon.format_cell(status, center_dash=True, align="center")
            else:
                ip_text       =  text_cls(ip, justify="left")
                hostname_text =  shareCommon.format_cell(hostname, align="left")
                command_text  =  shareCommon.format_cell(command, style="italic", align="center")
                status_text   =  shareCommon.format_cell(status, center_dash=True, align="center")

            table.add_row(ip_text, hostname_text, command_text, status_text)

            
    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    """Build and return a footer table showing SSH connection and baseline collection statistics."""
    total = len(shareCommon.device_ip)
    #ssh_pass = sum(1 for row in table_data if row[1].lower() not in ("checking...", "timeout") and "unknown" not in row[1].lower())
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    #ssh_fail = sum(1 for row in table_data if row[1].lower() in ("timeout",) or "unknown" in row[1].lower())
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate baseline collection statistics
    baseline_pass = sum(1 for row in table_data if "completed" in row[3].lower())
    baseline_fail = sum(1 for row in table_data if any(fail_msg in row[3].lower() for fail_msg in ["failed", "error", "not found"])) + ssh_fail
    #baseline_fail = total - baseline_pass

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Baseline passed", f"[green]{baseline_pass}[/green]" if baseline_pass > 0 else "0")
    footer.add_row("Baseline failed", f"[red]{baseline_fail}[/red]" if baseline_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 103),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 103)
        )
    
def collect_baseline(task=None, filename_summon="", write_mem=True):
    #Main function to collect baseline configuration from network devices.

    global threadLimiter, table_data, filename, running_include, split_files, saveconfig, export
    saveconfig = write_mem
    #summon = task == "Summon"
    export = task == "Export"

    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))

    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+-------------------------------------------------+----------------------+
    #|    IP Address    |     Hostname     |                  command[show+]                 |        status        |
    #+------------------+------------------+-------------------------------------------------+----------------------+

    if not export:
    
        if not shareCommon.co_work:
            shareCommon.rprint([("\nSplit files ", "italic yellow")], newline=False)
            split_files = shareCommon.actionConfirm("based on show commands?")
            if not any("running" in running.lower() for running in shareCommon.show_commands):
                shareCommon.rprint([("\nDo you want to collect ", ""), ('"show running-config"', "italic yellow")], newline=False)
                running_include = shareCommon.actionConfirm(" as well?")
        else:
            shareCommon.get_baseline_commands(printout=False)
            running_include = True
    else:
        running_include = True

    if not shareCommon.co_work:
        timed_input_fn = resolve_symbol(timedInput, "pytimedinput", "timedInput")
        filename, timedOut = timed_input_fn("\nEnter file name (example: before/after): ", timeout=(30 * 60))

        if timedOut:
            shareCommon.rprint([("Timeout while waiting for input.", "red")], newline=True)
            exit(1)
    else:
        filename = filename_summon
        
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

    shareCommon.rprint([("↳ 📁 The result has been saved to: ", "italic dim")], newline=True)
    base_dir = shareCommon.resolve_writable_base(parentdir)
    messageText = f"  {base_dir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}(hostname_ip){shareCommon.os_slash}{full_filename}"
    
    for char in messageText:
        shareCommon.rprint([(char, "italic green")], newline=False)
        sleep(0.005)
    print()
    if not shareCommon.co_work:
        shareCommon.rprint([("\nCompleted", "italic")], newline=False)
        shareCommon.delay_progress(dim=False)
        shareCommon.rprint([("!", "italic")], newline=True)

  
def main():
    """Entry point for baseline collection module."""
    # Collect baseline data
    collect_baseline()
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
        # Load baseline commands to execute
        system(shareCommon.clear_screen)
        shareCommon.get_baseline_commands()
        if shareCommon.actionConfirm("\nDo you want to confirm?"):
            status = shareCommon.initialize()

            if status:
                main()
            