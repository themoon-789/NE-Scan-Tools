# functions/upload_file.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
#import os
from os import path, system, sys
import getpass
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
ftp_server = ""
ftp_user = ""
ftppass = ""
image_file = ""
ftpvrf = "default"
ftp_port = "22"
choice = ""



def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result

def execute_upload(index, ip, remote_conn, hostname, pid, image_file, image_type, image_size):
    task_status = "▇▇▇ Failed. ▇▇▇"

    # Check storage type
    shareCommon.type_storage(ip, remote_conn, hostname)
    if shareCommon.device_ip[ip]["storage_name"] != "Check Failed":
        storage_name = shareCommon.device_ip[ip]["storage_name"]
        update_table(index, ip, hostname, pid, image_file, storage_name, "Checking...")
    
        if choice == "Upload new image":
            # Check image already upload in device
            output, status_check , error = shareCommon.send_command(ip, hostname, remote_conn, f"dir | include {image_file}", f"{hostname}#", timeout=120)

            if image_file in output:
                if image_type == "IOS-XE":
                    if f'{image_file}.backup' in output:
                        update_table(index, ip, hostname, pid, f"{image_file}.backup already upload.", "-", "▇▇▇ Skipped ▇▇▇")
                        return
                update_table(index, ip, hostname, pid, f"{image_file} already upload.", "-", "▇▇▇ Skipped ▇▇▇")
                return

            else:
                update_table(index, ip, hostname, pid, image_file, storage_name, "Checking free space...")
                _, free, _ = shareCommon.get_storage_info(ip, remote_conn, hostname, storage_name)
                
                if isinstance(free, list):
                    free_space = free[0] if free else "-"
                else:
                    free_space = free

                try:
                    image_size_mb = round(int(image_size) / 1_000_000, 2)
                    free_space_val = float(str(free_space).replace("MB", "").strip())
                except (TypeError, ValueError):
                    update_table(index, ip, hostname, pid, "🚫 Error checking free space.", storage_name, task_status)
                    return

                if free_space_val > image_size_mb:
                    update_table(index, ip, hostname, pid, image_file, storage_name, "Uploading...")
                    upload_status, error = shareCommon.process_upload(ip, hostname, remote_conn, image_file, storage_name, ftpvrf)
                    if upload_status:
                        output, status_check , error = shareCommon.send_command(ip, hostname, remote_conn, f"dir | include {image_file}", f"{hostname}#", timeout=120)
                        if image_file in output:
                            update_table(index, ip, hostname, pid, image_file, storage_name, "▇▇ Completed ▇▇")
                        else:
                            update_table(index, ip, hostname, pid, "🚫 Error, upload uncompleted.", storage_name, "▇▇▇ Failed. ▇▇▇")
                    else:
                        update_table(index, ip, hostname, pid, error, storage_name, task_status)
                else:
                    update_table(index, ip, hostname, pid, "🚫 Not enough free space.", storage_name, task_status)
        else: 
            update_table(index, ip, hostname, pid, image_file, storage_name, "Uploading...")
            upload_status, error = shareCommon.process_upload(ip, hostname, remote_conn, image_file, storage_name, ftpvrf)
            if upload_status: 
                update_table(index, ip, hostname, pid, image_file, storage_name, "▇▇ Completed ▇▇")
            else: 
                update_table(index, ip, hostname, pid, error, storage_name, task_status)
    
    else: 
        update_table(index, ip, hostname, pid, "🚫 Error check storeage", "-", task_status)

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.image_file = ""
        self.image_type = ""
        self.image_size = ""
        self.inventory_valid = True
        
    def run(self):
        threadLimiter.acquire()
        
        try:
            update_table(self.index, self.ip, "Checking...", "", "", "", "")
            
            remote_conn, _, error = shareCommon.secure_ssh(self.ip)
            if shareCommon.device_ip[self.ip]["status"]:
                
                #if not shareCommon.device_ip[self.ip]["hostname"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                if hostname:
                    
                    update_table(self.index, self.ip, hostname, "Checking...", "", "", "")   

                    # ==================================== pid ==================================== #
                    shareCommon.get_pid_sn(self.ip, remote_conn, hostname)
                    pid = shareCommon.device_ip[self.ip]["pid"]
                    #update_table(self.index, self.ip, hostname, pid, serial) if pid else update_table(self.index, self.ip, hostname, "Unknown", "Unknown")
                    # ==================================== Check image ==================================== #
                    update_table(self.index, self.ip, hostname, pid, "Checking...", "", "")
                    #_, _, _, self.activate_release, _ = shareCommon.get_inventory_image(pid)

                    if choice == "Upload new image":
                        self.image_file, self.image_type, self.image_size, _, _ = shareCommon.get_inventory_image(pid)

                        if self.image_file != "-":
                            update_table(self.index, self.ip, hostname, pid, self.image_file, "Checking...", "")
                        else:
                            self.inventory_valid = False
                    else:
                        self.image_file = image_file
                        update_table(self.index, self.ip, hostname, pid, self.image_file, "Checking...", "")
                    if self.inventory_valid:
                        execute_upload(self.index, self.ip, remote_conn, hostname, pid, self.image_file, self.image_type, self.image_size)
                    else:
                        update_table(self.index, self.ip, hostname, pid, "🚫 Not found inventory image", "-", "▇▇▇ Failed. ▇▇▇")
                
                else: 
                    update_table(self.index, self.ip, "🚫 Unknown hostname error.", "-", "-", "-", "-")
                if shareCommon.is_ssh_alive(remote_conn):
                    remote_conn.close()
            else:
                shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-")
                #shareCommon.device_ip[self.ip]["status"] = False
                shareCommon.device_ip[self.ip]["progress"]["last_execution"] = "Upload"

        finally:
            threadLimiter.release()

def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Model", justify="center", width=18)
    table.add_column("Source Filename", justify="center", width=58)
    table.add_column("Destination", justify="center", width=11)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, pid, filename, storageName, status in table_data: #result = [ip, hostname, pid, image_file, storage_name, status]
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text          = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text    = text_cls(f'- {hostname} -', style="italic on red")
                pid_text         =  shareCommon.format_cell("-", align="center")
                filename_text    =  shareCommon.format_cell("-", align="center")
                storageName_text =  shareCommon.format_cell("-", align="center")
                status_text      =  shareCommon.format_cell("-", align="center")
                
            elif filename == "🚫 Not found inventory image":
                ip_text          =  text_cls(ip, justify="left")
                hostname_text    =  shareCommon.format_cell(hostname, align="left")
                pid_text         =  shareCommon.format_cell(pid, align="center")
                filename_text    =  shareCommon.format_cell(filename, center_dash=True, align="center", style="italic dim")
                storageName_text =  shareCommon.format_cell("-", align="center")
                status_text      =  shareCommon.format_cell(status, center_dash=True, align="center")

            else:
                ip_text          =  text_cls(ip, justify="left")
                hostname_text    =  shareCommon.format_cell(hostname, align="left")
                pid_text         =  shareCommon.format_cell(pid, align="center")
                filename_text    =  shareCommon.format_cell(filename, align="center")
                storageName_text =  shareCommon.format_cell(storageName, align="center")
                status_text      =  shareCommon.format_cell(status, center_dash=True, align="center")
                
            table.add_row(ip_text, hostname_text, pid_text, filename_text, storageName_text, status_text)

    return table
    
def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    # Build and return a footer table showing SSH connection and upload operation statistics.
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate upload operation statistics
    upload_pass = sum(1 for row in table_data if "completed" in row[5].lower())
    upload_fail = sum(1 for row in table_data if any(fail_msg in row[5].lower() for fail_msg in ["failed", "error", "not found"])) + ssh_fail

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("Upload passed", f"[green]{upload_pass}[/green]" if upload_pass > 0 else "0")
    footer.add_row("Upload failed", f"[red]{upload_fail}[/red]" if upload_fail > 0 else "0")

    return footer

def render_grouped_tables(threads):
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    #Render and return grouped tables for live display during baseline collection.
    if not shareCommon.co_work:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 146),
            build_footer_table()
        )
    else:
        return group_cls(
            build_main_table(),
            shareCommon.build_success(threads, 146)
        )
    
def upload(task=None):
    # Main function to upload image to remote servers
    global threadLimiter, table_data, choice, image_file, ftpvrf, usevrf
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+-------------------+-------------------------------------------+---------------------+--------------------+
    #|    IP Address    |     Hostname     |       Model       |              Source Filename              |     Destination     |       Status       |
    #+------------------+------------------+-------------------+-------------------------------------------+---------------------+--------------------+
    choice = task if task else choice

    
    shareCommon.rprint([("↳ Loading remote server information, please wait", "italic dim")], newline=False)
    shareCommon.delay_progress(dim=True)
    shareCommon.load_remote()

    # Prompt for FTP server IP
    while True:
        #system(shareCommon.clear_screen)
        #shareCommon.get_header("tool")

        while True:
            ftp_server = input(f"\nFTP Server IP [{shareCommon.ftp_server}]: ").strip()
            if ftp_server == "":
                ftp_server = shareCommon.ftp_server
                break
            elif re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ftp_server) and not any(char in ftp_server for char in ["!", "#"]):
                shareCommon.ftp_server = ftp_server
                break
            else:
                console.print("Invalid IP address format.", style="red")

        # Prompt for FTP username
        ftp_user_input = input(f"FTP Username [{shareCommon.ftp_user}]: ").strip()
        shareCommon.ftp_user = ftp_user_input if ftp_user_input else shareCommon.ftp_user

        # Prompt for FTP password
        masked_hint = "****" if shareCommon.ftp_pass else ""
        ftppass_input = getpass.getpass(f"FTP Password [{masked_hint}]: ").strip()
        shareCommon.ftp_pass = ftppass_input if ftppass_input else shareCommon.ftp_pass
            
        # Prompt for FTP Filename
        if task == "Upload file":
            while not (image_file := input("Filename: ").strip()):
                pass

        elif task == "Upload new image": 
            shareCommon.load_image()

        # Optional: VRF
        ftpvrf = input("VRF or VPN [default] [Optional]: ").strip()
        ftpvrf = "default" if not ftpvrf else ftpvrf
        #usevrf = bool(ftpvrf and ftpvrf != "10")

        # Optional: FTP Port
        while True:
            ftp_port = input("FTP Port [21] [Optional]: ").strip()
            if ftp_port:
                if ftp_port and re.match(r"^\d+$", ftp_port):
                    shareCommon.ftp_port = ftp_port
                    break
            else: 
                break
            
        #system(shareCommon.clear_screen)
        shareCommon.rprint([("\n↳ Summary File and Server..", "italic dim")], newline=True)
        shareCommon.rprint([("-----------------------------------------", "italic dim")], newline=True)
        shareCommon.rprint([("FTP Server     :", "italic dim"), (shareCommon.ftp_server, "italic dim")], newline=True)
        shareCommon.rprint([("FTP Username   :", "italic dim"), (shareCommon.ftp_user, "italic dim")], newline=True)
        masked_pass = "****" if shareCommon.ftp_pass else "-"
        shareCommon.rprint([("FTP Password   :", "italic dim"), (masked_pass, "italic dim")], newline=True)
        if task == "Upload file":
            shareCommon.rprint([("Image Filename :", "italic dim"), (image_file, "italic dim")], newline=True)
        shareCommon.rprint([("VRF or VPN     :", "italic dim"), (ftpvrf, "italic dim")], newline=True)
        shareCommon.rprint([("FTP Port       :", "italic dim"), (shareCommon.ftp_port, "italic dim")], newline=True)

        if not shareCommon.actionConfirm("\nDo you want to confirm?"):
            if not shareCommon.actionConfirm("Do you need to change again?"):
                exit(1)
        else:
            break

    if task == "Upload file":

        while True:
            shareCommon.rprint([("\nChecking if the file exists on the FTP server", "italic dim")], newline=False)
            shareCommon.delay_progress()
            file_exists, error = shareCommon.ftp_check_file_exists(image_file)
            if file_exists:
                shareCommon.rprint([("Done", "italic green")], newline=True)
                break
            console.print(f"[red]Error:[/red] {error}")
            if not shareCommon.actionConfirm("\nDo you want to modify the filename?") or not (image_file := input("Enter the correct filename: ").strip()):
                console.print("Filename cannot be empty or user aborted. Exiting.", style="red")
                exit(1)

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
    
    shareCommon.rprint([("\nCompleted", "italic")], newline=False)
    shareCommon.delay_progress(dim=False)
    shareCommon.rprint([("!", "italic")], newline=True)

def main():
    upload(choice)
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)
    
if __name__ == "__main__":
    
    q = resolve_symbol(questionary, "questionary")
    
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("tool")

    choice = q.select(
        "Select your function:",
        choices=[
            q.Choice("Upload file", shortcut_key="1"),
            q.Choice("Upload new image", shortcut_key="2"),
            q.Choice("Exit", shortcut_key="e"),
        ],
        qmark="",  # No question mark
        use_shortcuts=True,
        pointer="🔹",
    ).ask()

    if choice != "Exit":
        shareCommon.get_device_ip()
    
        if shareCommon.actionConfirm("\nDo you want to confirm?"):
            status = shareCommon.initialize()
            
            if status:
                main()
