# functions/functions/md5_check.py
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
filename = ""
signature = ""
require_load_inventory = False


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def execute_check_md5(index, ip, remote_conn, hostname, filename_check, md5_signature):
    #update_table(self.index, self.ip, hostname, f"Checking...{self.filename}", "")
    
    #Checking image already in dir
    command = f"dir | include {filename_check}"
    output, status_check , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", remove_command=True, timeout=120)
    
    if filename_check in output:
        update_table(index, ip, hostname, f"Calculating MD5...{filename_check}", "")
        target_file = f"{filename_check}.backup" if f"{filename_check}.backup" in output else filename_check
        command = f"verify /md5 {target_file} {md5_signature}"
        output, status_check, error = shareCommon.send_command(
            ip, hostname, remote_conn, command, f"{hostname}#", remove_command=True, timeout=120
        )       
        if ".done" in output.lower():
            if "error" not in output.lower():
                if not md5_signature:
                    md5_signature = shareCommon.remove_text_before(output, " = ", False).strip()
                    md5_signature = shareCommon.remove_text_after(md5_signature, f"{hostname}#", False).strip()
                    update_table(index, ip, hostname, md5_signature, "▇▇▇▇ Done. ▇▇▇▇")
                else:
                    update_table(index, ip, hostname, filename_check, "▇▇▇ Correct ▇▇▇")
            else:
                update_table(index, ip, hostname, f"🚫 {filename_check}", "▇▇▇ Failed. ▇▇▇")
        else:
            update_table(index, ip, hostname, f"🚫 {filename_check}", "▇▇▇ Failed. ▇▇▇")
        
    else:
        update_table(index, ip, hostname, f"🚫 Not found {filename_check} on device.", "▇▇▇ Skipped ▇▇▇")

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
                
                if hostname: 
                    update_table(self.index, self.ip, hostname, "Lookup image and signature...", "")

                    if require_load_inventory:
                        # === Load PID & serial if not cached ===
                        shareCommon.get_pid_sn(self.ip, remote_conn, hostname)
                        pid = shareCommon.device_ip[self.ip]["pid"]
                        # Get image information from inventory based on PID
                        self.filename, _, _, _, self.md5_signature = shareCommon.get_inventory_image(pid)

                    else:
                        # Use already provided install version
                        self.filename = filename
                        self.md5_signature = signature
                        update_table(self.index, self.ip, hostname, f"Checking...{self.filename}", "")

                    execute_check_md5(self.index, self.ip, remote_conn, hostname, self.filename, self.md5_signature)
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
    
    # Calculate MD5 verification statistics
    md5_pass = sum(1 for row in table_data if "passed" in row[3].lower())
    md5_fail = sum(1 for row in table_data if any(fail_msg in row[3].lower() for fail_msg in ["failed", "error", "not found"]))

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
    footer.add_row("SSH passed", str(ssh_pass))
    footer.add_row("SSH failure", f"[red]{ssh_fail}[/red]" if ssh_fail > 0 else "0")
    footer.add_row("MD5 passed", f"[green]{md5_pass}[/green]" if md5_pass > 0 else "0")
    footer.add_row("MD5 failed", f"[red]{md5_fail}[/red]" if md5_fail > 0 else "0")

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
        
def md5_verify(task="Check MD5"):
    global threadLimiter, table_data, require_load_inventory, choice, filename, ftpfilename, ftpvrf, signature, usevrf
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", ""] for ip in shareCommon.device_ip]
    # Table structure:
    # +------------------+------------------+------------------------------------------+----------------------+
    # |    IP Address    |     Hostname     |                 result                   |        Status        |
    # +------------------+------------------+------------------------------------------+----------------------+
    choice = task
    summon = task == "Summon"
    
    if choice == "Check MD5":

        while not (filename := input("\nEnter the filename: ").strip()):
            pass
        
        while True:
            signature = input("\n[Option] Enter the MD5 signature[Press enter to skip]: ").strip()
            if not signature:
                break
            else:
                if len(signature) != 32:
                    shareCommon.rprint([("Invalid MD5 signature. Please enter a valid 32-character MD5 hash.", "red")], newline=True)

                else:
                    break     
        
        require_load_inventory = False
        
    else:
        
        shareCommon.load_image()
        require_load_inventory = True
    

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
    
    md5_verify()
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
            q.Choice("Check MD5", shortcut_key="1"),
            q.Choice("Check MD5 new image", shortcut_key="2"),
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

    
