# functions/functions/software_install.py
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

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
table_data = []
table_lock = threading.Lock()
image_filename = ""
require_load_inventory = False


def update_table(index, ip, hostname, *args):
    # Global function to update table data with thread safety.
    result = [ip, hostname, *args]
    with table_lock: table_data[index] = result
        
def execute_install_image(index, ip, remote_conn, hostname, image_filename, release, platform, image_size):
    update_table(index, ip, hostname, release, platform, "In progress...", "")
    ssh_conn = remote_conn
    shareCommon.type_storage(ip, ssh_conn, hostname)
    storage_name = shareCommon.device_ip[ip]["storage_name"]

    def result_install(msg, status):
        if status:
            update_table(index, ip, hostname, release, platform, msg, status)
            shareCommon.device_ip[ip]["progress"]["software"]["installed"] = release
        else:
            update_table(index, ip, hostname, release, platform, msg, "▇▇▇ Failed. ▇▇▇")
            shareCommon.device_ip[ip]["progress"]["on_progress"] = False
            
    def check_image_file_upload():
        command = "dir | include bin"
        output, _, _ = shareCommon.send_command(ip, hostname, ssh_conn, command, f"{hostname}#", remove_command=True, timeout=20)
        if image_filename in output:
            update_table(index, ip, hostname, release, platform, "Installing...", "")
            return True 
        else: 
            result_install(f"🚫 Error: not found image file {image_filename} upload", "▇▇▇ Failed. ▇▇▇")
            return False
        
    if platform == "IOS":
        update_table(index, ip, hostname, release, platform, "Checking Image file...", "")
        valid_image_file_upload = check_image_file_upload()
        if valid_image_file_upload:
            status_install, error = shareIOS.install(ip, ssh_conn, hostname, image_filename, storage_name) 
            if status_install:
                result_install(f"✅ Release {release} install suscessful.", "▇▇ Completed ▇▇")
                shareCommon.device_ip[ip]["progress"]["software"]["installed"] = release
            else:
                result_install(f"🚫 Install fail error {error}", "▇▇▇ Failed. ▇▇▇")

    elif platform == "IOS-XE":
        # ------ Verify current version ------ #
        command  = "show install summary"
        output, status, _ = shareCommon.send_command(ip, hostname, ssh_conn, command, f"{hostname}#", remove_command=True, timeout=20)
        if status:
            if release in output.replace("0", ""):
                result_install(f"Release {release} already install...", "▇▇▇ Skipped ▇▇▇")
            else:
                # ------ Verify image file has been uploaded ------ #
                valid_image_file_upload = check_image_file_upload()
                if valid_image_file_upload:   
                    # ------ Verify storage minimum require (image_size + 200MB) ------ #
                    update_table(index, ip, hostname, release, platform, "Verify storage minimum require (image_size + 100MB)...", "")
                    if not shareCommon.device_ip[ip]["properties"]["stack_switch"]:
                        storage_name_list = shareCommon.device_ip[ip]["storage_name"]
                    else:
                        props = shareCommon.device_ip[ip]["properties"]
                        switch_info = props.get("switch_number", {})
                        if props.get("stack_switch", False) and switch_info:
                            storage_name_list = []
                            for num, sw in switch_info.items():
                                storage_name_list.append(sw.get("storage_name"))
                
                    _, free_space, _ = shareCommon.get_storage_info(ip, ssh_conn, hostname, storage_name_list)
                    switch_index = 0
                    # Get the switch numbers as a list
                    switch_numbers = list(shareCommon.device_ip[ip]["properties"]["switch_number"].keys())
                    value = int(image_size)
                    image_size_int = round(value / 1_000_000, 1)
                    valid_storage = True
                    for free in free_space:
                        if free != "-" :
                            free_int = round(float(free))
                            if free_int < image_size_int+200: 
                                valid_storage = False
                                result_install(f"🚫 Error: There is not enough free on flash-{switch_numbers[switch_index]}: {free_int}", "▇▇▇ Failed. ▇▇▇")
                                break
                        switch_index += 1
                    
                    if valid_storage:
                        update_table(index, ip, hostname, release, platform, "Expanding and installing the package...", "")
                        command = f"install add file {storage_name}{image_filename}"
                        output, status_task, error = shareCommon.send_command(ip, hostname, ssh_conn, command, f"{hostname}#", remove_command=True, timeout=240)
                        
                        if status_task: # ----- Install Pass
                    
                            output, _, _ = shareCommon.send_command(ip, hostname, ssh_conn, "show install summary", f"{hostname}#", remove_command=False, timeout=20)
                            if release in output.replace("0", ""):
                                result_install(f"✅ Release {release} install suscessful.", "▇▇ Completed ▇▇")
                            else:
                                result_install(f"🚫 Failed to install the release {release}", "▇▇▇ Failed. ▇▇▇")
                        else: 
                            if not status_task:
                                command_fail = "Command execution failed due to error in output" in error
                                if command_fail:
                                    result_install(f"🚫 Error during install the release {release}", "▇▇▇ Failed. ▇▇▇")
                                else: 
                                    result = f"{error}. Retrying background installation check..."
                                    if shareCommon.is_ssh_alive(ssh_conn):
                                        ssh_conn.close()
                                    ssh_conn, _, _ = shareCommon.secure_ssh(ip)
                                    command = "show install summary"
                                    count = 1
                    
                                    while True:
                                        output, _, _ = shareCommon.send_command(ip, hostname, ssh_conn, command, f"{hostname}#", remove_command=False, logging=False, timeout=120)
                                        if release in output.replace("0", ""):
                                            result_install(f"✅ Release {release} has been installed", "▇▇ Completed ▇▇")
                                            break
                                        
                                        sleep(10)
                                        result = f"{error}. Retrying background installation check...({count})"
                                        update_table(index, ip, hostname, release, platform, result, "")
                    
                                        if count > 60:
                                            result_install(f"Failed to install the release {new_installed_release}", "▇▇▇ Failed. ▇▇▇")
                                            break
                                        
                                        count += 1
                            
        else: 
            result_install(f"🚫 Error: Cannot verify current image installed", "▇▇▇ Failed. ▇▇▇")
    else: 
        result_install(f"🚫 Unknown install mode of device", "▇▇▇ Failed. ▇▇▇")

class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index
        self.new_image_filename = ""
        self.platform = ""
        self.release = ""
        self.image_size = ""

    def run(self):
        threadLimiter.acquire()
            
        try:
            update_table(self.index, self.ip, "Checking...", "", "", "", "")
            
            if shareCommon.device_ip[self.ip]["status"] and shareCommon.device_ip[self.ip]["progress"]["on_progress"]:
                remote_conn, _, error = shareCommon.secure_ssh(self.ip)
                shareCommon.device_ip[self.ip]["progress"]["last_execution"] = "Install"
                
                if shareCommon.device_ip[self.ip]["status"]:
                    hostname = shareCommon.get_hostname(self.ip, remote_conn)
                    
                    if hostname: 
                        update_table(self.index, self.ip, hostname, "Checking...", "Checking...", "Checking...", "Checking...") 
                        
                        if require_load_inventory:
                                # ==================================== pid ==================================== #
                                shareCommon.get_pid_sn(self.ip, remote_conn, hostname)
                                pid = shareCommon.device_ip[self.ip]["pid"]
                                self.new_image_filename, self.platform, self.image_size, self.release, _ = shareCommon.get_inventory_image(pid)#image_name, image_type, image_size, release, md5
                                if self.new_image_filename == "-" : # Return "-" if not found image file in inventory file
                                    update_table(self.index, self.ip, hostname, "Invalid", "-", "🚫 Cannot find a matching image in the inventory file.", "▇▇▇ Failed. ▇▇▇")
                                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False

                        else: 
                            self.new_image_filename = image_filename
                            status, version_info = shareCommon.show_version(self.ip, hostname, remote_conn)
                            if status:
                                self.platform = "IOS" if version_info["mode"] == "Bundle" else "IOS-XE"
                                #if self.platform:
                                match = re.search(r'(?:universalk9|universal)\.(\d+\.\d+\.\w+)', self.new_image_filename)
                                if match :
                                    self.release = match.group(1)
                                    #update_table(self.index, self.ip, hostname, self.release, self.platform, "Waiting...", "Waiting...")
                                else:
                                    update_table(self.index, self.ip, hostname, self.release, f'🚫 Image filename "{self.new_image_filename}" is not support.', "▇▇ unsupport ▇▇")
                                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                                    return

                        execute_install_image(self.index, self.ip, remote_conn, hostname, self.new_image_filename, self.release, self.platform, self.image_size)

                        if self.release not in shareCommon.target_release:
                            shareCommon.target_release.append(self.release)
                        
                        shareCommon.device_ip[self.ip]["target_version"] = self.release

                    else:
                        update_table(self.index, self.ip, "🚫 Unknown hostname error.", "-", "-", "-", "-")
                        shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
                
                    if shareCommon.is_ssh_alive(remote_conn):
                        remote_conn.close()
                else:
                    shareCommon.device_ip[self.ip]["error"] = error.replace(f'{self.ip}: ', "")
                    update_table(self.index, self.ip, shareCommon.device_ip[self.ip]["error"], "-", "-", "-", "-")
                    shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
               
            else:
                ip_info = shareCommon.device_ip[self.ip]
                hostname = ip_info["hostname"] if ip_info["hostname"] else ip_info["error"]
                last_exec = ip_info["progress"]["last_execution"]
            
                message = f' Skipped — Failure in earlier step: “{last_exec}”.' if last_exec else "Timeout"
            
                update_table(
                    self.index,
                    self.ip,
                    hostname,
                    "-",
                    "-",
                    message,
                    "▇▇▇ Skipped ▇▇▇"
                )
                shareCommon.device_ip[self.ip]["progress"]["on_progress"] = False
               
        finally:
            threadLimiter.release()
            
def build_main_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    text_cls = resolve_symbol(Text, "rich.text", "Text")
    # Build and return the main table for displaying software install progress.
    table = table_cls(show_header=True, header_style="bold", expand=False)
    table.add_column("IP Address", justify="center", width=18)
    table.add_column("Hostname", justify="center", width=25)
    table.add_column("Target Release", justify="center", width=20)
    table.add_column("Platform", justify="center", width=9)
    table.add_column("Result", justify="center", width=58)
    table.add_column("Status", justify="center", width=15)

    with table_lock:
        for ip, hostname, installed_release, platform, result, status in table_data:
            
            if not shareCommon.device_ip[ip]["status"] and shareCommon.device_ip[ip]["error"] and hostname != "-" :
                ip_text                         = text_cls("🔴 "+ip, style="italic", justify="left")
                hostname_text                   = text_cls(f'- {hostname} -', style="italic on red")
                installed_release_text          = shareCommon.format_cell("-", center_dash=True, align="center")
            else:
                ip_text                         = text_cls(ip, justify="left")
                hostname_text                   = shareCommon.format_cell(hostname, align="left")
                if installed_release.lower()    == "invalid":
                    installed_release_text      = text_cls("Invalid", style="italic on yellow")
                else:
                    installed_release_text      = shareCommon.format_cell(installed_release, center_dash=True, align="center")
            platform_text                       = shareCommon.format_cell(platform, center_dash=True, align="center")
            result_text                         = shareCommon.format_style(result, align="left") if isinstance(result, list) else shareCommon.format_style(result, align="center")
            status_text                         = shareCommon.format_cell(status, center_dash=True, align="center")    
            
            table.add_row(ip_text, hostname_text, installed_release_text, platform_text, result_text, status_text)

    return table

def build_footer_table():
    table_cls = resolve_symbol(Table, "rich.table", "Table")
    group_cls = resolve_symbol(Group, "rich.console", "Group")
    """Build and return a footer table showing SSH connection and MD5 verification statistics."""
    total = len(shareCommon.device_ip)
    ssh_pass = sum(1 for row in table_data if shareCommon.device_ip[row[0]]["hostname"])
    ssh_fail = sum(1 for row in table_data if not shareCommon.device_ip[row[0]]["status"] and shareCommon.device_ip[row[0]]["error"])
    
    # Calculate MD5 verification statistics
    #install_pass = sum(1 for row in table_data if "passed" in row[3].lower())
    #install_fail = sum(1 for row in table_data if any(fail_msg in row[3].lower() for fail_msg in ["failed", "error", "not found"]))

    footer = table_cls(show_header=True, header_style="bold italic", expand=False)
    footer.add_column("Summary", justify="left", style="")
    footer.add_column("Count", justify="right", style="")

    footer.add_row("Total devices", str(total))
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
        
def install_image(task=None):
    # Main function to install SD-WAN software version on network devices.
    global threadLimiter, table_data, require_load_inventory, image_filename
    
    shareCommon.co_work = True
    snapshot_route = False
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    table_data = [[ip, "", "", "", ""] for ip in shareCommon.device_ip]
    #+------------------+------------------+----------------------+--------+-------------------+----------------------+
    #|    IP Address    |     Hostname     |   Target Release     |  mode  |         Result    |        Status        |
    #+------------------+------------------+----------------------+--------+-------------------+----------------------+

    steps = 1
    install = task == "Install"
    install_and_activate = task == "Install & Activate"

    if not shareCommon.actionConfirm('\nDo you want to install the release matched in the inventory file?'):
        image_filename = ""
        while not image_filename:
            image_filename = input("\nPlease enter the filename you want to install (e.g., image.bin): ").strip()
            print(image_filename)

            while ".bin" not in image_filename:
                shareCommon.rprint([("\nInvalid input. Please enter a valid .bin filename: ", "italic red")], newline=False)
                image_filename = input("").strip()

        require_load_inventory = False
    else:
        shareCommon.load_image()
        require_load_inventory = True

    #shareCommon.co_work = False
    
    if install_and_activate:
        #shareCommon.co_work = True
        shareCommon.rprint([(" ", "")])
        shareCommon.rprint([("-" * 80, "")])
        shareCommon.rprint([("These steps are performed ", "")], newline=False)
        shareCommon.rprint([("automatically ", "italic yellow")], newline=False)
        shareCommon.rprint([("when you choose ", "")], newline=False)
        shareCommon.rprint([("“Install and Activate.” ", "yellow")], newline=True)
        shareCommon.rprint([("[Remark] Please review and understand the workflow:", "")])
        shareCommon.rprint([("-" * 80, "")])
        shareCommon.rprint([("  └ Collect baseline before upgrade.", "")])
        shareCommon.rprint([("  └─ (Optional) Snapshot routing before upgrade.", "")])
        #shareCommon.rprint([("  └── Clean/Remove unused software.", "")])
        shareCommon.rprint([("  └── Install software(setting boot .bin for Cisco IOS).", "")])
        #shareCommon.rprint([("  └─── Set the default version.", "")])
        #shareCommon.rprint([("  └─── Enable Telnet and save configuration.", "")])
        shareCommon.rprint([("  └─── Activate the new version(reboot with delay 60 sec for Cisco IOS).", "")])
        shareCommon.rprint([("  (Delay 90 seconds)", "italic dim")])
        shareCommon.rprint([("  └──── Monitor device status (Ping, SSH and Telnet).", "")])
        shareCommon.rprint([("  └───── Commit the upgrade(Only IOS-XE).", "")])
        shareCommon.rprint([("  └────── (Optional) Disable Telnet (Only SSH working)", "")])
        shareCommon.rprint([("  └─────── Save configuration after upgrade.", "")])
        shareCommon.rprint([("  └──────── (Optional) Snapshot routing after upgrade.", "")])
        shareCommon.rprint([("  └───────── (Optional) Collect baseline after upgrade.", "")])
        shareCommon.rprint([("-" * 80, "")])
        if not shareCommon.actionConfirm('\nDo you want to continue?'):
            return
    
        ## Collect baseline before install ##
        shareCommon.rprint([(f"\n↳ Step{steps}. Collect baseline before install", "italic blue")], newline=False)
        shareCommon.delay_progress(dim=False, color="blue")
        shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        collect_baseline(filename_summon="before-upgrade", write_mem=False)
        steps += 1
    
        ## Snapshot routing ##
        if shareCommon.actionConfirm("\n(Optional) Do you want to take a routing snapshot before the upgrade?"):
            snapshot_route = True
            shareCommon.rprint([(f"\n↳ Step{steps}. Snapshot routing before upgrade", "italic blue")], newline=False)
            shareCommon.delay_progress(dim=False, color="blue")
            export_routing(append_filename="_before")
            steps += 1
            
        ## Install
        shareCommon.rprint([(f"\n↳ Step{steps}. Install software", "italic blue")], newline=False)
        shareCommon.delay_progress(dim=False, color="blue")
        shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
    
    else:
        shareCommon.rprint([("↳ Launching program, please wait", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        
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

    steps += 1

    def step_log(label, delay=True, note=None):
        shareCommon.rprint([(f"\n↳ Step{steps}. {label}", "italic blue")], newline=False)
        if delay:
            shareCommon.delay_progress(dim=False, color="blue")
            if note:
                shareCommon.rprint([(f"\n ↳ {note}", "italic dim")], newline=False)
            else:
                shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
            shareCommon.delay_progress(dim=True)

    def verify(process="", show_step=True):
        label = f"Step{steps}. " if show_step else ""
        shareCommon.rprint([(f"\n↳ {label}Verify the result after {process}", "italic blue")], newline=False)
        shareCommon.delay_progress(dim=False, color="blue")
        shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
        shareCommon.delay_progress(dim=True)
        #show_sdwan_software()
        current_version()

    if install_and_activate:
        shareCommon.rprint([("\n(", ""), ("Reboot required!", "red"), (")", ""), ("Do you want to continue with activate? ", "")], newline=False)
        if shareCommon.actionConfirm("", waiting_time=60):
            ## Snapshot routing ##
            if shareCommon.actionConfirm("\n(Select) Do you want to enable Telnet?"):
                shareCommon.telnet_enable = True
            step_log("Activate!")
            activate()
            steps += 1
            if shareCommon.reload_flag:
                step_log("Waiting to continue to the next process (Ping check)", note="please wait about 180 seconds")
                shareCommon.rprint([("\n  ↳ ", "italic dim")], newline=False)
                for _ in range(90):
                    shareCommon.rprint([("#", "italic dim")], newline=False)
                    sleep(1)
                shareCommon.rprint([("\n\n↳ Starting the monitoring process", "italic dim")], newline=False)
                shareCommon.delay_progress(dim=True)
                shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
                shareCommon.delay_progress(dim=True)
                shareCommon.rprint([("start", "italic yellow")], newline=True)
                monitor(task="OnDemand")
                steps += 1

                sleep(20) # ----  Delay after boot up 
                step_log("Commit (Upgrade confirm)")
                upgrade_confirm()
                steps += 1

                verify("activate and install commit")
                steps += 1

                if shareCommon.telnet_enable:
                    if shareCommon.actionConfirm("\nDo you want to disable telnet after upgrade?"):
                        step_log("Disable telnet after upgrade")
                        deploy(cli_config = ["config terminal", "line vty 0 4", "transport input ssh", "end"])
                        steps += 1
                    
                if shareCommon.actionConfirm("\nContinue to collect baseline after upgraded?"):
                    step_log("Collect baseline after upgraded.")
                    #shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
                    #shareCommon.delay_progress(dim=True)
                    collect_baseline(filename_summon="after-upgrade", write_mem=True)
                    steps += 1

            else:
                shareCommon.rprint([("\nAll devices are up-to-date; no reload required.", "")], newline=True)

                if shareCommon.actionConfirm("\nDo you want to continue with install commit? "):
                    step_log("Commit (Upgrade confirm)")
                    upgrade_confirm()
                    steps += 1
                    verify("install commit", show_step=True)
                    steps += 1

                if shareCommon.actionConfirm("\nDo you want to collect baseline after? "):
                    step_log("Collect baseline after upgraded.")
                    #shareCommon.rprint([("\n ↳ Launching program, please wait", "italic dim")], newline=False)
                    #shareCommon.delay_progress(dim=True)
                    collect_baseline(filename_summon="after-upgrade", write_mem=True)
                    steps += 1
                    
            if snapshot_route:
                step_log("Snapshot routing after upgrade", delay=False)
                export_routing(append_filename="_after")
                steps += 1
                

        step_log("Summary", delay=False)
        print("")
        summary(task="Install and Activate")

    shareCommon.co_work = False
       
def main():
    # Entry point for software install module.
    install_image(task="Install")
    shareCommon.device_ip = {}  ## Clean all info
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)
    
if __name__ == "__main__":
    
    from baseline import collect_baseline
    from routing import get_route as export_routing
    from software_activate import activate
    from monitoring import monitor as monitor 
    from software_upgrade_confirm import upgrade_confirm
    from show_current_version import current_version as current_version
    from config import deploy as deploy
    from summary import summary as summary  
    # Check OS compatibility and clear screen
    shareCommon.check_os()
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("software")
    shareCommon.get_device_ip()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        status = shareCommon.initialize()
        
        if status:
            main()
    
else:
    from functions.baseline import collect_baseline
    from functions.routing import get_route as export_routing
    from functions.software_activate import activate
    from functions.monitoring import monitor as monitor 
    from functions.software_upgrade_confirm import upgrade_confirm
    from functions.show_current_version import current_version as current_version
    from functions.config import deploy as deploy
    from functions.summary import summary as summary  
