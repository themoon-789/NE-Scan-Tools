# functions/tech_support.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
import datetime
import os
import re
import zipfile
from os import path, system, sys
import threading
from time import sleep

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
if parentdir not in sys.path:
    sys.path.insert(0, parentdir)

from utilities.deps import LazyConsole

try:
    from rich.console import Console
except ImportError:
    Console = None

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
shareIOS = tools.shared_instanace_ios

# Define global variables
threadLimiter = threading.BoundedSemaphore(2)
console = LazyConsole()
select = ""

def compress_and_cleanup(txt_path):
    zip_path = txt_path.replace(".txt", ".zip")
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        zipf.write(txt_path, arcname=os.path.basename(txt_path))
    os.remove(txt_path)
    

def execute_tech_support(ip, hostname, remote_conn):
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", str(hostname or "unknown"))
    safe_host = re.sub(r"\.{2,}", "_", safe_host).strip("._") or "unknown"
    safe_ip = re.sub(r"[^A-Za-z0-9_.-]", "_", str(ip or "unknown"))
    safe_ip = re.sub(r"\.{2,}", "_", safe_ip).strip("._") or "unknown"
    base_dir = shareCommon.resolve_writable_base(parentdir)
    folder_path = f"{base_dir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}{safe_host}_{safe_ip}{shareCommon.os_slash}"
    os.makedirs(folder_path, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    #command_map = {
    #    "1": [("show tech-support", f"tech_support_{safe_host}_{safe_ip}_{timestamp}.txt")],
    #    "2": [("show tech-support sdwan", f"tech_support_sdwan_{safe_host}_{safe_ip}_{timestamp}.txt")],
    #    "3": [("show tech-support", f"tech_support_{safe_host}_{safe_ip}_{timestamp}.txt"),("show tech-support sdwan", f"tech_support_sdwan_{safe_host}_{safe_ip}_{timestamp}.txt")]
    #}
    command_map = {"1": [(f"show tech-support", f"tech_support_{safe_host}_{safe_ip}_{timestamp}.txt")]}

    for command, filename in command_map.get(select, []):
        label = "SD-WAN" if "sdwan" in command else ""
        file_path = f"{folder_path}{filename}"
        shareCommon.rprint([(f"{ip} [{hostname}] - Collecting tech-support {label}..", "dim")], newline=True)
        
        output, check_status , error = shareCommon.send_command(ip, hostname, remote_conn, command, f"{hostname}#", logging=False, check_error=False)
        
        if check_status:
            shareCommon.rprint([(f"{ip} [{hostname}] - Compressing tech-support {label} file..done", "dim")], newline=True)
            with open(file_path, 'w', encoding='utf-8') as logging:
                logging.write(output)
            compress_and_cleanup(file_path)
            shareCommon.rprint([(f"{ip} [{hostname}] - Collecting tech-support {label}..done", "")], newline=True)
        else:
            shareCommon.rprint([(f"{ip} [{hostname}]", "red")], newline=False)
            shareCommon.rprint([(f" - Error collecting tech-support {label}", "italic red")], newline=True)
        
class MyThread(threading.Thread):
    def __init__(self, ip, index):
        super().__init__()
        self.ip = ip
        self.index = index

    def run(self):
        threadLimiter.acquire()
        try:
            remote_conn, _, _ = shareCommon.secure_ssh(self.ip)
            if shareCommon.device_ip[self.ip]["status"]:
                hostname = shareCommon.get_hostname(self.ip, remote_conn)
                if hostname: 
                    execute_tech_support(self.ip, hostname, remote_conn)
                    if shareCommon.is_ssh_alive(remote_conn):
                            remote_conn.close()
                else: 
                    shareCommon.rprint([(f" Unknown hostname error. Please check connection and try again.", "italic red")])
            else: 
                shareCommon.rprint([(f"{self.ip}", "red")], newline=False)
                shareCommon.rprint([(f" - Connection error", "italic red")], newline=True)
                
        finally:
            threadLimiter.release()

def collect_tech_support():
    global threadLimiter, select
    
    threadLimiter = threading.BoundedSemaphore(int(shareCommon.sessions_limit))
    
    #shareCommon.rprint([('\nSelect the source for collecting "show tech-support"', ""), ('\n1. Router\n2. SD-WAN\n3. Both', "")], newline=True)
    #try:
    #    while True:
    #        select, timedOut = timedInput("\nSelect [1-3]: ", timeout=(30 * 60))
    #        if timedOut:
    #            shareCommon.rprint([("Timeout while waiting for input.", "italic red")], newline=True)
    #            exit(1)
    #        else:
    #            if select in ["1", "2", "3"]:
    #                break
    #            else:
    #                shareCommon.rprint([("Invalid input. Please enter a number between 1 and 3.", "red")], newline=True)
    #except KeyboardInterrupt:
    #    return
    select = "1"
    shareCommon.rprint([("\nPlease wait for the collection to complete...", "dim")], newline=True)
    threads = [MyThread(ip, idx) for idx, ip in enumerate(shareCommon.device_ip)]
    for t in threads:
        t.start()
        sleep(0.3)
    for t in threads: ### Waiting for all completed
        t.join()
    shareCommon.rprint([("↳ 📁 The result has been saved to: ", "italic dim")], newline=True)
    base_dir = shareCommon.resolve_writable_base(parentdir)
    messageText = f"  {base_dir}{shareCommon.os_slash}{shareCommon.baseline_dir}{shareCommon.os_slash}(hostname_ip)"
    for char in messageText:
        shareCommon.rprint([(char, "italic green")], newline=False)
        sleep(0.005)
    print()
    
def main():

    # Collect tech support data
    collect_tech_support()
    # Clean up __pycache__ directories
    shareCommon.remove_pycache_dirs(parentdir)

if __name__ == "__main__":

    # Check OS compatibility and clear screen
    shareCommon.check_os()
    shareCommon.load_credential()
    shareCommon.load_session()
    shareCommon.load_ssh()
    shareCommon.load_result_path()
    
    system(shareCommon.clear_screen)

    # Display header and fetch local IP
    shareCommon.get_header("support")
    shareCommon.get_device_ip()
    #main()

    if shareCommon.actionConfirm("\nDo you want to confirm?"):
        # Load baseline commands to execute
        system(shareCommon.clear_screen)
        shareCommon.get_header("support")
        main()
            
            