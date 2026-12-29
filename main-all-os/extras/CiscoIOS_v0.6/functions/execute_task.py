# functions/execute_task.py
# -*- coding: utf-8 -*-

from os import path, sys, system

# Setup paths and import shared utilities
currentdir = path.dirname(path.realpath(__file__))
parentdir = path.dirname(currentdir)
sys.path.append(parentdir)

# Setup paths and import shared utilities
import utilities.tools as tools
shareCommon = tools.shared_instanace_common

class Task:
    """Task execution class containing static methods for different automation categories.""" 
    
    @staticmethod # ============================================================ Devices Execute ============================================================
    def devices_execute(task):
        #Execute baseline collection and configuration tasks.

        if task == "Display Software (Release, Bootvar, Mode, ROM, etc..)": 
            status = shareCommon.initialize()
            if status:
                import functions.show_current_version as showCurrentVersion
                showCurrentVersion.current_version()

        elif task == "Display License (UDI, Type, Level, Status, etc..)": 
            status = shareCommon.initialize()
            if status:
                import functions.show_license_usage as showLicenseUsage
                showLicenseUsage.license_usage()
                
        elif task == "Display Stack and Inventory (PID, Serial)": 
            status = shareCommon.initialize()
            if status:
                import functions.show_inventory as showInventory
                showInventory.inventory()
                
        elif task == "Display Storage (Total, Used and Free)":
            status = shareCommon.initialize()
            if status:
                import functions.check_device_storage as checkDeviceStorage
                checkDeviceStorage.check_storage_info()
                
        elif task == "Display image files in flash:":
            status = shareCommon.initialize()
            if status:
                import functions.check_image_file as checkImagefile
                checkImagefile.check_image_file()

    @staticmethod # ============================================================ Configuration Execute ============================================================
    def configuration_execute(task):
        #Execute baseline collection and configuration tasks.
        
        if task == "Collect Baseline":
            system(shareCommon.clear_screen)
            shareCommon.get_baseline_commands()
            if shareCommon.actionConfirm("\nDo you want to confirm?"):
                status = shareCommon.initialize()
                if status:
                    import functions.baseline as baseline
                    baseline.collect_baseline()
                    
        elif task == "Export Configuration": 
            status = shareCommon.initialize()
            if status:
                import functions.baseline as baseline
                baseline.collect_baseline(task="Export")
                    
        elif task == "Display ACL and Community Configuration": 
            status = shareCommon.initialize()
            if status:
                import functions.check_acl_snmp as check_acl_snmp
                check_acl_snmp.check_acl_snmp()
                    
        elif task == "Deploy": 
            status = shareCommon.initialize()
            if status:
                import functions.config as config
                config.deploy()
                
        elif task == "Reset Interfaces": 
            #shareCommon.bypass_authen = True
            status = shareCommon.initialize()
            if status:
                import functions.reset_interfaces as reset_interfaces
                reset_interfaces.reset_interfaces()
                #shareCommon.bypass_authen = False
                
        elif task == "Reload": 
            status = shareCommon.initialize()
            if status:
                import functions.reload as reload
                reload.reload_device()
            
    @staticmethod # ============================================================ Software Execute ============================================================
    def software_execute(task):
        #Execute baseline collection and configuration tasks.

        if task == "Install & Activate":
            status = shareCommon.initialize()
            if status:
                import functions.software_install as Install
                Install.install_image(task="Install & Activate")
            
        elif task == "Install":
            status = shareCommon.initialize()
            if status:
                import functions.software_install as Install
                Install.install_image(task="Install")
            
        elif "Set default-image" in task: pass
            #status = shareCommon.initialize()
            #if status:
            #    import functions.software_set_default as Default
            #    Default.set_default(task)

        elif task == "Activate":
            status = shareCommon.initialize()
            if status:
                import functions.software_activate as Activate
                Activate.activate()

        elif task == "Commit (upgrade-confirm)":
            status = shareCommon.initialize()
            if status:
                import functions.software_upgrade_confirm as Commit
                Commit.upgrade_confirm()
            
        elif task == "Remove unused software":
            status = shareCommon.initialize()
            if status:
                import functions.clean_unused_software as Clean
                Clean.remove_install()
                
    @staticmethod # ============================================================ File Execute ============================================================
    def file_execute(task):
        #Execute file management tasks including upload, delete, and MD5 verification.
        
        if  task == "Upload file":
            status = shareCommon.initialize()
            if status:
                import functions.upload_file as upload_file
                upload_file.upload(task="Upload file")
            
        elif task == "Upload new image": 
            status = shareCommon.initialize()
            if status:
                import functions.upload_file as upload_file
                upload_file.upload(task="Upload new image")
            
        elif task == "Delete file": pass
            #status = shareCommon.initialize()
            #if status:
            #    import functions.delete_file as delete_file
            #    delete_file.delete()
            
        elif task == "Check MD5": 
            status = shareCommon.initialize()
            if status:
                import functions.md5_check as md5_check
                md5_check.md5_verify(task="Check MD5")
            
        elif task == "Check MD5 new image": 
            status = shareCommon.initialize()
            if status:
                import functions.md5_check as md5_check
                md5_check.md5_verify(task="Check MD5 new image")
            
    @staticmethod # ============================================================ Monitoring Execute ============================================================
    def monitoring_execute(task):
        #Execute monitoring tasks including connectivity and health checks.
        
        if task == "ICMP": 
            status = shareCommon.initialize()
            if status:
                import functions.monitor_ping as monitor_ping
                monitor_ping.monitor_ping(task="AlwaysOn")
            
        elif task == "SSH": 
            status = shareCommon.initialize()
            if status:
                import functions.monitor_ssh as monitor_ssh
                monitor_ssh.monitor_ssh(task="AlwaysOn")
            
        elif task == "Telnet": 
            status = shareCommon.initialize()
            if status:
                import functions.monitor_telnet as monitor_telnet
                monitor_telnet.monitor_telnet(task="AlwaysOn")
            
        elif task == "All Checking":
            status = shareCommon.initialize()
            if status:
                import functions.monitoring as monitoring
                monitoring.monitor(task="AlwaysOn")
             
    @staticmethod # ============================================================ Support Execute ============================================================
    def support_execute(task):
        #Execute support and diagnostic tasks including routing and troubleshooting.
        
        if task == "Check spanning-tree": pass
            #status = shareCommon.initialize()
            #if status:
            
        elif task == "Check Routing": 
            status = shareCommon.initialize()
            if status:
                import functions.routing as routing
                routing.get_route()
            
        elif task == "Check Top3 processes CPU (Interval)": pass
            #status = shareCommon.initialize()
            #if status:
            
        elif task == "Check BUM interface (Interval)": pass
            #status = shareCommon.initialize()
            #if status:
            
        elif task == "Generate Tech-Support":
            status = shareCommon.initialize()
            if status:
                import functions.tech_support as tech_support
                tech_support.collect_tech_support()
                
    @staticmethod # ============================================================ Admin Execute ============================================================
    def setting_execute(task):
        #Execute administrative tasks and configuration management.
            
        if task == "Sessions Number (Threads)": pass
            #status = shareCommon.initialize()
            #if status:
            
        elif task == "SSH confiure": pass
            #status = shareCommon.initialize()
            #if status:
            
        elif task == "Telnet configure": pass
            #status = shareCommon.initialize()
            #if status:
            
    

                