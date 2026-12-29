# main.py
# -*- coding: utf-8 -*-

# ----- Module imports ----- #
from os import path, system
import sys

BASE_DIR = path.dirname(path.realpath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# ----- Addition more then module imports from functions ----- #
from functions.menu import Menu as menu
from functions.execute_task import Task as task


# Setup paths and import shared utilities
from utilities.deps import check_missing_dependencies, format_missing_dependencies_message
import utilities.tools as tools
shareCommon = tools.shared_instanace_common
#shareIOS = tools.shared_instanace_ios

# OS Check and setup
shareCommon.check_os()


def check_dependencies() -> bool:
    """Check optional dependencies and print an actionable message if missing."""
    missing = check_missing_dependencies()
    if missing:
        print(format_missing_dependencies_message(missing))
        return False
    return True


class ReturnMenu(Exception): 
    def __init__(self):
        shareCommon.reset_status()

class HelpPrograms(Exception): 
    def __init__(self):
        system(shareCommon.clear_screen)
        
class NotAvailable(Exception): 
    def __init__(self):
        system(shareCommon.clear_screen)

class InformationPrograms(Exception): 
    def __init__(self):
        system(shareCommon.clear_screen)

class ExitPrograms(Exception): pass

def main():
    if not check_dependencies():
        sys.exit(1)
    try:
        while True:
            choice = menu.main_menu()

            if choice == "Quit":
                raise ExitPrograms

            elif choice == "About":
                raise InformationPrograms

            elif choice == "Help (Guide Menus)":
                raise HelpPrograms
            
            #elif choice == "Cancelled by user":
            #    raise ExitPrograms
            
            #################################################### Devices 
            elif choice == "Devices":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.devices_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        shareCommon.get_device_ip()
                      
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.devices_execute(sub_choice)

                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms

                        system(shareCommon.clear_screen)

                except ReturnMenu:
                    system(shareCommon.clear_screen)
                    
            #################################################### Configuration 
            elif choice == "Configuration":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.configuration_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        shareCommon.get_device_ip()
                      
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.configuration_execute(sub_choice)

                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms

                        system(shareCommon.clear_screen)
                except ReturnMenu:
                    system(shareCommon.clear_screen)

            #################################################### Software Maintenance 
            elif choice == "Software Maintenance":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.software_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        shareCommon.get_device_ip()
                      
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.software_execute(sub_choice)

                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms

                        system(shareCommon.clear_screen)
                except ReturnMenu:
                    system(shareCommon.clear_screen)
                    
            #################################################### File Utilities
            elif choice == "File Utilities":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.file_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        shareCommon.get_device_ip()
                      
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.file_execute(sub_choice)

                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms

                        system(shareCommon.clear_screen)
                except ReturnMenu:
                    system(shareCommon.clear_screen)
                    
            #################################################### Monitoring
            elif choice == "Monitoring":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.monitoring_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        #elif sub_choice == "SSH":
                        #    raise NotAvailable
                        #
                        #elif sub_choice == "Telnet":
                        #    raise NotAvailable
                        #
                        shareCommon.get_device_ip()
                    
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.monitoring_execute(sub_choice)
                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms

                        system(shareCommon.clear_screen)
                except ReturnMenu:
                    system(shareCommon.clear_screen)
                    
            #################################################### Support Utilities
            elif choice == "Support Utilities":
                #raise NotAvailable
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.support_menu()
                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        shareCommon.get_device_ip()
                      
                        if shareCommon.actionConfirm("Do you want to confirm?"):
                            task.support_execute(sub_choice)
                        if not shareCommon.actionConfirm("\nWould you like to return to the menu"):
                            raise ExitPrograms
                        system(shareCommon.clear_screen)
                except ReturnMenu:
                    system(shareCommon.clear_screen)
                    
            #################################################### Setting
            elif choice == "Setting":
                try:
                    while True:
                        system(shareCommon.clear_screen)
                        sub_choice = menu.setting_menu()

                        if sub_choice == "Quit":
                            raise ExitPrograms
                        
                        elif sub_choice == "Return to main menu":
                            raise ReturnMenu
                        
                        elif sub_choice == "Sessions Number (Threads)":
                            try:
                                while True:
                                    session_limit = input("\n Number of Threads [1-20]: ").strip()
                                    try:
                                        if int(session_limit) <= 20:
                                            shareCommon.sessions_limit = session_limit
                                            if shareCommon.actionConfirm("\n Do you want to confirm?"):
                                                raise ReturnMenu
                                    except ValueError:
                                        shareCommon.rprint([("\n Invalid input. Please enter a number.", "italic red")], newline=True)
                            except KeyboardInterrupt:
                                raise ReturnMenu
                                
                        elif sub_choice == "SSH confiure":
                            raise NotAvailable
                        
                        elif sub_choice == "Telnet confiure":
                            raise NotAvailable
                        

                        system(shareCommon.clear_screen)
                        
                except ReturnMenu:
                    system(shareCommon.clear_screen)

    #except KeyboardInterrupt:
    #    raise ExitPrograms  
    
    except NotAvailable:
        shareCommon.get_header("title")
        shareCommon.rprint([("This function is not available right now", "italic yellow")], newline=True)
        input("\nPress Enter to return to the menu...")
        system(shareCommon.clear_screen)
        main()
        
    except ExitPrograms:
        shareCommon.rprint([("↳ Exiting...", "italic yellow")], newline=True)       
                       
    except InformationPrograms:
        shareCommon.get_header("info")
        input("\nPress Enter to return to the menu...")
        system(shareCommon.clear_screen)
        main()
        
    except HelpPrograms:
        shareCommon.get_header("menu")
        input("\nPress Enter to return to the menu...")
        system(shareCommon.clear_screen)
        main()


if __name__ == "__main__":
    system(shareCommon.clear_screen)
    main()
    # Call it at the end of your script
    shareCommon.remove_pycache_dirs(BASE_DIR)