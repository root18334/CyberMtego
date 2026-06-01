# importing required libraries
import psutil
import os
import subprocess
import csv, os, datetime


# Creating of Functions
def list_running_processes(): # running process function
    processes = []

    for proc in psutil.process_iter(['pid', 'name', 'status',]): 
        try:
            processes.append(proc.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return processes


def check_firewall():
    try:
        
        firewall_status = subprocess.run(
            ["sc", "query", "MpsSvc"], 
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )

        if "RUNNING" in firewall_status.stdout:
            return "Windows Firewall is running."
        elif "STOPPED" in firewall_status.stdout:
            return "Windows Firewall is installed but not active."
        else:
            return "Windows Firewall status could not be determined."
    
    except Exception as e:
        return f"An error occurred: {e}"



def check_antivirus(): # Antivirus Function
    try:
        # common known anti-virus list can be expanded
        av_processes = [
            "MsMpEng.exe", "avastsvc.exe", "avgsvc.exe", "mcshield.exe", "avp.exe",
            "clamd", "freshclam"
        ]
        detected_av = [] # any found antivirus will be stored here

        for proc in psutil.process_iter(['name']):
            name = proc.info['name']
            if name is None:
                continue
            for av in av_processes: # checking for av in the av processes
                if (os.name == 'nt' and name.lower() == av.lower()) or \
                   (os.name != 'nt' and av.lower() in name.lower()):
                    detected_av.append(name)
                    break
        return detected_av if detected_av else None
    
    except Exception as e:
        print(f"Error checking antivirus: {e}")
        return None


def show_options(): # function that allows user to pick an option

    print("""

    ******** SYSTEM SECURITY MENU ********
          
    Choose Your Options:
        1. List runnning processes
        2. Check Firewall
        3. Check Antivirus
        4. Check for unknown running processes
        5. Report
        6. Exit

          
    ******** SYSTEM SECURITY CHECK ********
          """)
    
    


def main():  # Main Function

    # all the other func are called here

    while True:    
        try:
            show_options()
            options = int(input("Enter option: "))

            if options == 1:
                print("""\n
                **** Listing running processes: ****
                """)
                processes = list_running_processes()
                for proc in processes:
                    name = proc['name']
                    pid = proc['pid']
                    status = proc['status']
                    print(f"PID: {pid}, Name: {name}, Status: {status}")
                print("""\n**** End of running processes: ****\n""")

            elif options == 2:
                print("\n **** Checking firewall status ****:")
                status = check_firewall()
                if "running" in status.lower():
                    print("✅ Firewall is running.")
                else:
                    print(f"❌ {status}")

            elif options == 3:
                print("\n **** Checking antivirus status ****:")
                antiviruses = check_antivirus()
                if antiviruses:
                    for av in antiviruses:
                        print(f"✅ {av} - Antivirus is running")
                else:
                    print("❌ No antivirus detected or unable to check.")

            elif options == 4:
                print("\n❓ Checking for unknown processes...")

                known_processes = [
                    "systemd", "python", "explorer.exe", "cmd.exe", "bash", "init",
                    "svchost.exe", "chrome.exe", "firefox.exe", "MsMpEng.exe"
                ]

                processes = list_running_processes()
                unknown_processes = []

                for proc in processes:
                    name = proc['name']
                    if name and all(known.lower() not in name.lower() for known in known_processes):
                        unknown_processes.append(name)

                if unknown_processes:
                    print("⚠️  Unknown or suspicious processes detected:")
                    for up in unknown_processes:
                        print(f" - {up}")
                else:
                    print("✅ No unknown processes detected.")

            elif options == 5:
                # Create reports folder if missing
                if not os.path.exists('reports'):
                    os.makedirs('reports')

                ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")

                # Check firewall
                firewall_raw = check_firewall()
                firewall_active = "active" if "running" in firewall_raw.lower() else "inactive"

                # Check antivirus
                avs = check_antivirus()
                av_status = 'active' if avs else 'inactive'

                # Compute unknown processes
                known_processes = [
                    "systemd", "python", "explorer.exe", "cmd.exe", "bash", "init",
                    "svchost.exe", "chrome.exe", "firefox.exe", "MsMpEng.exe"
                ]
                processes = list_running_processes()
                unknown_processes = [
                    proc['name'] for proc in processes
                    if proc['name'] and all(k.lower() not in proc['name'].lower() for k in known_processes)
                ]

                # Write report
                with open(f"reports/system_report_{ts}.csv", "w", newline='') as f:
                    w = csv.writer(f)
                    w.writerow(['check', 'result'])
                    w.writerow(['firewall', firewall_active])
                    w.writerow(['antivirus', av_status])
                    w.writerow(['unknown_processes', len(unknown_processes)])

                print("✅ System report created.")

            elif options == 6:
                print("👋 Exiting. Goodbye!")
                break

            else:
                print("❌ Invalid input. Please enter a number between 1 and 6.")

        except ValueError:
            print("❌ Invalid input. Please enter a number between 1 and 6.")
            return



if __name__ == "__main__":
    main()

# Thats the end of my side :) BYE!!
