import subprocess
import sys
import os

# --- Menu Display ---
def show_menu():
    print("""
    ==========================================
                SECURITY TOOL MENU
    ==========================================
    1. URL Analysis (VirusTotal, domain checks)
    2. Content Analysis (text & phishing words)
    3. System Security (firewall, AV, processes)
    4. Exit
    ==========================================
    """)

# --- Main Function ---
def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))

    while True:
        show_menu()
        choice = input("Enter your choice (1-4): ").strip()

        if choice == "1":
            script_path = os.path.join(base_dir, "url_analysis.py")
            subprocess.run([sys.executable, script_path])

        elif choice == "2":
            script_path = os.path.join(base_dir, "content_analysis.py")
            subprocess.run([sys.executable, script_path])

        elif choice == "3":
            script_path = os.path.join(base_dir, "system_security.py")
            subprocess.run([sys.executable, script_path])

        elif choice == "4":
            print("👋 Exiting main program. Goodbye!")
            break

        else:
            print("❌ Invalid choice. Please enter a number between 1 and 4.\n")

# --- Entry Point ---
if __name__ == "__main__":
    main()
