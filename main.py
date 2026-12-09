import getpass

from pathlib import Path

from vault import create_vault, unlock_vault, save_vault
from passwords import (
    add_password,
    list_passwords,
    get_password,
    delete_password
)

from vault import (
    create_vault,
    unlock_vault,
    save_vault,
    inspect_encrypted_vault
)

def start_application():

    vault_path = Path("data/vault.json")

    print("================================")
    print("       PASSWORD MANAGER")
    print("================================")

    # First-time setup
    if not vault_path.exists():

        print("\nNo existing vault found.")
        print("Let's create one.")

        master_password = getpass.getpass("Create master password: ")
        confirm_password = getpass.getpass("Confirm master password: ")

        if master_password != confirm_password:
            print("Passwords do not match.")
            return

        if not master_password:
            print("Master password cannot be empty.")
            return

        create_vault(master_password)

    # Unlock existing vault
    else:

        print("\nExisting vault found.")

        master_password = getpass.getpass("Enter master password: ")

    try:
        vault_data = unlock_vault(master_password)
        print("\nVault unlocked successfully.")

    except ValueError as error:
        print(error)
        return

    # Main application menu
    while True:

        print("\n========== MAIN MENU ==========")
        print("1. Add password")
        print("2. List accounts")
        print("3. Retrieve password")
        print("4. Delete password")
        print("5. Inspect encrypted vault")
        print("6. Lock and exit")
        print("================================")

        choice = input("Select an option: ").strip()

        # Add password
        if choice == "1":

            service = input("Service name: ").strip()
            username = input("Username/email: ").strip()
            password = getpass.getpass("Password to store: ")

            if not service or not username or not password:
                print("All fields are required.")
                continue

            add_password(vault_data, service, username, password)
            save_vault(master_password, vault_data)

        # List accounts
        elif choice == "2":

            list_passwords(vault_data)

        # Retrieve password
        elif choice == "3":

            try:
                entry_id = int(input("Enter entry ID: "))
            except ValueError:
                print("Please enter a valid ID.")
                continue

            entry = get_password(vault_data, entry_id)

            if entry:
                print("\nService:", entry["service"])
                print("Username:", entry["username"])
                print("Password:", entry["password"])
            else:
                print("Entry not found.")

        # Delete password
        elif choice == "4":

            try:
                entry_id = int(input("Enter entry ID to delete: "))
            except ValueError:
                print("Please enter a valid ID.")
                continue

            if delete_password(vault_data, entry_id):
                save_vault(master_password, vault_data)
        
        elif choice == "5":

            inspect_encrypted_vault()

        # Exit
        elif choice == "6":
        
            print("\nLocking vault")
            break
        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    start_application()