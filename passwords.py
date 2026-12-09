def add_password(vault_data, service, username, password):

    # Generate a unique entry ID
    if vault_data["entries"]:
        new_id = max(
            entry["id"] for entry in vault_data["entries"]
        ) + 1
    else:
        new_id = 1

    # Create the new password entry
    entry = {
        "id": new_id,
        "service": service,
        "username": username,
        "password": password
    }

    # Add it to the vault
    vault_data["entries"].append(entry)

    print(f"Password entry added for {service}.")

def list_passwords(vault_data):

    entries = vault_data["entries"]

    if not entries:
        print("No passwords stored.")
        return

    print("\n====== SAVED ACCOUNTS ======")

    for entry in entries:
        print(f"ID:       {entry['id']}")
        print(f"Service:  {entry['service']}")
        print(f"Username: {entry['username']}")
        print("----------------------------")
def get_password(vault_data, entry_id):

    for entry in vault_data["entries"]:

        if entry["id"] == entry_id:
            return entry

    return None

def delete_password(vault_data, entry_id):

    for entry in vault_data["entries"]:

        if entry["id"] == entry_id:
            vault_data["entries"].remove(entry)
            print(f"Entry {entry_id} deleted successfully.")
            return True

    print(f"Entry {entry_id} not found.")
    return False