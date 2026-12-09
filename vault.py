import json
import base64
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto import (
    generate_salt,
    derive_key,
    encrypt_data,
    decrypt_data
)


VAULT_PATH = Path("data/vault.json")

VAULT_VERSION = 1

KDF_PARAMS = {
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4
}


def encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")

def decode_bytes(data: str) -> bytes:
    return base64.b64decode(data, validate=True)


def create_vault(master_password: str):

    # Generate a random salt
    salt = generate_salt()

    # Derive encryption key
    key = derive_key(master_password, salt)

    # Initial empty vault
    vault_data = {
        "entries": []
    }

    # Convert vault data into JSON bytes
    plaintext = json.dumps(vault_data).encode("utf-8")

    # Metadata used for authentication
    metadata = {
        "version": VAULT_VERSION,
        "kdf": "argon2id",
        "kdf_params": KDF_PARAMS,
        "encryption": "aes-256-gcm"
    }

    aad = json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    # Encrypt vault contents
    nonce, ciphertext = encrypt_data(
        plaintext,
        key,
        aad
    )

    # Construct the file structure
    vault_file = {
        **metadata,
        "salt": encode_bytes(salt),
        "nonce": encode_bytes(nonce),
        "ciphertext": encode_bytes(ciphertext)
    }

    # Save the encrypted vault
    VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)

    VAULT_PATH.write_text(
        json.dumps(vault_file, indent=4),
        encoding="utf-8"
    )

    print("Vault created successfully.")

def unlock_vault(master_password: str):

    try:
        # Read the vault file
        vault_file = json.loads(
            VAULT_PATH.read_text(encoding="utf-8")
        )

        # Validate metadata
        if vault_file["version"] != VAULT_VERSION:
            raise ValueError("Unsupported vault version.")

        if vault_file["kdf"] != "argon2id":
            raise ValueError("Unsupported key derivation algorithm.")

        if vault_file["encryption"] != "aes-256-gcm":
            raise ValueError("Unsupported encryption algorithm.")

        if vault_file["kdf_params"] != KDF_PARAMS:
            raise ValueError("Unsupported KDF parameters.")

        # Decode stored values
        salt = decode_bytes(vault_file["salt"])
        nonce = decode_bytes(vault_file["nonce"])
        ciphertext = decode_bytes(vault_file["ciphertext"])

        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError("Invalid vault metadata.")

        # Derive the encryption key
        key = derive_key(master_password, salt)

        # Reconstruct authenticated metadata
        metadata = {
            "version": VAULT_VERSION,
            "kdf": "argon2id",
            "kdf_params": KDF_PARAMS,
            "encryption": "aes-256-gcm"
        }

        aad = json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")

        # Decrypt vault contents
        plaintext = decrypt_data(
            ciphertext,
            key,
            nonce,
            aad
        )

        # Parse decrypted JSON
        vault_data = json.loads(plaintext.decode("utf-8"))

        return vault_data

    except (InvalidTag, KeyError, ValueError, TypeError, json.JSONDecodeError):
        raise ValueError("Unable to unlock vault. Check the password or vault file.")

def save_vault(master_password: str, vault_data: dict):

    # Generate a fresh salt
    salt = generate_salt()

    # Derive a new encryption key
    key = derive_key(master_password, salt)

    # Convert vault contents into JSON bytes
    plaintext = json.dumps(vault_data).encode("utf-8")

    # Reconstruct metadata
    metadata = {
        "version": VAULT_VERSION,
        "kdf": "argon2id",
        "kdf_params": KDF_PARAMS,
        "encryption": "aes-256-gcm"
    }

    aad = json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    # Encrypt the updated vault
    nonce, ciphertext = encrypt_data(plaintext, key, aad)

    # Construct encrypted file
    vault_file = {
        **metadata,
        "salt": encode_bytes(salt),
        "nonce": encode_bytes(nonce),
        "ciphertext": encode_bytes(ciphertext)
    }

    # Write updated vault
    VAULT_PATH.write_text(
        json.dumps(vault_file, indent=4),
        encoding="utf-8"
    )

    print("Vault saved successfully.")

def inspect_encrypted_vault():

    vault_file = json.loads(
        VAULT_PATH.read_text(encoding="utf-8")
    )

    print("\n========== ENCRYPTED VAULT ==========")

    print("Encryption:", vault_file["encryption"])
    print("Key derivation:", vault_file["kdf"])
    print("Version:", vault_file["version"])

    print("\nSalt:")
    print(vault_file["salt"])

    print("\nNonce:")
    print(vault_file["nonce"])

    print("\nEncrypted ciphertext:")
    print(vault_file["ciphertext"])

    print("=====================================")