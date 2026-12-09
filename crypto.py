import secrets

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(master_password: str, salt: bytes) -> bytes:
    # First layer: Argon2id password-based key derivation
    password_hash = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID
    )

    # Second layer: HKDF-SHA256 key derivation
    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"password-manager-encryption"
    ).derive(password_hash)

    return encryption_key


def generate_salt() -> bytes:
    return secrets.token_bytes(16)

def encrypt_data(
    data: bytes,
    key: bytes,
    aad: bytes | None = None
) -> tuple[bytes, bytes]:

    nonce = secrets.token_bytes(12)
    aes = AESGCM(key)

    ciphertext = aes.encrypt(nonce, data, aad)

    return nonce, ciphertext


def decrypt_data(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    aad: bytes | None = None
) -> bytes:

    aes = AESGCM(key)

    plaintext = aes.decrypt(nonce, ciphertext, aad)

    return plaintext